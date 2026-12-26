// L3 静态闸存量登记（bd a5r4j/lzzja 切片；W4 面 3+6 后实盘 2026-10-27）：
// **生产面已清零**——tokio::spawn 生产 2 处（监控壳外层 1 + tun 1）均已逐点
// `#[allow]` + 理由登记；tokio::time::Instant::now 生产 0 处；std::time::Instant::now
// 生产 1 处（ss2022 会话惰性清扫锚点，逐点登记）。
// **测试面 52 处 tokio::spawn + 4 处 std Instant + 2 处 tokio Instant 留在
// `mod tests` 的 inner allow**（测试计时/并发夹具不得改语义；tokio::test 自有
// runtime，FxScope 化无生命周期收益）。
// W4 已迁：batch1 13 处 + batch2 6 处（UDP associate + UDS 每连接 5）+ W4 8 处
//（mux link 4 → arm scope / SS 泵 1 → conn scope / 监控壳内层 1 → arm scope /
// reality vision 2 → redline 受控口）生产 spawn → arm PluginContext（bd 39hko）。
//! SOCKS5 inbound listener：接收连接 → SOCKS5 握手 → dispatcher 分发。
//!
//! 对应 Go `app/proxyman/inbound/always.go::handle_connection` + `proxy/socks/server.go`。
//! 这里实现最小端到端切片：TCP accept → socks5 handshake → SocksAddr → Destination →
//! `DispatchHandler::dispatch(dest, link)`。
//!
//! 不含：sniffing（协议嗅探）、UDP associate、多 inbound 注册管理（由 proxyman::InboundManager
//! 负责）。

// P1-B: vless/trojan inbound 集成
#[cfg(test)]
use std::future::Future;
use std::{
    collections::{BTreeMap, HashMap},
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use skeleton_infra::memgov::{BoundedRegistry, Eviction};
use tokio::{
    io::{AsyncBufRead, AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    net::{TcpStream, UdpSocket},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;
use xray_app_dispatcher::{
    DispatchHandler, OutboundHandlerManager, UdpDispatchSession, default::SimpleOhm,
};
use xray_app_proxyman::ProxymanError;
use xray_buf::io::{
    Reader, Writer, new_reader, new_reader_with_capacity, new_readv_reader, new_writer,
};
use xray_common::{
    net::{address::Address, destination::Destination, network::Network, port::Port},
    uuid::UUID,
};
use xray_conf::{BuiltConfig, BuiltInbound};
// W4 面 6：budget/deadline 统一走 xray_frame::deadline::Budget（Tokio 源保 advance
// 语义）；vision 装配 spawn 走面 5 受控入口（redline 台账，坑约束 ⑫ 调用形态治理）；
// SS 泵归每连接 ConnScope（两级 scope 模型，方案 §2 面 6）。
use xray_frame::PluginContext;
// 注：redline 走 `redline::spawn_unchecked` 全路径调用形态（不 alias）——
// `tests/redline_sites.rs` 的 CI 门按字面量核对调用集合，alias 会让本文件对门隐形。
use xray_frame::{
    deadline::Budget,
    redline::{self, RedlineSite},
};
// zx7: mux inbound 检测
use xray_mux::client::{MUX_COOL_ADDRESS, MUX_COOL_PORT};
use xray_proto::xray::{
    common::protocol::User as ProtoUser, core::InboundHandlerConfig as ProtoInboundConfig,
    proxy::vless::Account as VlessProtoAccount,
};
use xray_proxy_blackhole::ResponseConfig as BlackholeResponseConfig;
use xray_proxy_dns::{Config as DnsConfig, DnsInbound, DnsOutbound, Handler as DnsHandler};
// tdy: http + dokodemo inbound 集成
use xray_proxy_http::ServerConfig as HttpServerConfig;
use xray_proxy_http::server::{
    ChunkSink, ChunkSource, HandshakeResult, HttpVersion, build_forwarded_request,
    extract_request_path, http_server_handshake, latin1_decode, latin1_encode, parse_http_version,
    parse_response_head_block, parse_transfer_encoding, relay_chunked_frames, request_keep_alive,
    resolve_request_host, serialize_go_response_head,
};
use xray_proxy_socks::{
    ServerConfig,
    protocol::{Host, SocksAddr, decode_udp_packet, encode_udp_packet},
    relay::TempUdpRelay,
    server::{SocksRequest, socks_handshake_with_identity},
};
use xray_proxy_ss::config::MemoryAccount as SsConfigMemoryAccount;
// 补全协议 inbound 注册
use xray_proxy_ss::{CipherType as SsCipherType, SsInbound};
use xray_proxy_trojan::{
    MemoryAccount as TrojanMemoryAccount, MemoryUser as TrojanMemoryUser,
    fallback::{Fallback, FallbackPolicy, validate_fallback_path, validate_fallback_xver},
};
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "windows"
))]
use xray_proxy_tun::{StackOptions, Tun};
use xray_proxy_vless::{
    MemoryAccount as VlessMemoryAccount, MemoryUser as VlessMemoryUser,
    MemoryValidator as VlessMemoryValidator, Validator as VlessValidator, VlessInboundOptions,
};
use xray_proxy_vmess::{
    MemoryAccount as VmessMemoryAccount, MemoryUser as VmessMemoryUser,
    TimedUserValidator as VmessTimedUserValidator, Validator as VmessValidator,
};
use xray_proxy_wireguard::DeviceConfig;
use xray_transport::{
    finalmask::MaybeTcpMaskConn, link::Link, system_listener::InboundTcpListener,
};
use xray_transport_hysteria::quinn_adapter::QuinnListenerFactory;

/// accept 错误日志 + 退避（8 站共用；分级口径 = `xray_transport::accept_policy`）。
///
/// 改前只匹配 "too many" 文本：未知类错误既无退避（accept 立即失败-continue =
/// 忙旋 + warn 洪水）也不降噪（A3，audit 2026-11-15）。现口径：
/// - 资源类（EMFILE/ENFILE/EAGAIN…）→ `warn`（可见性不得降级，既有路径不变）+ 退避；
/// - 单连接级 → `debug`；
/// - 其它未知 → `warn`，同文本连续重复降 `debug` 并带计数（`repeat_hint`）+ 退避。
///
/// 退避 500ms = accept_policy `BACKOFF`（不再本地复制常量）。
async fn log_and_backoff_accept(what: &str, e: &std::io::Error) {
    use xray_transport::accept_policy::{
        AcceptErrorKind, backoff_if_not_connection, classify, repeat_hint,
    };
    match classify(e) {
        AcceptErrorKind::Resource => {
            tracing::warn!(error = %e, "{what}: 资源/瞬时类 accept 错误，退避 500ms 后继续");
        },
        AcceptErrorKind::Connection => {
            tracing::debug!(error = %e, "{what}: 单连接级 accept 错误，继续监听");
        },
        AcceptErrorKind::Unknown => match repeat_hint(e) {
            Some(n) => tracing::debug!(
                error = %e,
                "{what}: accept 错误（未知类别）连续第 {n} 次，退避 500ms 后继续"
            ),
            None => tracing::warn!(
                error = %e,
                "{what}: accept 错误（未知类别），退避 500ms 后继续"
            ),
        },
    }
    backoff_if_not_connection(e).await;
}

/// 托管 spawn 的停机态归一（A1，audit 2026-11-15）。
///
/// 账本闸已关（`Err(ScopeClosed)`）是**设计内的停机正常返回**——账本自己已计数
/// （`rejected_spawns`），`xray_frame::scope` 文档明写「Upgrade 失败/闸关即
/// `Err(ScopeClosed)`，fail-visible 但不 panic」。旧 `.expect("arm FxScope is
/// never closed")` 把这段正常返回炸成任务 panic：停机竞态下（accept 已出连接、
/// 闸刚关）正好命中，panic 落在 arm 任务里污染停机清算。
///
/// 两个入口：丢弃句柄（accept 泵绝大多数站点）与需要句柄（如 `abort()` 中继）。
pub(crate) trait SpawnAtShutdown<T> {
    /// 丢弃句柄形态：停机拒发只留 debug。
    fn at_shutdown(self, what: &str);
    /// 需要句柄的站点：停机拒发回 `None`（调用方按「无任务」分支继续）。
    fn at_shutdown_handle(self, what: &str) -> Option<skeleton_infra::fx::Spawned<T>>;
}

impl<T> SpawnAtShutdown<T>
    for Result<skeleton_infra::fx::Spawned<T>, skeleton_infra::fx::ScopeClosed>
{
    fn at_shutdown(self, what: &str) {
        match self {
            Ok(_) => {},
            Err(skeleton_infra::fx::ScopeClosed) => {
                tracing::debug!(what, "arm scope closed at shutdown; task not spawned");
            },
        }
    }

    fn at_shutdown_handle(self, what: &str) -> Option<skeleton_infra::fx::Spawned<T>> {
        match self {
            Ok(handle) => Some(handle),
            Err(skeleton_infra::fx::ScopeClosed) => {
                tracing::debug!(what, "arm scope closed at shutdown; task not spawned");
                None
            },
        }
    }
}

/// typed 准入拒绝的停机态归一（#744；R3/N8 分流件站点形态）。
///
/// `AdmissionError::Closed` = 闸已关（设计内的停机正常返回，DEBUG）；
/// `PendingFull` / `TrackedFull` = **容量触顶**（过载，非停机）⇒ 分流件
/// `RejectCounts::record` 已落**限频 WARN + 独立分账计数**，站点侧只留 DEBUG
/// （禁双写、禁按连接刷 WARN）；`NoRuntime` = 环境错误（spawn 不在 runtime 内，
/// 非过载非停机）⇒ **单列** ERROR——持有件分流件已计数，此处是调用方侧的最
/// 终留痕（不该发生的路径，出现即编程错误）。
impl<T> SpawnAtShutdown<T>
    for Result<skeleton_infra::fx::Spawned<T>, skeleton_infra::fx::AdmissionError>
{
    fn at_shutdown(self, what: &str) {
        match self {
            Ok(_) => {},
            Err(skeleton_infra::fx::AdmissionError::Closed) => {
                tracing::debug!(what, "arm scope closed at shutdown; task not spawned");
            },
            Err(err @ skeleton_infra::fx::AdmissionError::NoRuntime) => {
                tracing::error!(what, error = %err, "arm scope spawn rejected (no runtime context); task not spawned");
            },
            Err(err) => {
                // 容量拒绝的限频 WARN + 分账计数归持有件（RejectCounts::record）；
                // 站点侧只留 DEBUG（禁双写、禁按连接刷 WARN，bd 9ka5w）。
                tracing::debug!(what, error = %err, "arm scope admission rejected (capacity); task not spawned");
            },
        }
    }

    fn at_shutdown_handle(self, what: &str) -> Option<skeleton_infra::fx::Spawned<T>> {
        match self {
            Ok(handle) => Some(handle),
            Err(skeleton_infra::fx::AdmissionError::Closed) => {
                tracing::debug!(what, "arm scope closed at shutdown; task not spawned");
                None
            },
            Err(err @ skeleton_infra::fx::AdmissionError::NoRuntime) => {
                tracing::error!(what, error = %err, "arm scope spawn rejected (no runtime context); task not spawned");
                None
            },
            Err(err) => {
                // 容量拒绝的限频 WARN + 分账计数归持有件（RejectCounts::record）；
                // 站点侧只留 DEBUG（禁双写、禁按连接刷 WARN，bd 9ka5w）。
                tracing::debug!(what, error = %err, "arm scope admission rejected (capacity); task not spawned");
                None
            },
        }
    }
}

/// 入站连接元数据提取（txno④ + txno-splice）。
///
/// 对应 Go `session.Inbound` 的三块元数据：`Conn`（raw fd，session.go:52-53）、
/// `Local`（本地地址）、`CanSpliceCopy`（raw 传输判定，socks server.go:69/73-75）。
/// [`serve_mixed_conn`] 泛型于具体流类型（TCP `TcpStream` / UDS
/// `Box<dyn Connection>`），本 trait 把「是否裸 TCP / 能否 dup / 本地地址」
/// 抹平成统一入口。
pub(crate) trait InboundConnMeta {
    /// 裸 TCP 时返回 dup 克隆（Go `session.Inbound.Conn`）；非 raw 返回 `None`。
    fn splice_raw_clone(&self) -> Option<TcpStream>;
    /// 入站本地地址（Go `session.Inbound.Local`）。
    fn inbound_local(&self) -> Option<SocketAddr>;
    /// 是否裸 TCP（Go `proxy.IsRAWTransportWithoutSecurity`，proxy.go:802-809）。
    fn is_raw_inbound(&self) -> bool;
    /// 首字节嗅探可直用的真 socket（`peek` 不消费字节、零缓冲）。
    ///
    /// 无 peek 能力的传输（UDS `Box<dyn Connection>` 等）走缺省 `None`，
    /// 调用方退回预读 1 字节回放（见 [`PeekAhead`]）。
    fn socket_for_peek(&self) -> Option<&TcpStream> {
        None
    }
    /// 消费流拆为 (Reader, Writer)，按流类型分发（对应 Go `buf.NewReader`
    /// io.go:113-145 的类型分派）：裸 TCP 走 readv 聚合读（syscall.Conn →
    /// ReadVReader 分支，env 闸门 `xray.buf.readv` 关时工厂内部自动退回顺序
    /// 读）；非 TCP 流（UDS `Box<dyn Connection>`，无 syscall.Conn）退回顺序读
    /// （SingleReader 分支，行为与历史一致）。
    fn into_link_io(self) -> (Box<dyn Reader>, Box<dyn Writer>);
}

impl InboundConnMeta for TcpStream {
    fn splice_raw_clone(&self) -> Option<TcpStream> {
        xray_transport::connection::dup_tcp_stream(self)
    }

    fn inbound_local(&self) -> Option<SocketAddr> {
        self.local_addr().ok()
    }

    fn is_raw_inbound(&self) -> bool {
        true
    }

    fn socket_for_peek(&self) -> Option<&TcpStream> {
        Some(self)
    }

    fn into_link_io(self) -> (Box<dyn Reader>, Box<dyn Writer>) {
        let (rd, wr) = self.into_split();
        // **写聚合退出**（bd lqvkk round8 回归实锤）：入站响应写端的消费泵
        // 枚举不完——bridge/relay_pump 之外的直写面（blackhole 403、路由
        // 拒绝、dokodemo capture/测试 handler、sniffer、mask 探测、UDP relay）
        // 无 flush 泵臂，AggWriter 积压随 drop 丢失或滞留（Interop geoip/dokodemo
        // 挂死实锤）。原则「宁可缩小 wrap 面」：该腿退回写穿 new_writer，
        // 聚合收益保留在有 flush 臂的消费面（vless F2、vmess 整流、ss、freedom）。
        (new_readv_reader(rd), new_writer(wr))
    }
}

impl InboundConnMeta for Box<dyn xray_transport::connection::Connection> {
    fn splice_raw_clone(&self) -> Option<TcpStream> {
        // Connection::is_raw_tcp 缺省 false：TLS/包装层天然拒绝，与 Go 同
        if self.is_raw_tcp() { self.raw_tcp_clone() } else { None }
    }

    fn inbound_local(&self) -> Option<SocketAddr> {
        self.local_addr().ok().flatten()
    }

    fn is_raw_inbound(&self) -> bool {
        self.is_raw_tcp()
    }

    fn into_link_io(self) -> (Box<dyn Reader>, Box<dyn Writer>) {
        let (rd, wr) = tokio::io::split(self);
        // 写聚合退出（bd lqvkk round8）：同裸 TCP 分支——消费泵枚举不完。
        (new_reader(rd), new_writer(wr))
    }
}

/// finalmask.tcp 包装后的裸 TCP 入站连接（bd dppv 余项：socks/mixed/http/
/// dokodemo/dns 五类裸 TCP 入站复用同一套 serve 逻辑）。
///
/// mask 生效时 wire 字节已非明文：raw fd 克隆会绕过解伪装链，故
/// [`Self::splice_raw_clone`] / [`Self::is_raw_inbound`] 一律按「不可 splice」；
/// 读侧退回顺序读（readv 只对真 socket 有意义）。
impl InboundConnMeta for MaybeTcpMaskConn<TcpStream> {
    fn splice_raw_clone(&self) -> Option<TcpStream> {
        xray_transport::connection::dup_tcp_stream(self.plain()?)
    }

    fn inbound_local(&self) -> Option<SocketAddr> {
        self.plain()?.local_addr().ok()
    }

    fn is_raw_inbound(&self) -> bool {
        self.plain().is_some()
    }

    fn socket_for_peek(&self) -> Option<&TcpStream> {
        // mask 生效时底层是密文套壳，peek 到的是密文 → 只能走预读回放
        self.plain()
    }

    fn into_link_io(self) -> (Box<dyn Reader>, Box<dyn Writer>) {
        match self {
            Self::Plain(c) => c.into_link_io(),
            Self::Masked(m) => {
                let (rd, wr) = tokio::io::split(m);
                // 写聚合退出（bd lqvkk round8）：mask 臂同上——finalmask 探测/
                // 响应直写面无 flush 泵臂（dokodemo_inbound_wears_finalmask 实锤）。
                (new_reader(rd), new_writer(wr))
            },
        }
    }
}

/// 首字节嗅探用的预读包装（mixed 靠第 1 字节分流 socks 与 HTTP）。
///
/// 底层有真 socket（裸 TCP）时 peek 直通 `TcpStream::peek`，不产生任何缓冲
/// （行为与 dppv 之前逐字节一致）；mask 生效或传输自身无 peek 能力（UDS
/// `Box<dyn Connection>`）时把读到的明文留在 `peeked`、由
/// [`tokio::io::AsyncRead`] 优先回放。
///
/// 同时充当混合入站的**缓冲读器**（`AsyncBufRead`，见其下 impl）：HTTP 请求头按
/// Go `bufio.NewReaderSize(..., 8KB)` 语义块读，多读的字节留在 `peeked` 里继续
/// 供给请求体 / 下一请求 / 隧道。
pub(crate) struct PeekAhead<S> {
    conn: S,
    peeked: Vec<u8>,
}

/// [`PeekAhead`] 每次 `fill_buf` 从底层取的块大小（Go `bufio.NewReaderSize(_, buf.Size)` = 8192）。
const PEEK_AHEAD_FILL_CHUNK: usize = 8192;

impl<S> PeekAhead<S> {
    pub(crate) fn new(conn: S) -> Self {
        Self { conn, peeked: Vec::new() }
    }
}

impl<S> PeekAhead<S>
where
    S: tokio::io::AsyncRead + Unpin + InboundConnMeta,
{
    /// 预读明文（语义同 `TcpStream::peek`：字节不消费，EOF 返回 0）。
    async fn peek(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.peeked.is_empty() {
            if let Some(c) = self.conn.socket_for_peek() {
                return c.peek(buf).await;
            }
        }
        if self.peeked.is_empty() && !buf.is_empty() {
            let mut tmp = vec![0u8; buf.len()];
            let n = self.conn.read(&mut tmp).await?;
            self.peeked.extend_from_slice(&tmp[..n]);
        }
        let n = self.peeked.len().min(buf.len());
        buf[..n].copy_from_slice(&self.peeked[..n]);
        Ok(n)
    }
}

impl<S: tokio::io::AsyncRead + Unpin> AsyncRead for PeekAhead<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if !this.peeked.is_empty() {
            let n = this.peeked.len().min(buf.remaining());
            buf.put_slice(&this.peeked[..n]);
            this.peeked.drain(..n);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut this.conn).poll_read(cx, buf)
    }
}

/// `AsyncBufRead`：块读进 `peeked` 再回放。
///
/// HTTP 请求头解析按 Go `bufio.Reader` 语义需要一个「能多读、多读字节留在自己
/// 手里」的读器（bd y5cy9）：`fill_buf` 一次读 8KB 块，`consume` 只丢已解析的
/// 部分，行后多余字节继续留在 `peeked`——后续请求体读、下一 keep-alive 请求、
/// CONNECT 隧道都从同一个 buffer 续读，[`InboundConnMeta::into_link_io`] 也已有
/// 「peeked 非空则连缓冲一起交给读侧」的处理。
impl<S: tokio::io::AsyncRead + Unpin> AsyncBufRead for PeekAhead<S> {
    fn poll_fill_buf(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<&[u8]>> {
        let this = self.get_mut();
        if this.peeked.is_empty() {
            let mut chunk = [0u8; PEEK_AHEAD_FILL_CHUNK];
            let mut read_buf = ReadBuf::new(&mut chunk);
            match std::pin::Pin::new(&mut this.conn).poll_read(cx, &mut read_buf) {
                std::task::Poll::Ready(Ok(())) => {
                    this.peeked.extend_from_slice(read_buf.filled());
                },
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
        std::task::Poll::Ready(Ok(&this.peeked))
    }

    fn consume(self: std::pin::Pin<&mut Self>, amt: usize) {
        let this = self.get_mut();
        let n = amt.min(this.peeked.len());
        this.peeked.drain(..n);
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> AsyncWrite for PeekAhead<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().conn).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().conn).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().conn).poll_shutdown(cx)
    }
}

impl<S> InboundConnMeta for PeekAhead<S>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static + InboundConnMeta,
{
    fn splice_raw_clone(&self) -> Option<TcpStream> {
        self.conn.splice_raw_clone()
    }

    fn inbound_local(&self) -> Option<SocketAddr> {
        self.conn.inbound_local()
    }

    fn is_raw_inbound(&self) -> bool {
        self.conn.is_raw_inbound()
    }

    fn into_link_io(self) -> (Box<dyn Reader>, Box<dyn Writer>) {
        if self.peeked.is_empty() {
            return self.conn.into_link_io();
        }
        // 预读过明文：必须连缓冲一起交给读侧回放，不能直接拆底层 conn。
        let (rd, wr) = tokio::io::split(self);
        (new_reader(rd), new_writer(wr))
    }
}

/// 检测 dest 是否为 mux.cool 多路复用信令目的地（zx7）。
///
/// 当客户端配置了 mux，会把目标设为 `v1.mux.cool:9527`，
/// inbound 收到后应转给 mux `ServerWorker` 解帧。
pub fn is_mux_destination(dest: &Destination) -> bool {
    matches!(dest.address(), Address::Domain(d) if d == MUX_COOL_ADDRESS)
        && dest.port().value() == MUX_COOL_PORT
}

/// carrier 拆除后等待 monitor done 分支完成会话清理的上限。
///
/// monitor 自身排空预算 = `xray_mux::lanes::CARRIER_DRAIN_TIMEOUT`（5s）+
/// `session_manager.close()`；这里留出余量，确保不会先于清理预算取消 monitor。
const MUX_MONITOR_TEARDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// 处理 mux.cool 入站连接：创建 ServerWorker，循环读帧，为每个子 session dispatch。
///
/// 对应 Go `mux.Server.OnTransport(link.Reader, link.Writer)`。socks/http 在
/// 协议层内联调用；wiring 的 [`crate::wiring::MuxCarrierHandler`] 装饰器对
/// 其余 inbound（vless/trojan/ss/…）统一按 destination 判定调用。
/// `allowed_network`：入站会话允许的网络（Go `ContextWithAllowedNetwork` →
/// server.go:189-192 消费）；Some 时 New 帧网络不匹配 → 错误 → 整条 carrier 拆除。
/// `user_cancel`：认证用户在途取消令牌（Go 760df396：ctx 派生自 account.Ctx）——
/// 用户被删除时整条 carrier 连同全部子会话拆除。
pub(crate) async fn handle_mux_inbound_link(
    link: Link,
    handler: Arc<dyn xray_app_dispatcher::DispatchHandler>,
    allowed_network: Option<Network>,
    xudp_manager: Option<Arc<xray_mux::session::XUDPManager>>,
    user_cancel: Option<xray_frame::CancelToken>,
) {
    use xray_buf::reader::BufferedReader;
    use xray_mux::worker::{DispatchHandlerAdapter, ServerWorker};
    let adapter = Arc::new(DispatchHandlerAdapter::new(handler));
    let mut worker = match allowed_network {
        Some(net) => ServerWorker::new(adapter).with_allowed_network(net),
        None => ServerWorker::new(adapter),
    };
    // GH #710：生产 carrier 注入所属 Instance 的 XUDP 表（同 Instance 跨 carrier
    // 复用 cone-NAT，跨 Instance 隔离）；未注入（测试直调）= worker 私有表。
    if let Some(manager) = xudp_manager {
        worker = worker.with_xudp_manager(manager);
    }

    // 包装 link reader/writer 为 BufferedReader/BufferedWriter
    let mut reader = BufferedReader::new(link.reader);
    let link_writer: Arc<tokio::sync::Mutex<Option<Box<dyn xray_buf::io::Writer>>>> =
        Arc::new(tokio::sync::Mutex::new(Some(link.writer)));

    // 启动 Go monitor 语义（60s 空载关 carrier，无 KeepAlive 帧）
    let monitor_h = worker.spawn_monitor(link_writer.clone());

    // 主帧处理循环
    loop {
        let step = match &user_cancel {
            Some(token) => {
                match token
                    .run_until_cancelled(worker.process_frame(&mut reader, &link_writer))
                    .await
                {
                    Some(r) => r,
                    // 用户被删除：拆整条 carrier（子会话随 worker.close 终止）。
                    None => {
                        tracing::debug!("mux carrier closed: authenticated user removed");
                        break;
                    },
                }
            },
            None => worker.process_frame(&mut reader, &link_writer).await,
        };
        match step {
            Ok(true) => continue,
            Ok(false) => break, // 干净 EOF
            Err(e) => {
                // 整条 carrier 连同全部子会话在此拆除（bd txhn：warn 级曾使
                // loss+RTT 下的载体死亡在 ERROR 过滤的日志里完全不可见）
                tracing::error!(error = %e, "mux frame processing error, tearing down carrier");
                break;
            },
        }
    }

    worker.close();
    // 必须等 monitor done 分支完成清理（session_manager.close() → 活跃子会话
    // 的 outbound dispatch 结束并归还 DispatchLinkBudget 许可）；立即 abort 会
    // 跳过清理，让子会话与预算许可永久泄漏（bd aogsj）。超时由 join_timeout
    // 请求 abort 并返回 TimedOut（终止未确认，仅收敛清理）。
    match monitor_h.join_timeout(MUX_MONITOR_TEARDOWN_TIMEOUT).await {
        Ok(()) => {},
        Err(skeleton_infra::fx::TaskError::Panicked(msg)) => {
            tracing::error!(error = %msg, "mux carrier monitor panicked during teardown");
        },
        Err(e) => {
            tracing::warn!(
                error = %e,
                timeout_secs = MUX_MONITOR_TEARDOWN_TIMEOUT.as_secs(),
                "mux carrier monitor teardown did not finish cleanly"
            );
        },
    }
}

/// `SocksAddr` → `Destination`（`network` 指定 TCP/UDP）。
///
/// `Host::Ipv4` → `Address::IPv4`，`Ipv6` → `Address::IPv6`，`Domain` → `Address::Domain`。
fn socks_addr_to_destination(addr: &SocksAddr, network: Network) -> Destination {
    let address = match &addr.host {
        Host::Ipv4(ip) => Address::IPv4(*ip),
        Host::Ipv6(ip) => Address::IPv6(*ip),
        Host::Domain(d) => Address::Domain(d.clone()),
    };
    Destination::new(address, Port::new(addr.port), network)
}

/// `Destination` → `SocksAddr`（UDP 回包帧的 BND.ADDR 来源地址）。
fn destination_to_socks_addr(dest: &Destination) -> SocksAddr {
    let host = match dest.address() {
        Address::IPv4(ip) => Host::Ipv4(*ip),
        Address::IPv6(ip) => Host::Ipv6(*ip),
        Address::Domain(d) => Host::Domain(d.clone()),
    };
    SocksAddr { host, port: dest.port().value() }
}

/// ASSOCIATE 的 relay socket → 带来源过滤的 [`TempUdpRelay`]。
///
/// Go `protocol.go:211-219` 两条分支：请求地址为域名/未指定 IP → (TCP 对端 IP,
/// 端口 0，首包锁定)；否则 (请求 IP, 请求端口)。判据见
/// [`TempUdpRelay::expected_remote`]（bd wq16g 修来源过滤，bd jzre9 补齐第二分支）。
fn temp_udp_relay(relay_socket: UdpSocket, request: &SocksAddr, peer: SocketAddr) -> TempUdpRelay {
    TempUdpRelay::new(
        relay_socket,
        TempUdpRelay::expected_remote(&request.host, request.port, Some(peer.ip().to_canonical())),
    )
}

/// SOCKS5 UDP ASSOCIATE relay pump。
///
/// 对应 Go `proxy/socks/server.go::handleUDPPayload`。所有数据报经
/// [`UdpDispatchSession`] 走 dispatcher（routing 规则选 outbound），域名目标
/// 原样透传由 outbound 解析。当客户端 TCP 控制连接关闭时，调用方 abort 本
/// task 终止 relay。
///
/// 收包/回包走 [`TempUdpRelay`]（对齐 Go `TempUDPConn`）：来源不匹配的数据报
/// 在 `recv_filtered` 内被丢弃，响应固定回发 expected 地址——任意主机发一个
/// SOCKS5 UDP 帧即可注入/劫持的口子由此关闭（bd wq16g）。
async fn handle_udp_associate(
    relay: TempUdpRelay,
    handler: Arc<dyn DispatchHandler>,
    idle: std::time::Duration,
    email: String,
    level: u32,
) -> std::io::Result<()> {
    // bd kol4a：UDP relay 携带入站源 + 协议名（Go `session.Inbound`：Source +
    // Name）→ 出站 `MuxBridge` 按 `xudp.GetGlobalID` 语义派生 GlobalID，mux
    // 服务端按 GlobalID 复用 cone 会话（同源多目标共享单条 UDP 通道）。
    //
    // 源地址 = **首个被接受数据报的源**（Go `server.go:243`
    // `newInbound.Source = net.DestinationFromAddr(conn.RemoteAddr())`），
    // 建会话时尚不可知（ASSOCIATE 请求里的地址只是 expectedRemote 的初值，
    // 域名/未指定时端口为 0）→ 首包到达后经 `set_access` 装填；此时
    // dispatch link 尚未建立（首包 `send_packet` 才 `establish`）。
    let mut session = UdpDispatchSession::new(handler);
    let mut access_applied = false;
    // 收包缓冲走堆（栈数组会把本 future 撑到 64KiB，构造期在调用方 poll 栈上留
    // 同尺寸临时量 → 击穿 2MiB 线程栈；与全仓 UDP 缓冲的 vec! 形态同款）。
    let mut buf = vec![0u8; 65535];
    // UDP associate 空闲时限（Go server.go:171-175 `tempUDPConn.SetTimeout(
    // plcy.Timeouts.ConnectionIdle)`）：任一方向有活动即续期。
    // W4 面 3：取时统一走 Budget::tokio()（Tokio 源内部 = tokio Instant，pause 可推进不变）。
    let mut idle_deadline = Budget::tokio().deadline(idle);
    loop {
        tokio::select! {
            // 构造式：同体积于裸 `tokio::time::timeout`（方案面 3 + PM 2026-10-27 栈足迹回归口径：
            // async-fn 形态在巨型 future/裸 await 测试（本函数在 tests 里被非装箱 await）内会加厚栈帧）。
            _ = xray_frame::deadline::timeout(
                std::future::pending::<()>(),
                idle_deadline.remaining(),
            ) => {
                tracing::debug!(?idle, "socks udp relay idle timeout");
                return Ok(());
            }
            v = relay.recv_filtered(&mut buf[..]) => {
                let n = match v {
                    Ok(n) => n,
                    Err(e) => {
                        tracing::debug!(error = %e, "socks udp relay recv failed");
                        continue;
                    }
                };
                // 只在被接受的数据报上续期（对齐 Go：被丢弃的来源不 c.Timer.Update()）
                idle_deadline = Budget::tokio().deadline(idle);
                if !access_applied {
                    // 首包已锁定 expectedRemote = 本数据报源（Go `changeRemote.Do`）
                    access_applied = true;
                    session.set_access(xray_app_dispatcher::AccessContext {
                        from: relay.expected_addr().to_string(),
                        inbound_name: "socks".to_string(),
                        email: email.clone(),
                        level,
                        ..xray_app_dispatcher::AccessContext::default()
                    });
                }
                // 解码 SOCKS5 UDP 请求帧 → (目标地址, payload)
                let (dest_addr, payload) = match decode_udp_packet(&buf[..n]) {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::debug!(error = %e, "socks udp decode failed; dropping");
                        continue;
                    }
                };
                let dest = socks_addr_to_destination(&dest_addr, Network::UDP);
                if session.send_packet(&dest, payload).await.is_err() {
                    tracing::debug!("socks udp dispatch send failed");
                }
            }
            r = session.recv_packet() => {
                idle_deadline = Budget::tokio().deadline(idle);
                let (source, payload) = match r {
                    Ok(Some(v)) => v,
                    Ok(None) => return Ok(()), // outbound 关闭，会话结束
                    Err(e) => {
                        // qyn8：recv 错误结束会话（对齐 Go read 错误语义与
                        // trojan/tun 先例）；continue 会与滞留坏帧构成忙旋
                        tracing::debug!(error = %e, "socks udp dispatch recv failed");
                        return Ok(());
                    }
                };
                // 编码响应帧（BND.ADDR = 响应来源地址），回发 expected（客户端）
                // GH #513：域名 > 255 不可编码 → 丢该包（不发半帧）。
                let resp = match encode_udp_packet(&destination_to_socks_addr(&source), &payload)
                {
                    Ok(resp) => resp,
                    Err(e) => {
                        tracing::debug!(error = %e, "socks udp response encode failed; dropping");
                        continue;
                    },
                };
                if relay.send_to_expected(&resp).await.is_err() {
                    tracing::debug!("socks udp send_to client failed");
                }
            }
        }
    }
}

/// 关闭前排空时限（对齐 xray-proxy-http server.rs `CLOSE_DRAIN_TIMEOUT`）。
const HTTP_CLOSE_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

/// HTTP 关闭路径优雅收尾：先 shutdown 写向（让已写响应先出去），再短排空读向。
///
/// Windows `closesocket` 在接收缓冲有未读数据时以 RST 复位连接，客户端会丢弃
/// 发送缓冲中在途的最后响应（400 / 503 / close 定界的尾响应）——读空接收缓冲
/// 后再 drop 才是干净 FIN（语义与 xray-proxy-http server.rs `graceful_close`
/// 同款；Unix 上 close 无此 RST 行为，多一次排空无害，保持全平台一致）。
///
/// 仅用于 stream 仍在手的退出路径；CONNECT 隧道分支 stream 已被
/// `into_link_io` 消耗，隧道关闭语义归 dispatch 桥，不在此处理。
async fn http_graceful_close<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) {
    use tokio::io::AsyncWriteExt;
    if stream.shutdown().await.is_err() {
        return;
    }
    let _ = tokio::time::timeout(HTTP_CLOSE_DRAIN_TIMEOUT, async {
        let mut sink = [0u8; 4096];
        loop {
            match stream.read(&mut sink).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {},
            }
        }
    })
    .await;
}

/// Mixed proxy inbound(V2RayN / Go xray `mixed` 协议 = socks + http 复合 listener)。
///
/// 单 listener 每连接 peek 1 字节嗅探:0x05 → SOCKS5;ASCII 字母开头 → HTTP。
/// 对应 Go `proxy/mixed/mixed.go` 同一 listener 上 mux socks 与 http 两个 handler。
/// 握手限时由 [`handshake_timeout_for`] 提供（policy 或 Go SessionDefault 60s 兜底）。
#[cfg(test)]
pub(crate) async fn serve_mixed(
    listener: InboundTcpListener,
    ohm: Arc<SimpleOhm>,
    socks_cfg: Arc<ServerConfig>,
    http_cfg: Arc<HttpServerConfig>,
    handshake_timeout: Option<std::time::Duration>,
    udp_idle: std::time::Duration,
    plugin_ctx: Arc<PluginContext>,
) -> std::io::Result<()> {
    serve_mixed_with_xudp(
        listener,
        ohm,
        socks_cfg,
        http_cfg,
        handshake_timeout,
        udp_idle,
        plugin_ctx,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_mixed_with_xudp(
    listener: InboundTcpListener,
    ohm: Arc<SimpleOhm>,
    socks_cfg: Arc<ServerConfig>,
    http_cfg: Arc<HttpServerConfig>,
    handshake_timeout: Option<std::time::Duration>,
    udp_idle: std::time::Duration,
    plugin_ctx: Arc<PluginContext>,
    xudp_manager: Option<Arc<xray_mux::session::XUDPManager>>,
) -> std::io::Result<()> {
    let handler = ohm
        .get_default_handler()
        .ok_or_else(|| std::io::Error::other("no default outbound handler registered"))?;
    tracing::info!(addr = %listener.local_addr()?, "mixed (socks+http) inbound listening");
    loop {
        // finalmask.tcp：accept 后立即套上（mask 在协议嗅探之前——嗅探读到的是明文）
        let (stream, peer) = match listener.accept_masked().await {
            Ok(v) => v,
            Err(e) => {
                log_and_backoff_accept("mixed accept failed", &e).await;
                continue;
            },
        };
        let stream = PeekAhead::new(stream);
        let handler = Arc::clone(&handler);
        let socks_cfg = Arc::clone(&socks_cfg);
        let http_cfg = Arc::clone(&http_cfg);
        // scope 生命周期锚（裸 spawn detach 语义等价）；克隆体供 UDP 分支嵌套 spawn
        let task_ctx = Arc::clone(&plugin_ctx);
        let xudp_manager = xudp_manager.clone();
        plugin_ctx
            .spawn_conn(async move {
                serve_mixed_conn_with_xudp(
                    stream,
                    peer,
                    socks_cfg,
                    http_cfg,
                    handshake_timeout,
                    udp_idle,
                    handler,
                    task_ctx,
                    xudp_manager,
                )
                .await
            })
            .at_shutdown("mixed conn");
    }
}

/// mixed 单连接处理：首字节 0x05/0x04 → SOCKS 握手；ASCII 字母 → HTTP 代理。
///
/// 与传输层解耦——TCP（`PeekAhead<MaybeTcpMaskConn<TcpStream>>`，socket peek
/// 嗅探）与 UDS（`PeekAhead<Box<dyn Connection>>`，预读 1 字节回放）共用同一份
/// 复合栈。依据：Go `proxy/socks/server.go:38-43` 的 httpServer 与传输层无关
/// （`proxyman/inbound/worker.go` 一律把 `net.Conn` 交给它），故 UDS 上的 socks
/// 端口同样服务 HTTP 代理。
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_mixed_conn_with_xudp<S>(
    mut stream: PeekAhead<S>,
    peer: std::net::SocketAddr,
    socks_cfg: Arc<ServerConfig>,
    http_cfg: Arc<HttpServerConfig>,
    handshake_timeout: Option<std::time::Duration>,
    udp_idle: std::time::Duration,
    handler: Arc<dyn xray_app_dispatcher::DispatchHandler>,
    ctx: Arc<PluginContext>,
    xudp_manager: Option<Arc<xray_mux::session::XUDPManager>>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static + InboundConnMeta,
{
    // 1 字节 sniff(带超时避免恶意 client 占资源)
    let mut sniff = [0u8; 1];
    let read_res = match handshake_timeout {
        Some(d) => tokio::time::timeout(d, stream.peek(&mut sniff)).await,
        None => Ok(stream.peek(&mut sniff).await),
    };
    let n = match read_res {
        Ok(Ok(n)) => n,
        _ => return,
    };
    if n == 0 {
        return;
    }
    if sniff[0] == 0x05 || sniff[0] == 0x04 {
        // SOCKS 路径（0x05 = SOCKS5 / 0x04 = SOCKS4；握手与 sniff/http
        // 段共用同一限时）。版本分派在库层 `socks_handshake` 内按首字节
        // 完成（Go `handshake4`/`handshake5` 同款），此处只做入口分流。
        // bd hzjgv D-9：CONNECT 回复的 BND 回本端地址（Go `inbound.Gateway`）
        let gateway = stream.inbound_local();
        let hs_fut = socks_handshake_with_identity(&mut stream, &socks_cfg, gateway);
        let hs = match handshake_timeout {
            Some(d) => match tokio::time::timeout(d, hs_fut).await {
                Ok(r) => r,
                Err(_) => return,
            },
            None => hs_fut.await,
        };
        match hs {
            Ok((SocksRequest::TcpConnect(addr), email)) => {
                let dest = socks_addr_to_destination(&addr, Network::TCP);
                // bd 2b1c：access 带 from（process/source 规则 + access log 来源）；
                // 认证用户名 → email（Go server.go:131-132 写入 AccessMessage.Email）。
                let access =
                    socks_access_identity(http_inbound_access(&stream, peer), &socks_cfg, &email);
                // 拆流按连接类型分发（裸 TCP → readv 聚合读；mask 生效 →
                // 顺序读，见 InboundConnMeta）
                let (reader, writer) = stream.into_link_io();
                let link = Link::new(reader, writer);
                if is_mux_destination(&dest) {
                    // W4 面 6：carrier 归 arm scope（与 inbound 同寿命）。
                    ctx.spawn(handle_mux_inbound_link(
                        link,
                        handler,
                        None,
                        xudp_manager.clone(),
                        None,
                    ))
                    .at_shutdown("mixed mux carrier");
                } else {
                    let _ = handler.dispatch_with_access(&dest, link, access).await;
                }
            },
            Ok((SocksRequest::UdpAssociate { request, socket, .. }, email)) => {
                // UDP relay：spawn pump + 保持 TCP 控制连接（对齐 Go server.go
                // UDP 语义——此前丢弃 relay socket = 假成功，bd csya）
                let udp_handler = Arc::clone(&handler);
                // 来源过滤（bd wq16g）：只接受客户端地址，其余来源丢弃
                let temp_udp = temp_udp_relay(socket, &request, peer);
                let level = socks_cfg.user_level;
                let relay = ctx
                    .spawn(async move {
                        let _ = handle_udp_associate(temp_udp, udp_handler, udp_idle, email, level)
                            .await;
                    })
                    .at_shutdown_handle("mixed udp associate relay");
                // 控制连接持续排空直到真实 EOF/错误（Go `handleUDP` 的
                // `io.Copy(buf.DiscardBytes, c)`）：控制通道上的任意字节不得终止
                // relay，只有控制连接关闭才结束（GH #510）。
                let mut drop_buf = [0u8; 64];
                loop {
                    match stream.read(&mut drop_buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => continue,
                    }
                }
                if let Some(relay) = relay {
                    relay.abort();
                }
            },
            Err(e) => tracing::debug!(error = %e, "mixed socks handshake failed"),
        }
    } else if sniff[0].is_ascii_alphabetic() {
        // HTTP 路径(简化版:仅 CONNECT + plain,无 mux 派生)
        // keep-alive 回环（对齐 serve_http）：首包已 peek 判定为 HTTP，
        // 第二轮起直接读下一请求头，不再 sniff；CONNECT 升级即终结循环。
        loop {
            let handshake_fut = http_server_handshake(&mut stream, &http_cfg);
            let hs = match handshake_timeout {
                Some(d) => match tokio::time::timeout(d, handshake_fut).await {
                    Ok(r) => r,
                    // 超时/失败收尾先排空（Windows 防 RST 丢已写响应）
                    Err(_) => {
                        http_graceful_close(&mut stream).await;
                        return;
                    },
                },
                None => handshake_fut.await,
            };
            let hs = match hs {
                Ok(v) => v,
                Err(_) => {
                    http_graceful_close(&mut stream).await;
                    return;
                },
            };
            // bd 2b1c：access 带 from（process/source 规则 + access log 来源）；
            // 认证身份与 userLevel 一并挂上（Go server.go:94,96-98,127）
            let access = http_access_identity(http_inbound_access(&stream, peer), &http_cfg, &hs);
            if !hs.method.eq_ignore_ascii_case("CONNECT") {
                // P1-1：此分支此前只处理一个请求就断连，与响应头写出的
                // keep-alive 承诺矛盾；plain 处置语义与 serve_http 同款。
                match handle_plain_http(&mut stream, &hs, Arc::clone(&handler), access).await {
                    PlainOutcome::NextRequest => continue,
                    PlainOutcome::Close => {
                        http_graceful_close(&mut stream).await;
                        return;
                    },
                }
            }
            let dest = hs.dest;
            let (reader, writer) = stream.into_link_io();
            let link = Link::new(reader, writer);
            if is_mux_destination(&dest) {
                // W4 面 6：carrier 归 arm scope（与 inbound 同寿命）。
                ctx.spawn(handle_mux_inbound_link(link, handler, None, xudp_manager.clone(), None))
                    .at_shutdown("socks mux carrier");
            } else {
                let _ = handler.dispatch_with_access(&dest, link, access).await;
            }
            return;
        }
    } else {
        tracing::debug!(first_byte = sniff[0], "mixed: unknown first byte, closing");
    }
}

/// HTTP proxy inbound 服务入口。
///
/// 接受连接 → http_server_handshake → CONNECT 隧道 dispatch 或 plain HTTP 代理转发。
/// plain HTTP 按响应可定界性与客户端 close 语义回循环读下一请求（keep-alive
/// 复用，Go `Start` 循环）；CONNECT 隧道仍一次即终结。`handshake_timeout` 对应
/// Go `proxy/http/server.go:112`
/// `conn.SetReadDeadline(policy().Timeouts.Handshake)`（policy 来自
/// `ForLevel(UserLevel)`，见 spawn_one_inbound http 分支）；None 时不限时。
pub async fn serve_http(
    listener: InboundTcpListener,
    ohm: Arc<SimpleOhm>,
    config: Arc<HttpServerConfig>,
    handshake_timeout: Option<std::time::Duration>,
    plugin_ctx: Arc<PluginContext>,
) -> std::io::Result<()> {
    serve_http_with_xudp(listener, ohm, config, handshake_timeout, plugin_ctx, None).await
}

/// GH #710：带所属 Instance XUDP 管理器的 HTTP 入站入口（inline mux.cool 路径）。
pub async fn serve_http_with_xudp(
    listener: InboundTcpListener,
    ohm: Arc<SimpleOhm>,
    config: Arc<HttpServerConfig>,
    handshake_timeout: Option<std::time::Duration>,
    plugin_ctx: Arc<PluginContext>,
    xudp_manager: Option<Arc<xray_mux::session::XUDPManager>>,
) -> std::io::Result<()> {
    let handler = ohm
        .get_default_handler()
        .ok_or_else(|| std::io::Error::other("no default outbound handler registered"))?;
    tracing::info!(addr = %listener.local_addr()?, "http proxy inbound listening");
    loop {
        // finalmask.tcp：accept 后立即套上（mask 在 HTTP 握手之前）
        let (stream, peer) = match listener.accept_masked().await {
            Ok(v) => v,
            Err(e) => {
                log_and_backoff_accept("http accept failed", &e).await;
                continue;
            },
        };
        let handler = Arc::clone(&handler);
        let config = Arc::clone(&config);
        // scope 生命周期锚（裸 spawn detach 语义等价）
        let task_ctx = Arc::clone(&plugin_ctx);
        let xudp_manager = xudp_manager.clone();
        plugin_ctx
            .spawn_conn(async move {
                let ctx = task_ctx;
                // 缓冲读器归连接（Go `bufio.NewReaderSize(readerOnly{conn}, buf.Size)`）：
                // 请求头块读多出来的字节属于请求体 / 下一请求 / CONNECT 隧道，必须随
                // 同一个读器交给后续阶段（bd y5cy9；`into_link_io` 已处理 peeked 非空）。
                let mut stream = PeekAhead::new(stream);
                // Go Process 的 Start 循环：keep-alive 连接逐请求回环读请求头。
                loop {
                    // 1. handshake（按 userLevel 对应 policy 的 handshake 超时限制，
                    // 超时即断开——对应 Go SetReadDeadline 到期后 ReadRequest 超时错误；
                    // Go 每轮回到 Start 重设 deadline，这里每轮请求头读取都限时）
                    let handshake_fut = http_server_handshake(&mut stream, &config);
                    let hs = match handshake_timeout {
                        Some(d) => match tokio::time::timeout(d, handshake_fut).await {
                            Ok(r) => r,
                            Err(_) => {
                                tracing::debug!("http handshake timeout, closing connection");
                                http_graceful_close(&mut stream).await;
                                return;
                            },
                        },
                        None => handshake_fut.await,
                    };
                    let hs = match hs {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::debug!(error = %e, "http handshake failed");
                            http_graceful_close(&mut stream).await;
                            return;
                        },
                    };
                    // 2. Plain HTTP proxy（GET/POST 等）
                    // bd 2b1c：access 必须带 from（process/source 规则 + access log 来源）；
                    // 认证身份与 userLevel 一并挂上（Go server.go:94,96-98,127）
                    let access =
                        http_access_identity(http_inbound_access(&stream, peer), &config, &hs);
                    if !hs.method.eq_ignore_ascii_case("CONNECT") {
                        // ft58 S1 keep-alive：成功转发后不关连接，按响应可定界性与客户端
                        // close 语义回循环读下一请求（Go server.go Start + errWaitAnother；
                        // 连接语义为 HTTP/1.1 默认 keep-alive，客户端 close token 收尾关闭）。
                        // 本改动将由 xray-frame HTTP 插件化继承，届时按插件形态调整。
                        match handle_plain_http(&mut stream, &hs, Arc::clone(&handler), access)
                            .await
                        {
                            PlainOutcome::NextRequest => continue,
                            PlainOutcome::Close => {
                                http_graceful_close(&mut stream).await;
                                return;
                            },
                        }
                    }
                    // 3. CONNECT：拆 stream → Link → dispatch（隧道内不再是 HTTP 请求
                    // 边界，隧道结束即关连接，不回循环——对齐 Go handleConnect return）
                    let dest = hs.dest;
                    let (reader, writer) = stream.into_link_io();
                    let link = Link::new(reader, writer);
                    // zx7: mux.cool dest 转给 mux ServerWorker（stub）
                    if is_mux_destination(&dest) {
                        tracing::info!(
                            "http: mux.cool destination detected, spawning mux inbound handler"
                        );
                        // W4 面 6：carrier 归 arm scope（与 inbound 同寿命）。
                        ctx.spawn(handle_mux_inbound_link(
                            link,
                            handler,
                            None,
                            xudp_manager.clone(),
                            None,
                        ))
                        .at_shutdown("http mux carrier");
                        return;
                    }
                    let _ = handler.dispatch_with_access(&dest, link, access).await;
                    return;
                }
            })
            .at_shutdown("http conn");
    }
}

/// HTTP/mixed inbound 连接元数据 → AccessContext。
///
/// bd 2b1c：此前 HTTP 路径 dispatch 不带 access，from 为空 → process/source
/// 规则永不命中、access log 缺来源。socks 分支同款见 [`serve_mixed_conn`]。
fn http_inbound_access<S: InboundConnMeta>(
    stream: &S,
    peer: std::net::SocketAddr,
) -> xray_app_dispatcher::AccessContext {
    let conn = stream.splice_raw_clone().map(Arc::new);
    xray_app_dispatcher::AccessContext {
        from: peer.to_string(),
        local: stream.inbound_local().map(|a| a.to_string()).unwrap_or_default(),
        conn,
        // mask 生效时 wire 已非明文（raw fd 克隆绕过解伪装链）→ 不可 splice
        can_splice_copy: if stream.is_raw_inbound() {
            xray_common::platform::splice::CAN_SPLICE_COPY_YES
        } else {
            xray_common::platform::splice::CAN_SPLICE_COPY_NEVER
        },
        ..Default::default()
    }
}

/// HTTP 认证身份挂进 access（Go `ProcessWithFirstbyte`：`inbound.Name = "http"`
/// 与 `inbound.User.Level = config.UserLevel` 无条件设置，认证成功后再
/// `inbound.User.Email = user`——proxy/http/server.go:94,96-98,127）。匿名连接
/// 同样带配置层级：dispatcher 的 `ForLevel(level)` 决定会话 pipe 容量/idle，
/// 与是否认证无关（此前恒 0 ⇒ 按 level 配的会话策略静默失效）。
fn http_access_identity(
    mut access: xray_app_dispatcher::AccessContext,
    config: &HttpServerConfig,
    hs: &HandshakeResult,
) -> xray_app_dispatcher::AccessContext {
    access.inbound_name = "http".to_string();
    access.level = config.user_level;
    access.email = hs.user.clone().unwrap_or_default();
    access
}

/// SOCKS 认证身份挂进 access（Go `server.go:66-67,131-132`：`Name="socks"`、
/// `User.Level = config.UserLevel`、认证成功 `User.Email = username`）。
/// 无认证（NoAuth/SOCKS4）email 为空串。
fn socks_access_identity(
    mut access: xray_app_dispatcher::AccessContext,
    config: &ServerConfig,
    email: &str,
) -> xray_app_dispatcher::AccessContext {
    access.inbound_name = "socks".to_string();
    access.level = config.user_level;
    access.email = email.to_string();
    access
}

/// plain HTTP keep-alive 连接处置（对应 Go `handlePlainHTTP` 返回值语义）。
enum PlainOutcome {
    /// 响应已完整回写且可定界、客户端未要求关闭 → 回循环读下一请求
    /// （Go `errWaitAnother` + `goto Start`）。
    NextRequest,
    /// 断链退出（协议错误/客户端断开/响应不可定界/close token）。
    Close,
}

/// 请求体形态（下一请求字节不得被吞——吞多吞少都流水线错位）。
enum RequestBodyPlan {
    None,
    Length(u64),
    Chunked,
}

/// 请求定界形态 + 转发用 headers（对齐 Go `fixLength`/`parseTransferEncoding`
/// 的请求走私加固）：
/// - HTTP/1.0 的 `Transfer-Encoding` 一律删除并忽略（Go `transfer.go:631-641`
///   `parseTransferEncoding`：先 `delete(t.Header,"Transfer-Encoding")`，再 `if
///   !t.protoAtLeast(1,1) { return nil }`（Issue 12785）→ 1.0 请求按无 TE
///   定界正常转发；`xray-proxy-http` 侧同名规则（`server.rs` H10 分支）与之一致）；
/// - 多值 Content-Length 值不一致 / 非纯十进制 / 超 `i64::MAX` → Err（Go `ReadRequest` 报错 →
///   断链）；
/// - 值相同的重复 CL → 折叠为一条转发（Go dedupe，issue 16490）；
/// - chunked 生效 → 转发前删除 CL（RFC 9112 §6.3 中间件义务，即 Go `fixLength` 里的
///   `header.Del("Content-Length")`），防 CL.TE 走私。
fn plan_request_framing(
    headers: &HashMap<String, Vec<String>>,
    http_version: HttpVersion,
) -> Result<(RequestBodyPlan, HashMap<String, Vec<String>>), ()> {
    let mut forward = headers.clone();
    if http_version == HttpVersion::H10 {
        forward.remove("transfer-encoding");
    }
    // TE 语法共用 `xray-proxy-http` 的严格判定（Go `parseTransferEncoding`）：
    // 只认单个 `chunked`；多值 / 编码栈 / 未知编码整条拒（Go 走私敏感面）。
    let chunked = parse_transfer_encoding(&forward, http_version).map_err(|_| ())?;
    let content_length = framed_content_length(&forward)?;
    if chunked {
        forward.remove("content-length");
        return Ok((RequestBodyPlan::Chunked, forward));
    }
    let Some(length) = content_length else { return Ok((RequestBodyPlan::None, forward)) };
    if let Some(values) = forward.get_mut("content-length") {
        // 值一致性已由 framed_content_length 校验 → 折叠为一条
        values.truncate(1);
    }
    Ok((RequestBodyPlan::Length(length), forward))
}

/// Content-Length 语义值（请求/响应共用）。对齐 Go `parseContentLength`：纯十进制、
/// 无符号、≤ `i64::MAX`（Go `ParseUint(…, 63)`）；多个头值必须一致（RFC 7230
/// §3.3.2 走私加固，不一致即拒）。缺失 → `Ok(None)`。
fn framed_content_length(headers: &HashMap<String, Vec<String>>) -> Result<Option<u64>, ()> {
    let Some(values) = headers.get("content-length") else { return Ok(None) };
    let mut length: Option<u64> = None;
    for value in values {
        let parsed = parse_content_length_value(value)?;
        if length.is_some_and(|prev| prev != parsed) {
            return Err(());
        }
        length = Some(parsed);
    }
    Ok(length)
}

/// 单个 Content-Length 值。Go `strconv.ParseUint(value, 10, 63)` 等价：空串 /
/// 带符号 / 非数字 / 超 `i64::MAX` 全拒（`str::parse::<u64>` 恰好接受 `+5`，
/// 故先逐字节校验数字）。
fn parse_content_length_value(value: &str) -> Result<u64, ()> {
    let value = value.trim();
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    match value.parse::<u64>() {
        Ok(n) if n <= i64::MAX as u64 => Ok(n),
        _ => Err(()),
    }
}

/// plain HTTP 读上游响应失败/响应头非法的 503（对齐 Go handlePlainHTTP 503 分支：
/// Close=true + 双 close 头 + Content-Length 0；字节与 xray-proxy-http server.rs
/// 同名常量一致）。
const RESPONSE_SERVICE_UNAVAILABLE: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\n\
    Connection: close\r\n\
    Proxy-Connection: close\r\n\
    Content-Length: 0\r\n\r\n";

/// 上游响应头解析结果。
struct ResponseHead {
    /// 原始状态行（回写时原样保留）。
    status_line: String,
    code: u16,
    /// headers（key 全小写，同名多值保留）。
    headers: HashMap<String, Vec<String>>,
    /// 头块之后已到达的 body 前缀（pipe 按块到达，头后多余字节不可丢弃）。
    leftover: Vec<u8>,
}

const MAX_RESPONSE_HEAD_BYTES: usize = 64 * 1024;

/// 处理 plain HTTP 代理请求（GET/POST 等），keep-alive 语义。
///
/// 对应 Go `proxy/http/server.go::handlePlainHTTP`。每请求经 dispatch 拨一条新
/// 上游链路（Go `Dispatch` per request），转发头强制 `connection: close`（上游
/// 响应完即关）。请求体按 Content-Length / chunked 边界精确转发（多余字节属
/// 下一请求）；响应按可定界性回写连接语义头：Content-Length 定界或无 body
/// （HEAD/204/304）→ 可续连（Go `response.ContentLength >= 0` 分支）；chunked /
/// close 定界 → close 头断链（Go `response.Close = true`）。返回是否回循环。
async fn handle_plain_http<S>(
    client: &mut S,
    hs: &HandshakeResult,
    handler: Arc<dyn DispatchHandler>,
    access: xray_app_dispatcher::AccessContext,
) -> PlainOutcome
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    use xray_buf::io::{Reader as BufReader, Writer as BufWriter};

    // 1. 转发请求构建（绝对 URL → 相对 path，移除 hop-by-hop headers，强制 close）
    let (body_plan, mut forward_headers) = match plan_request_framing(&hs.headers, hs.http_version)
    {
        Ok(plan) => plan,
        Err(()) => {
            tracing::debug!("http: malformed Content-Length/Transfer-Encoding, closing connection");
            return PlainOutcome::Close;
        },
    };
    let path = extract_request_path(&hs.target);
    // Go `handlePlainHTTP`：`request.Host = request.URL.Host`（绝对 URI 的 host
    // 优先，origin-form 时即 Host 头）→ 转发请求的 Host 头用同一个值。
    if let Some(host) = resolve_request_host(&hs.target, &forward_headers) {
        forward_headers.insert("host".into(), vec![host]);
    }
    // GH #606：转发头的 TE 由**同一** body 定界判定驱动（`plan_request_framing`
    // 已按 Go `parseTransferEncoding` 严格拒非法编码），不得二次猜。
    let request_chunked = matches!(body_plan, RequestBodyPlan::Chunked);
    let request_head =
        build_forwarded_request(&hs.method, &path, &forward_headers, request_chunked);

    // 2. 创建 pipe 对，dispatch：生产 DefaultDispatcher::dispatch_link 内部 spawn
    //    后台任务后立即返回（link 由后台持有）；no-handler/后台 dial 失败表现为 下行零字节结束 →
    //    下方统一回 503 兜底。
    let (up_r, mut up_w) = xray_buf::pipe::new();
    let (mut dn_r, dn_w) = xray_buf::pipe::new();
    let link =
        Link::new(Box::new(up_r) as Box<dyn BufReader>, Box::new(dn_w) as Box<dyn BufWriter>);
    let dest = hs.dest.clone();
    // plain HTTP 的响应语义（Go 式头重建 + 可定界 keep-alive 判定）要求响应流经
    // 本函数的下行 pipe。AccessContext.conn/can_splice_copy 是连接粒度元数据（为
    // socks/CONNECT 隧道 leg 挂上）；本 leg 已接管客户端流（请求头重写 + 响应头
    // 重建），若放行 splice，Linux 上 DialBridge 下行零拷贝直达客户端 raw fd、
    // 抢在 pipe 之前——客户端收到裸响应 + 本函数读 pipe EOF 回写寄生 503（CI
    // parser-parity H 系 fwd 用例全红根因；Windows 泵未编译恒走 pipe，无此分裂）。
    let access = xray_app_dispatcher::AccessContext {
        conn: None,
        can_splice_copy: xray_common::platform::splice::CAN_SPLICE_COPY_NEVER,
        ..access
    };
    handler.dispatch_with_access(&dest, link, access).await;

    let (mut client_read, mut client_write) = tokio::io::split(client);

    // 3. requestDone：头 + 请求体边界精确转发
    // GH #607（Go `task.Run(requestDone, responseDone)`）：请求体泵与上游响应读
    // **并发**——`Expect: 100-continue` 时客户端持 body 等上游 1xx，串行转发会让
    // 两侧互等（1xx 转发只在响应阶段发生，而响应阶段要等 body 转完）。
    let mut response_started = false;
    let mut request_future =
        Box::pin(forward_request_phase(&mut client_read, &mut up_w, &request_head, body_plan));
    let mut response_future =
        Box::pin(relay_response_phase(&mut dn_r, &mut client_write, hs, &mut response_started));
    let mut request_upstream_failed = false;
    let outcome = tokio::select! {
        request = &mut request_future => match request {
            Ok(()) => response_future.as_mut().await,
            // 客户端侧读失败（body 长度不符 / 客户端断开）→ Go `http.ReadRequest`
            // 失败语义：断链不回响应。
            Err(RequestForwardError::Client(err)) => {
                tracing::debug!(error = %err, "http: client request read failed, closing connection");
                PlainOutcome::Close
            },
            // 上游侧写失败（上游已断开 / 拨号失败）→ 503 收尾：响应泵尚未写出
            // 任何字节时由下方统一补（已开始写则不污染单响应流）。
            Err(RequestForwardError::Upstream(err)) => {
                tracing::debug!(error = %err, "http: upstream write failed, replying 503");
                request_upstream_failed = true;
                PlainOutcome::Close
            },
        },
        // 响应先结束（上游提前回最终响应）：请求体残余仍泵完——Go 的 task.Run
        // 同样等两侧；响应已可定界且客户端要求 keep-alive 才复用连接。
        outcome = &mut response_future => match request_future.as_mut().await {
            Ok(()) => outcome,
            Err(_) => PlainOutcome::Close,
        },
    };
    // 释放两个泵对 client_write / up_w 的借用后再收尾。
    drop(request_future);
    drop(response_future);
    if request_upstream_failed && !response_started {
        let _ = client_write.write_all(RESPONSE_SERVICE_UNAVAILABLE).await;
    }
    // 4. 上游写侧的半关**推迟到响应阶段结束之后**（Go `handlePlainHTTP` 写完 request 不半关；`defer
    //    common.Close(link.Writer)` 在响应读完后才关）。请求发完立刻 `shutdown(SHUT_WR)` 会让不少
    //    CDN 判 "请求未完成"直接关连接不回响应（bd os438：微信图床 503）。
    up_w.shutdown();
    outcome
}

/// 请求转发阶段的失败来源（决定回 503 还是断链）。
#[derive(Debug)]
enum RequestForwardError {
    /// 客户端侧读失败（请求体长度不符 / 客户端中途断开）。
    Client(std::io::Error),
    /// 上游侧写失败（上游已关闭 / 拨号失败）。
    Upstream(std::io::Error),
}

/// 上行阶段：转发请求头 + 请求体（CL 定长 / chunked 逐帧校验，到边界即止）。
/// 客户端中途断开/坏帧 → [`RequestForwardError::Client`]；上游写失败 →
/// [`RequestForwardError::Upstream`]（两者处置不同：断链 vs 503）。
async fn forward_request_phase<R>(
    client_read: &mut R,
    up_w: &mut xray_buf::pipe::Writer,
    request_head: &[u8],
    body_plan: RequestBodyPlan,
) -> Result<(), RequestForwardError>
where
    R: AsyncRead + Unpin,
{
    pipe_write_all(up_w, request_head).await.map_err(RequestForwardError::Upstream)?;
    match body_plan {
        RequestBodyPlan::None => {},
        RequestBodyPlan::Length(n) => relay_exact_request_body(client_read, up_w, n).await?,
        RequestBodyPlan::Chunked => {
            // GH #613：chunk 帧语法与 `xray-proxy-http` 入站共用同一 relay，严格度
            // 不得分叉。写失败归上游侧（503），其余（客户端断流 / 坏帧）归客户端侧。
            let mut sink = PipeChunkSink { pipe: up_w, failed: false };
            if let Err(e) = relay_chunked_frames(client_read, &mut sink).await {
                return Err(if sink.failed {
                    RequestForwardError::Upstream(e)
                } else {
                    RequestForwardError::Client(e)
                });
            }
        },
    }
    Ok(())
}

/// 下行阶段：读响应头（1xx 透传 / 101 切协议）→ 按可定界性与客户端 close 语义
/// 回写头 + 精确透传 body。零字节断流 / 头非法 / CL·TE 非法 → 503 兜底
/// （Go responseDone err 分支）。
///
/// `response_started` 在任何客户端字节写出前置位——请求泵失败时据此决定还能否
/// 补 503（单响应流不得被二次响应污染）。
async fn relay_response_phase<W>(
    dn_r: &mut xray_buf::pipe::Reader,
    client_write: &mut W,
    hs: &HandshakeResult,
    response_started: &mut bool,
) -> PlainOutcome
where
    W: AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    let Some(head) = read_response_head(dn_r, client_write, response_started).await else {
        // Go `responseDone` err 分支：读响应失败（上游拨号失败/断流/头非法）→ 503。
        tracing::debug!(target = %hs.target, "http: no usable upstream response, replying 503");
        *response_started = true;
        let _ = client_write.write_all(RESPONSE_SERVICE_UNAVAILABLE).await;
        return PlainOutcome::Close;
    };

    // 101 Switching Protocols：协议已切换，头块原样交客户端（Upgrade /
    // Connection: Upgrade 是切换的必需语义，RFC 7230 §6.7，不得当 hop-by-hop
    // 剥掉），随后是裸隧道字节流直至任一端断开（无 HTTP 定界语义）。
    if head.code == 101 {
        *response_started = true;
        if client_write.write_all(&serialize_raw_response_head(&head)).await.is_err() {
            return PlainOutcome::Close;
        }
        let _ = copy_until_eof_from_pipe(dn_r, client_write, head.leftover).await;
        return PlainOutcome::Close;
    }

    // GH #606：响应侧 TE 与入站/请求侧共用同一严格判定；版本取自响应状态行
    // ——HTTP/1.0 响应按 Go `parseTransferEncoding` 忽略该头（删头、按 CL/close
    // 定界），不是拒绝也不是按 chunked 读体。
    let response_version =
        parse_http_version(head.status_line.split(' ').next().unwrap_or_default());
    let (content_length, chunked) = match (
        framed_content_length(&head.headers),
        parse_transfer_encoding(&head.headers, response_version),
    ) {
        (Ok(content_length), Ok(chunked)) => (content_length, chunked),
        // 与请求侧同款走私加固：多值 CL 不一致 / 非法值 / 非法 TE → 503
        _ => {
            *response_started = true;
            let _ = client_write.write_all(RESPONSE_SERVICE_UNAVAILABLE).await;
            return PlainOutcome::Close;
        },
    };

    // 可定界 = CL 合法声明（含 leftover 不超长——上游超额多发即协议违规不可续）
    // 或无 body（HEAD/204/304）；chunked / close 定界不可续
    let bodyless = hs.method == "HEAD" || head.code == 204 || head.code == 304;
    let cl_ok = content_length.is_none_or(|n| head.leftover.len() as u64 <= n);
    let reusable = !chunked && cl_ok && (bodyless || content_length.is_some());
    // Go `response.ContentLength`（readTransfer/fixLength 语义）：chunked → -1；
    // HEAD → 声明的 CL（无则 0）；204/304 → 0；其余 → 声明的 CL（无则 -1）。
    // `>= 0` ⇔ Go 回 keep-alive 三头且 `response.Close = false`。
    let effective_cl: Option<u64> = if chunked {
        None
    } else if bodyless {
        Some(if hs.method == "HEAD" { content_length.unwrap_or(0) } else { 0 })
    } else {
        content_length
    };
    // 响应头的连接语义只看**响应自身**（Go `response.ContentLength >= 0` →
    // keep-alive 三头），与请求的 Connection 头无关。
    let response_keep_alive = reusable;
    // 客户端连接复用（Go `Process`）：只要请求带 `Proxy-Connection: keep-alive`
    // 且响应可定界（Go `result == errWaitAnother`）就回循环读下一请求
    // ——Go 实测：同时带 `Connection: close` 也照样复用（Go 只看 Proxy-Connection）。
    let reuse_connection = response_keep_alive && request_keep_alive(&hs.headers);
    let head_bytes = serialize_go_response_head(
        &head.status_line,
        head.code,
        &head.headers,
        effective_cl,
        chunked,
    );
    *response_started = true;
    if client_write.write_all(&head_bytes).await.is_err() {
        return PlainOutcome::Close;
    }

    let body_ok = if bodyless {
        true
    } else if let (false, Some(n)) = (chunked, content_length) {
        // CL 定界：精确转发 n 字节（Go `response.Body` = LimitReader(r, n)）
        copy_exact_n_from_pipe(dn_r, client_write, n, head.leftover).await.is_ok()
    } else if chunked {
        // chunked：逐帧校验后转发到终止块（Go 经 chunkedReader 读 body，坏帧 →
        // io.Copy 失败断链）；终止块之后的字节不属于本响应，不下发。
        let mut source = PipeChunkSource { buf: head.leftover, pos: 0, pipe: &mut *dn_r };
        match relay_chunked_frames(&mut source, client_write).await {
            Ok(()) => true,
            Err(err) => {
                tracing::debug!(
                    error = %err,
                    "http: malformed upstream chunked body, closing connection"
                );
                false
            },
        }
    } else {
        // close 定界：转发头已带 connection: close，上游回完即关，透传到断流为止
        copy_until_eof_from_pipe(dn_r, client_write, head.leftover).await.is_ok()
    };
    if body_ok && reuse_connection { PlainOutcome::NextRequest } else { PlainOutcome::Close }
}

/// 从客户端定长转发 n 字节请求体到上游 pipe。提前 EOF → Err（静默截断不可接受）。
async fn relay_exact_request_body<R>(
    client_read: &mut R,
    up_w: &mut xray_buf::pipe::Writer,
    mut remaining: u64,
) -> Result<(), RequestForwardError>
where
    R: AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 8192];
    while remaining > 0 {
        let want = buf.len().min(remaining as usize);
        let read = client_read.read(&mut buf[..want]).await.map_err(RequestForwardError::Client)?;
        if read == 0 {
            return Err(RequestForwardError::Client(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "client closed mid request body",
            )));
        }
        pipe_write_all(up_w, &buf[..read]).await.map_err(RequestForwardError::Upstream)?;
        remaining -= read as u64;
    }
    Ok(())
}

/// chunked 帧 relay 的上游 pipe 写侧适配（`xray-proxy-http` 的 [`ChunkSink`]）：
/// `xray_buf::pipe::Writer` 不实现 `AsyncWrite`，经 [`pipe_write_all`] 写入。
/// `failed` 标记写失败的归属——上游侧（503 收尾），区别于客户端断流 / 坏帧
/// （断链）。
struct PipeChunkSink<'a> {
    pipe: &'a mut xray_buf::pipe::Writer,
    failed: bool,
}

impl ChunkSink for PipeChunkSink<'_> {
    async fn write_chunk(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        pipe_write_all(self.pipe, bytes).await.inspect_err(|_| self.failed = true)
    }
}

/// chunked 帧 relay 的下行 pipe 读侧适配（[`ChunkSource`]）：响应头块捎带的
/// `leftover` 先行耗尽，其后按块读下行 pipe；块内多读的字节留在 `buf` 供后续读取。
/// pipe 关闭后读完 / 中断一律按 EOF（`Ok(0)`）上抛，由 relay 判定是否截断。
struct PipeChunkSource<'a> {
    buf: Vec<u8>,
    pos: usize,
    pipe: &'a mut xray_buf::pipe::Reader,
}

impl ChunkSource for PipeChunkSource<'_> {
    async fn read_chunk_data(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
            if let Ok(mb) = self.pipe.read_multi_buffer().await {
                for b in mb.iter() {
                    self.buf.extend_from_slice(b.bytes());
                }
            }
            if self.buf.is_empty() {
                return Ok(0);
            }
        }
        let take = out.len().min(self.buf.len() - self.pos);
        out[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
        self.pos += take;
        Ok(take)
    }
}

/// pipe 写入小片段（头行/CRLF 等）。
async fn pipe_write_all(up_w: &mut xray_buf::pipe::Writer, data: &[u8]) -> std::io::Result<()> {
    let mut mb = xray_buf::multi::MultiBuffer::new();
    mb.merge_bytes(data);
    up_w.write_multi_buffer(mb)
        .await
        .map_err(|_| std::io::Error::other("upstream pipe write failed"))
}

/// 解析头块（不含结尾空行）为 (归一化状态行, 状态码, headers)。状态行按 Go
/// `http.ReadResponse` 严格解析（版本 token + 恰好 3 位状态码），坏头行（无冒号 /
/// 空名 / 控制字节）整条响应作废走 503——与入站/出站 CONNECT 共用
/// `xray-proxy-http` 的同一解析器，三处严格度不得分叉（GH #614）。
///
/// 字节→String 走 Latin-1（[`latin1_decode`]）：响应头值可以是任意字节（Go 全程按
/// 字节），`from_utf8_lossy` 会把非 UTF-8 值换成 U+FFFD 再被回写放大（bd t3lzr 残余）。
/// 回写侧（[`serialize_go_response_head`] / [`serialize_raw_response_head`]）用
/// [`latin1_encode`] 原样还原。
fn parse_head_block(block: &[u8]) -> Option<(String, u16, HashMap<String, Vec<String>>)> {
    parse_response_head_block(&latin1_decode(block)).ok()
}

/// 从下行 pipe 读响应头（字节精确，头后多余字节随 leftover 返回）。
/// 1xx 中间响应头块原样透传给客户端后继续读最终响应（对齐 Go
/// `readResponseAndHandle100Continue`）。零字节断流/头块超限/中途断流/状态行
/// 非法 → None（调用方 503 兜底）。
///
/// 头块预算（含终止符）严格 ≤ [`MAX_RESPONSE_HEAD_BYTES`]：缓冲填满仍未见
/// `\r\n\r\n` 即容量超限错误，绝不把已有字节当"头结束"（GH #608 类）。
async fn read_response_head<W>(
    dn_r: &mut xray_buf::pipe::Reader,
    client_write: &mut W,
    response_started: &mut bool,
) -> Option<ResponseHead>
where
    W: AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    let mut acc: Vec<u8> = Vec::with_capacity(1024);
    loop {
        // 终止符必须落在预算内（允许跨预算边界被检出的 4 字节窗口，但整块
        // 含终止符超预算即拒）。
        let search = acc.len().min(MAX_RESPONSE_HEAD_BYTES + 4);
        if let Some(head_end) = acc[..search].windows(4).position(|w| w == b"\r\n\r\n") {
            if head_end + 4 > MAX_RESPONSE_HEAD_BYTES {
                return None;
            }
            let (status_line, code, headers) = parse_head_block(&acc[..head_end])?;
            if (100..200).contains(&code) && code != 101 {
                // 1xx 中间响应（100-continue/102/103）：原样透传头块，继续读最终响应。
                // 101 是终态协议切换响应，不是中间响应——走上层裸隧道分支。
                *response_started = true;
                client_write.write_all(&acc[..head_end + 4]).await.ok()?;
                acc.drain(..head_end + 4);
                continue;
            }
            let leftover = acc[head_end + 4..].to_vec();
            return Some(ResponseHead { status_line, code, headers, leftover });
        }
        if acc.len() > MAX_RESPONSE_HEAD_BYTES {
            return None;
        }
        match dn_r.read_multi_buffer().await {
            Ok(mb) if !mb.is_empty() => {
                for b in mb.iter() {
                    acc.extend_from_slice(b.bytes());
                }
            },
            _ => return None, // 零字节断流 / pipe 中断
        }
    }
}

/// 101 头块原样回写（不过滤 hop-by-hop、不改连接语义头）：`Upgrade` 与
/// `Connection: Upgrade` 本身是协议切换的必要载荷（RFC 7230 §6.7），
/// 剥掉后客户端无法完成升级。
fn serialize_raw_response_head(head: &ResponseHead) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    // 头块内容来自 Latin-1 解码（[`parse_head_block`]）→ 按 Latin-1 还原原始字节。
    buf.extend_from_slice(&latin1_encode(&head.status_line));
    buf.extend_from_slice(b"\r\n");
    for (key, values) in &head.headers {
        for value in values {
            buf.extend_from_slice(&latin1_encode(key));
            buf.extend_from_slice(b": ");
            buf.extend_from_slice(&latin1_encode(value));
            buf.extend_from_slice(b"\r\n");
        }
    }
    buf.extend_from_slice(b"\r\n");
    buf
}

/// 定长透传响应 body：先写头块捎带的 leftover 前缀，再从 pipe 读满剩余。
/// 上游提前断流 → Err（静默截断不可接受）。
async fn copy_exact_n_from_pipe<W>(
    dn_r: &mut xray_buf::pipe::Reader,
    client_write: &mut W,
    n: u64,
    leftover: Vec<u8>,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    let mut remaining = n;
    let take = leftover.len().min(remaining as usize);
    client_write.write_all(&leftover[..take]).await?;
    remaining -= take as u64;
    while remaining > 0 {
        match dn_r.read_multi_buffer().await {
            Ok(mb) if !mb.is_empty() => {
                for b in mb.iter() {
                    let bytes = b.bytes();
                    let take = bytes.len().min(remaining as usize);
                    client_write.write_all(&bytes[..take]).await?;
                    remaining -= take as u64;
                    if remaining == 0 {
                        break;
                    }
                }
            },
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "upstream closed mid response body",
                ));
            },
        }
    }
    Ok(())
}

/// close 定界响应透传：leftover 前缀 + 读到断流为止
/// （转发头已带 connection: close，上游回完即关，EOF 即响应终点）。chunked 响应
/// 不走这里——逐帧校验见 [`relay_response_phase`]。
async fn copy_until_eof_from_pipe<W>(
    dn_r: &mut xray_buf::pipe::Reader,
    client_write: &mut W,
    leftover: Vec<u8>,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    if !leftover.is_empty() {
        client_write.write_all(&leftover).await?;
    }
    while let Ok(mb) = dn_r.read_multi_buffer().await {
        if mb.is_empty() {
            break;
        }
        let mut data = Vec::new();
        for b in mb.iter() {
            data.extend_from_slice(b.bytes());
        }
        if client_write.write_all(&data).await.is_err() {
            break;
        }
    }
    Ok(())
}

/// Dokodemo TCP inbound per-connection 目标解析选项。
///
/// 对应 Go `DokodemoDoor` 的 `rewriteAddress`/`rewritePort`/`portMap`/
/// `followRedirect` + streamSettings TLS（`tls.NewListener` 包裹）。
#[derive(Clone)]
pub struct DokodemoTcpOptions {
    /// 预定义目标（settings.address + settings.port，均可缺省 → `None`）。
    pub dest: Option<Destination>,
    /// 端口映射：监听端口字符串 → `"host:port"`（host/port 均可缺省）。
    /// 仅 `follow_redirect=false` 时生效。
    pub port_map: HashMap<String, String>,
    /// 跟随 iptables REDIRECT 原始目标（Linux `SO_ORIGINAL_DST`）+ TLS SNI 覆盖。
    pub follow_redirect: bool,
    /// TLS acceptor（streamSettings `security:tls` 时；后端 rustls / btls 由装配期选路）。
    pub tls: Option<Arc<xray_tls::inbound_acceptor::InboundTlsAcceptor>>,
    /// settings.userLevel → dispatch access level（Go `Process`：
    /// `inbound.User.Level = config.UserLevel`，dispatcher 据此 `ForLevel` 取会话策略）。
    pub user_level: u32,
}

/// 字符串解析为 [`Address`]：IPv4 → IPv6 → 域名。
fn parse_address_str(s: &str) -> Address {
    if let Ok(v4) = s.parse::<std::net::Ipv4Addr>() {
        Address::IPv4(v4)
    } else if let Ok(v6) = s.parse::<std::net::Ipv6Addr>() {
        Address::IPv6(v6)
    } else {
        Address::Domain(s.to_string())
    }
}

/// [`SocketAddr`] 的 IP 部分转 [`Address`]。
fn socketaddr_to_address(addr: SocketAddr) -> Address {
    match addr.ip() {
        std::net::IpAddr::V4(v4) => Address::IPv4(v4),
        std::net::IpAddr::V6(v6) => Address::IPv6(v6),
    }
}

/// Dokodemo TCP per-connection dest 解析。对应 Go `Process()` L79-136。
///
/// `follow_redirect=true` 优先级：
/// 1. `original_dst`（Linux `SO_ORIGINAL_DST`，iptables REDIRECT 透明代理）
/// 2. TLS 握手 SNI 覆盖 address（port 保持 rewrite 值，缺省 0；Go dokodemo.go:122-132， 仅在未被
///    original_dst 覆盖时）
///
/// 两者皆缺 → `None`：调用方拒连（对齐 Go dokodemo.go:137
/// `unable to get destination`）。FollowRedirect 分支**不回落 predefined
/// dest**——transparent 场景 predefined 拿不到原始目标时静默转发固定地址，
/// 排障方向被误导。
///
/// `follow_redirect=false`：predefined dest 回填（address 缺省 → 本机回环、
/// port 缺省 → 本地端口，Go dokodemo.go:86-100）+ `port_map`（:101-109）。
/// 返回 `None` = 无有效目标（仅 follow_redirect 且 original/SNI 皆缺时）。
fn resolve_dokodemo_tcp_dest(
    opts: &DokodemoTcpOptions,
    local_ip: Option<std::net::IpAddr>,
    local_port: Option<u16>,
    original_dst: Option<SocketAddr>,
    tls_sni: Option<&str>,
) -> Option<Destination> {
    if opts.follow_redirect {
        if let Some(orig) = original_dst {
            return Some(Destination::tcp(socketaddr_to_address(orig), Port::new(orig.port())));
        }
        // SNI 覆盖 address；port 基底 = rewrite port（Go：dest.Port 初值不变）。
        if let Some(sni) = tls_sni.filter(|s| !s.is_empty()) {
            let port = opts.dest.as_ref().map_or(0, |d| d.port().value());
            return Some(Destination::tcp(Address::Domain(sni.to_string()), Port::new(port)));
        }
        // 拿不到原始目标 → 拒连（Go dokodemo.go:137 unable to get destination）。
        return None;
    }
    // follow_redirect=false：rewrite 缺省回填（Go dokodemo.go:86-100）：
    // address → 本机回环（依监听地址族选 v4/v6），port → 本地监听端口。
    // Go `Process` 把 UNIX 流映射为 TCP 后再构造 dest；`network: "udp,unix"` 时
    // parse 出的 dest 是 UDP，流路径必须强制回 TCP。
    let mut dest = opts.dest.clone().map_or_else(
        || Destination::tcp(loopback_addr(local_ip), Port::new(0)),
        |d| Destination::tcp(d.address().clone(), d.port()),
    );
    if dest.port().value() == 0 {
        if let Some(lp) = local_port {
            dest = Destination::tcp(dest.address().clone(), Port::new(lp));
        }
    }
    // port_map：值 "host:port"，host/port 均可空（Go dokodemo.go:101-109，
    // SplitHostPort 错误已在 parse 阶段校验，此处容错跳过）。
    if let Some(lp) = local_port {
        if let Some(mapping) = opts.port_map.get(&lp.to_string()) {
            if let Some((host, port_str)) = mapping.rsplit_once(':') {
                if !port_str.is_empty() {
                    if let Ok(p) = port_str.parse::<u16>() {
                        dest = Destination::tcp(dest.address().clone(), Port::new(p));
                    }
                }
                let host = host.trim_start_matches('[').trim_end_matches(']');
                if !host.is_empty() {
                    dest = Destination::tcp(parse_address_str(host), dest.port());
                }
            }
        }
    }
    Some(dest)
}

/// rewrite address 缺省时的本机回环地址（Go dokodemo.go:91-96：依监听
/// 地址族选 127.0.0.1 / ::1）。
fn loopback_addr(local_ip: Option<std::net::IpAddr>) -> Address {
    match local_ip {
        Some(std::net::IpAddr::V6(_)) => Address::IPv6(std::net::Ipv6Addr::LOCALHOST),
        _ => Address::IPv4(std::net::Ipv4Addr::LOCALHOST),
    }
}

/// 连接元数据：目标解析所需的本地地址 / Linux 原始目标。
pub(crate) struct DokodemoConnMeta {
    pub(crate) local_ip: Option<std::net::IpAddr>,
    pub(crate) local_port: Option<u16>,
    pub(crate) original_dst: Option<SocketAddr>,
}

/// 处理一条 dokodemo 流连接（TCP / UDS 共用）：TLS（含 SNI 覆盖）→ 目标解析 →
/// Link 拼装 → dispatch（Go `DokodemoDoor.Process`）。
///
/// UDS 连接由 [`crate::arm_builders::inbound::unix_dokodemo_serve`] 以同一路径喂入
/// （Go `Network_UNIX` 在 `Process` 内映射为 `Network_TCP`，GH #586）。
pub(crate) async fn handle_dokodemo_conn<S>(
    stream: S,
    meta: DokodemoConnMeta,
    opts: DokodemoTcpOptions,
    access: xray_app_dispatcher::AccessContext,
    handler: Arc<dyn DispatchHandler>,
) where
    S: AsyncRead + AsyncWrite + Unpin + InboundConnMeta + Send + 'static,
{
    if let Some(acc) = opts.tls.clone() {
        // TLS 握手首包（ClientHello）读超时：静默连接占位防护
        // （Go SessionDefault Timeouts.Handshake=60s 同源）。
        match tokio::time::timeout(DEFAULT_HANDSHAKE_TIMEOUT, acc.accept(stream)).await {
            Ok(Ok(tls_stream)) => {
                // SNI 覆盖：握手完成后的 ClientHello server_name
                // （rustls ServerConnection::server_name / btls SslRef::servername）。
                let sni = tls_stream.server_name();
                match resolve_dokodemo_tcp_dest(
                    &opts,
                    meta.local_ip,
                    meta.local_port,
                    meta.original_dst,
                    sni,
                ) {
                    Some(dest) => {
                        let readbuf = tls_stream.readbuf_size();
                        let (read_half, write_half) = tokio::io::split(tls_stream);
                        // bd 2bw8f：按入站 TLS 报告容量建读器（rustls 64K / btls 16K）。
                        let link = Link::new(
                            new_reader_with_capacity(read_half, readbuf),
                            new_writer(write_half),
                        );
                        let _ = handler.dispatch_with_access(&dest, link, access).await;
                    },
                    None => tracing::warn!(
                        "dokodemo: no valid destination (followRedirect without original dst/SNI), rejecting connection (Go dokodemo.go:137)"
                    ),
                }
            },
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "dokodemo TLS accept failed");
            },
            Err(_) => {
                tracing::debug!("dokodemo TLS accept timeout");
            },
        }
    } else {
        match resolve_dokodemo_tcp_dest(
            &opts,
            meta.local_ip,
            meta.local_port,
            meta.original_dst,
            None,
        ) {
            Some(dest) => {
                // 拆流按连接类型分发（裸 TCP → readv 聚合读；mask/UDS → 顺序读）
                let (reader, writer) = stream.into_link_io();
                let link = Link::new(reader, writer);
                let _ = handler.dispatch_with_access(&dest, link, access).await;
            },
            None => tracing::warn!(
                "dokodemo: no valid destination (followRedirect without original dst/SNI), rejecting connection (Go dokodemo.go:137)"
            ),
        }
    }
}

/// Dokodemo-door inbound 服务入口（tdy / i09）。
///
/// 接受连接 → 按 [`DokodemoTcpOptions`] 解析目标 dest（predefined / port_map /
/// follow_redirect / TLS SNI）→ 拼装 Link → dispatch（dokodemo 无握手协议）。
///
/// 对应 Go `Process()`：TLS 由 listener 层包裹（`tls.NewListener`），SNI 在
/// follow_redirect 未被 SO_ORIGINAL_DST 覆盖时改写 dest.address。
pub async fn serve_dokodemo(
    listener: InboundTcpListener,
    ohm: Arc<SimpleOhm>,
    opts: DokodemoTcpOptions,
    plugin_ctx: Arc<PluginContext>,
) -> std::io::Result<()> {
    let handler = ohm
        .get_default_handler()
        .ok_or_else(|| std::io::Error::other("no default outbound handler registered"))?;
    // Go `Process`：`inbound.User = &MemoryUser{Level: config.UserLevel}` →
    // dispatcher `policy.ForLevel(inbound.User.Level)` 取会话策略
    //（timeouts/buffer）。level 0 = 默认档，与未配置时同行为（bd 307tw）。
    let access = xray_app_dispatcher::AccessContext {
        inbound_name: "dokodemo-door".to_string(),
        level: opts.user_level,
        ..xray_app_dispatcher::AccessContext::default()
    };
    tracing::info!(
        addr = %listener.local_addr()?,
        dest = ?opts.dest,
        follow_redirect = opts.follow_redirect,
        tls = opts.tls.is_some(),
        level = access.level,
        "dokodemo inbound listening"
    );
    // mask 生效时 conn 的 local_addr 随 TcpStream 进了 dyn 包装，拿不到：
    // 回退 listener 自身地址（wildcard bind 时略异于 conn 实际地址，够 port_map/
    // followRedirect 判定用）。
    // shortcut: masked + wildcard bind 的 local_addr 精度，等 MaybeTcpMaskConn 暴露
    // 地址再补。
    let listener_local = listener.local_addr().ok();
    loop {
        // finalmask.tcp：accept 后立即套上（mask 在 TLS 握手之前）
        let (stream, peer) = match listener.accept_masked().await {
            Ok(v) => v,
            Err(e) => {
                log_and_backoff_accept("dokodemo accept failed", &e).await;
                continue;
            },
        };
        let handler = Arc::clone(&handler);
        let opts = opts.clone();
        // per-connection access（level 来自 settings.userLevel，Go `inbound.User`；
        // from = accept 的对端源地址——Go dokodemo.go:139-144 `inbound.Name` +
        // access msg `From: conn.RemoteAddr()`（GH #583：此前 UDP 路径专有，
        // TCP 两条分支 TLS/裸流共用本上下文）。
        let access =
            xray_app_dispatcher::AccessContext { from: peer.to_string(), ..access.clone() };
        // 每连接任务归 conn 域（ConnScope::child_of(arm)，bd 34nb2）。
        let task_ctx = Arc::clone(&plugin_ctx);
        plugin_ctx
            .spawn_conn(async move {
                let _ctx = task_ctx;
                let conn_local =
                    stream.plain().and_then(|c| c.local_addr().ok()).or(listener_local);
                let local_ip = conn_local.map(|a| a.ip());
                let local_port = conn_local.map(|a| a.port());

                // follow_redirect：Linux 下从 accept 的 fd 查 SO_ORIGINAL_DST。
                // Go 由 TPROXY listener 在 transport 层写入 session ctx（Go dokodemo.go
                // L113-121），普通 listener 不查——无 ctx 即拒连。Rust 直连 socket 上
                // getsockopt 在内核 conntrack 跟踪回环/直连流量时"成功"返回 current dst
                // == 本端地址（未 NAT ⇒ original == current），恰为 listener 端口，
                // 会把普通连接误判成透明代理流量（CI ubuntu 首跑实证：dispatch 到
                // 127.0.0.1:<ephemeral>）。过滤 original == 本端地址：与 Go 普通
                // listener 无 OriginalDest 的可观测行为等价；真实 REDIRECT 的
                // original ≠ 本端不受影响。
                #[cfg(target_os = "linux")]
                let original_dst = if opts.follow_redirect {
                    use std::os::fd::AsRawFd;
                    // mask 生效时 fd 藏在 dyn 包装内（Go 侧 mask conn 同样丢了
                    // syscall.Conn）→ 拿不到原始目标，按无 OriginalDest 处理。
                    stream
                        .plain()
                        .and_then(|c| xray_transport::sockopt::get_original_dst(c.as_raw_fd()).ok())
                        .filter(|orig| Some(*orig) != conn_local)
                } else {
                    None
                };
                #[cfg(not(target_os = "linux"))]
                let original_dst: Option<SocketAddr> = None;

                handle_dokodemo_conn(
                    stream,
                    DokodemoConnMeta { local_ip, local_port, original_dst },
                    opts,
                    access,
                    handler,
                )
                .await;
            })
            .at_shutdown("dokodemo conn");
    }
}

/// Dokodemo-door UDP inbound 服务入口。
///
/// 对应 Go `Process()` 中 `network == UDP` 分支：数据报按 peer 源地址分桶到
/// per-peer [`UdpDispatchSession`]（Go `udp.Dispatcher` 会话模型），响应回发
/// 给产生它的会话的 peer——不再共享 last_peer（多客户端交错时回包串扰）。
///
/// 底层 socket 由 [`xray_transport::udp::hub::UdpHub`] 承载：
/// `follow_redirect=true` 时以 `ReceiveOriginalDestination` 监听（Linux 下
/// IP_TRANSPARENT + IP_RECVORIGDSTADDR，逐包携带原始目标，对应 Go
/// `HubReceiveOriginalDestination`），回包经 fakeudp 伪造源地址
/// （Go dokodemo.go:158-176 PacketWriter + fakeudp_linux.go）；非 Linux/
/// 未命中 TPROXY 时回包直接从监听 socket 发出（已知平台降级，对齐 Go
/// fakeudp_other.go）。
///
/// `dest`：predefined 目标（dokodemo 语义：固定目标；address/port 缺省时
/// 回填本机回环 + 本地端口，Go dokodemo.go:86-100）。
pub async fn serve_dokodemo_udp(
    bind_addr: SocketAddr,
    handler: Arc<dyn DispatchHandler>,
    dest: Option<Destination>,
    follow_redirect: bool,
    // finalmask.udp（bd 05js，Go udp/hub.go:61-62 FinalMask.ListenPacket；None = 未配置）
    udpmask: Option<xray_transport::finalmask::UdpmaskManager>,
    plugin_ctx: Arc<PluginContext>,
) -> std::io::Result<()> {
    use xray_transport::udp::hub::ReceiveOriginalDestination;
    let hub = xray_transport::udp::hub::UdpHub::listen(
        bind_addr,
        &[Box::new(ReceiveOriginalDestination(follow_redirect))],
        udpmask,
    )
    .await?;
    serve_dokodemo_udp_on(hub, handler, dest, 0, plugin_ctx).await
}

/// 已建 `UdpHub` 的 dokodemo UDP 服务循环（测试/组合入口）。
///
/// `user_level`：settings.userLevel → 会话 access level（Go `Process` 的
/// `inbound.User.Level`，UDP 与 TCP 同一来源）。
pub async fn serve_dokodemo_udp_on(
    hub: xray_transport::udp::hub::UdpHub,
    handler: Arc<dyn DispatchHandler>,
    dest: Option<Destination>,
    user_level: u32,
    plugin_ctx: Arc<PluginContext>,
) -> std::io::Result<()> {
    let local = hub.local_addr().ok();
    let local_port = local.as_ref().map(|a| a.port());
    let mut dest = dest
        .unwrap_or_else(|| Destination::udp(loopback_addr(local.map(|a| a.ip())), Port::new(0)));
    if dest.port().value() == 0 {
        if let Some(lp) = local_port {
            dest = Destination::udp(dest.address().clone(), Port::new(lp));
        }
    }
    tracing::info!(addr = ?local, dest = ?dest, "dokodemo UDP inbound listening");

    let (mut hub_rx, hub) = hub.split();
    // per-peer 会话表：首包建会话 task；空闲清扫复用 retain 模式（同 SS UDP
    // relay 的 sessions.retain，本表按 idle 时间判定，60s 对齐 Go udp
    // Dispatcher 的会话超时）。
    let mut peers: HashMap<SocketAddr, PeerSession> = HashMap::new();
    // W4 面 3：取时统一走 Budget::tokio()（Tokio 源内部 = tokio Instant，pause 可推进不变）。
    let mut cleanup_at = Budget::tokio().deadline(DOKODEMO_UDP_IDLE);
    // per-peer 会话构造（新 peer 与死条目替换共用，#131）：relay task 挂
    // plugin_ctx（①类托管），返回入队句柄。
    let spawn_peer_session = |peer: SocketAddr, dest_override: Option<Destination>| {
        let (tx, rx) = tokio::sync::mpsc::channel(DOKODEMO_UDP_PEER_QUEUE);
        let overridden = dest_override.is_some();
        let first_dest = dest_override.unwrap_or_else(|| dest.clone());
        let relay_handler = Arc::clone(&handler);
        let relay_hub = Arc::clone(&hub);
        let ctx_pin = Arc::clone(&plugin_ctx);
        plugin_ctx
            .spawn_conn(async move {
                // scope 生命周期锚：peer 会话任务存活期间 arm scope 不 drop
                let _ctx = ctx_pin;
                dokodemo_peer_relay(
                    peer,
                    rx,
                    relay_handler,
                    first_dest,
                    relay_hub,
                    overridden,
                    user_level,
                )
                .await;
            })
            .at_shutdown("dokodemo udp peer session");
        PeerSession { tx, last_active: Budget::tokio() }
    };
    loop {
        tokio::select! {
            pkt = hub_rx.recv() => {
                let Some(pkt) = pkt else { return Ok(()) }; // hub 关闭
                let peer = pkt.source;
                // 会话容量门（bd zmpxy）：UDP 源地址可伪造，每源一会话且每会话
                // 64KiB buf + 队列 ⇒ 单主机可造任意会话数（实测 800 源 +118.9MB
                // 线性增长）。超上限的新 peer 直接丢包（既有 peer 不受影响），
                // 空出的槽由空闲 TTL 清扫回收。
                if !dokodemo_udp_admits(peers.len(), !peers.contains_key(&peer)) {
                    tracing::debug!(
                        peer = %peer,
                        cap = DOKODEMO_UDP_MAX_SESSIONS,
                        "dokodemo udp session table full; packet dropped"
                    );
                    continue;
                }
                // 逐包目标：TPROXY 命中原始目标用之，否则 predefined
                // （Go destinationOverridden → ob.Target 覆盖）。
                let dest_override = pkt
                    .target
                    .map(|a| Destination::udp(socketaddr_to_address(a), Port::new(a.port())));
                // 表里有条目 ≠ 会话能收包：relay task 因 outbound 关闭 / recv 错误
                // 退出后 tx 已关，包会一直丢到 60s 空闲清扫（#131）。入队失败即
                // 视该死条目为陈旧：摘掉、就地重建，本包交给新会话（本表只被本
                // 循环持有，摘除不会误删并发插入的新条目）。
                let mut pending_pkt = (dest_override, pkt.payload);
                if let Some(session) = peers.get_mut(&peer) {
                    session.last_active = Budget::tokio();
                    let sent = session.tx.send(pending_pkt).await;
                    match sent {
                        Ok(()) => continue,
                        Err(tokio::sync::mpsc::error::SendError(pkt)) => {
                            pending_pkt = pkt;
                            peers.remove(&peer);
                        },
                    }
                }
                let session = spawn_peer_session(peer, pending_pkt.0.clone());
                if session.tx.send(pending_pkt).await.is_err() {
                    // 新 relay 开局即退出（outbound 立即关闭）：不发布半死条目，
                    // 下一个包再建。
                    tracing::debug!(peer = %peer, "dokodemo udp peer relay exited before first packet");
                    continue;
                }
                peers.insert(peer, session);
            }
            // 构造式（同上：本函数在 tests 里被非装箱 await）。
            _ = xray_frame::deadline::timeout(
                std::future::pending::<()>(),
                cleanup_at.remaining(),
            ) => {
                // 丢弃 idle / 已关会话：tx drop → peer task 退出 → link/fake socket 释放
                peers.retain(|_, p| {
                    !p.tx.is_closed() && p.last_active.elapsed() < DOKODEMO_UDP_IDLE
                });
                cleanup_at = Budget::tokio().deadline(DOKODEMO_UDP_IDLE);
            }
        }
    }
}

/// dokodemo UDP 会话空闲清理阈值（60s，Go udp Dispatcher 会话超时同值）。
const DOKODEMO_UDP_IDLE: std::time::Duration = std::time::Duration::from_secs(60);

/// dokodemo UDP 全局会话数上限（bd zmpxy）。
///
/// 一个 peer 源地址 = 一个会话任务（含 64KiB 收缓冲 + 队列）；源地址可伪造 ⇒
/// 无门即"任意会话数"。4096 会话对应最坏常驻 ≈ 4096×(64KiB+) ≈ 数百 MB，且
/// 空闲 60s 即回收；正常 dokodemo 场景（客户端数远小于此）零感知。
const DOKODEMO_UDP_MAX_SESSIONS: usize = 4096;

/// 每 peer 入站队列深度（Go `udp.Dispatcher` 的 16×8KB 池化缓冲同量级；
/// 旧值 64 × 最坏 64KiB 载荷 = 每会话 4MB 队列，压到 16 即 1/4）。
const DOKODEMO_UDP_PEER_QUEUE: usize = 16;

/// dokodemo UDP 会话准入判定（bd zmpxy）：既有 peer 恒放行，新 peer 仅在表未满
/// 时放行。独立函数以便对容量门做纯逻辑断言（真跑 4096 会话的测试代价过大）。
fn dokodemo_udp_admits(count: usize, is_new_peer: bool) -> bool {
    !is_new_peer || count < DOKODEMO_UDP_MAX_SESSIONS
}

/// per-peer 会话表条目。
struct PeerSession {
    /// 主循环 → peer task 的入站包队列 `(逐包 dest 覆盖, payload)`。
    tx: tokio::sync::mpsc::Sender<(Option<Destination>, Vec<u8>)>,
    /// 最近活动锚（W4 面 3：Budget = tokio Instant 预算句柄，elapsed 语义同原）。
    last_active: Budget,
}

/// 单 peer UDP 会话任务：入站队列 → [`UdpDispatchSession`] → 响应回发本 peer。
///
/// 响应路径（对齐 Go dokodemo.go:158-176 PacketWriter）：
/// - 非 TPROXY：响应经监听 socket（hub）回发（Go `SequentialWriter{conn}`）。
/// - TPROXY（Linux）：响应源为 IP 时经 fakeudp 伪造源地址回发（per 源缓存， Go
///   `w.conns`）；源伪造不可用时丢弃该响应（Go 同款 LogInfo+continue）。
async fn dokodemo_peer_relay(
    peer: SocketAddr,
    mut rx: tokio::sync::mpsc::Receiver<(Option<Destination>, Vec<u8>)>,
    handler: Arc<dyn DispatchHandler>,
    default_dest: Destination,
    hub: Arc<xray_transport::udp::hub::UdpHub>,
    overridden: bool,
    user_level: u32,
) {
    let mut session =
        UdpDispatchSession::new(handler).with_access(xray_app_dispatcher::AccessContext {
            from: peer.to_string(),
            inbound_name: "dokodemo-door".to_string(),
            // Go `Process`：`inbound.User.Level = config.UserLevel`（UDP 同源）
            level: user_level,
            ..xray_app_dispatcher::AccessContext::default()
        });
    #[cfg(target_os = "linux")]
    let mut fake_cache = FakeResponderCache::default();
    #[cfg(not(target_os = "linux"))]
    let fake_cache = ();
    loop {
        tokio::select! {
            r = rx.recv() => {
                match r {
                    Some((dest, payload)) => {
                        let d = dest.as_ref().unwrap_or(&default_dest);
                        if session.send_packet(d, &payload).await.is_err() {
                            tracing::info!(
                                dest = %d, len = payload.len(),
                                "dokodemo udp dispatch send failed"
                            );
                        }
                    }
                    None => return, // idle 清扫丢表项（tx 关闭）
                }
            }
            r = session.recv_packet() => {
                match r {
                    Ok(Some((source, payload))) => {
                        // TPROXY（Linux）：按响应源选 fakeudp；None=经 hub 回发
                        #[cfg(target_os = "linux")]
                        let fake =
                            if overridden { fake_cache.get_or_create(&source) } else { None };
                        #[cfg(not(target_os = "linux"))]
                        let fake: Option<Arc<tokio::net::UdpSocket>> = None;
                        #[cfg(not(target_os = "linux"))]
                        let _ = (&overridden, &source, &fake_cache);
                        match fake {
                            Some(s) => {
                                if s.send_to(&payload, peer).await.is_err() {
                                    tracing::info!(
                                        peer = %peer, len = payload.len(),
                                        "dokodemo udp fakeudp send_to client failed"
                                    );
                                }
                            }
                            None => {
                                if hub.send_to(&payload, peer).await.is_err() {
                                    tracing::info!(
                                        peer = %peer, len = payload.len(),
                                        "dokodemo udp send_to client failed"
                                    );
                                }
                            }
                        }
                    }
                    Ok(None) => return, // outbound 关闭，会话结束
                    Err(e) => {
                        // qyn8：recv 错误结束会话（Go read 错误语义），
                        // continue 与滞留坏帧构成忙旋
                        tracing::debug!(error = %e, "dokodemo udp dispatch recv failed");
                        return;
                    }
                }
            }
        }
    }
}

/// TPROXY 响应回发 socket 缓存（bd il9lh MW-3）。
///
/// 旧实现是**无上限** `HashMap<(源 IP, 源端口), UdpSocket>`：每个上游响应源
/// 各占一个 fd，长跑后 fd 线性增长。这里加 256 条上界 + LRU 逐出（命中搬到队尾，
/// 满则关掉最旧的一条——socket 随 Arc drop 关闭）。
#[cfg(target_os = "linux")]
#[derive(Default)]
struct FakeResponderCache {
    map: HashMap<(std::net::IpAddr, u16), Arc<tokio::net::UdpSocket>>,
    /// LRU 序：队首=最久未用，队尾=最近使用。
    order: std::collections::VecDeque<(std::net::IpAddr, u16)>,
}

/// fake socket 缓存条目上限（上界 × 1 fd/条，对齐票面 256）。
#[cfg(target_os = "linux")]
const FAKE_RESPONDER_CACHE_CAP: usize = 256;

#[cfg(target_os = "linux")]
impl FakeResponderCache {
    /// 取（或建）该源地址对应的 fake socket；创建失败/源为域名返回 `None`
    /// （调用方丢弃该响应，Go PacketWriter 同款降级）。
    fn get_or_create(&mut self, source: &Destination) -> Option<Arc<tokio::net::UdpSocket>> {
        let ip = match source.address() {
            Address::IPv4(v4) => std::net::IpAddr::V4(*v4),
            Address::IPv6(v6) => std::net::IpAddr::V6(*v6),
            Address::Domain(_) => return None,
        };
        let key = (ip, source.port().value());
        if let Some(s) = self.map.get(&key) {
            // LRU touch：仅当不在队尾时搬移（队尾即最近使用）。
            if self.order.back() != Some(&key) {
                if let Some(pos) = self.order.iter().position(|k| *k == key) {
                    self.order.remove(pos);
                    self.order.push_back(key);
                }
            }
            return Some(Arc::clone(s));
        }
        match xray_proxy_dokodemo::fakeudp::fake_udp(SocketAddr::new(ip, key.1), 0) {
            Ok(s) => {
                let s = Arc::new(s);
                // 满则逐出最旧（队首）；socket 随最后一个 Arc drop 关闭。
                while self.map.len() >= FAKE_RESPONDER_CACHE_CAP {
                    let Some(old) = self.order.pop_front() else { break };
                    self.map.remove(&old);
                }
                self.map.insert(key, Arc::clone(&s));
                self.order.push_back(key);
                Some(s)
            },
            Err(e) => {
                tracing::warn!(error = %e, "dokodemo TPROXY fakeudp create failed; response dropped");
                None
            },
        }
    }
}

/// SS 入站模式（legacy AEAD 或 SS-2022）。
#[derive(Clone)]
pub enum SsInboundMode {
    /// Legacy AEAD 单/多用户。
    Legacy(Arc<SsInbound>),
    /// SS-2022 单用户。
    Ss2022(Arc<xray_proxy_ss::ss2022::Ss2022Inbound>),
    /// SS-2022 多用户。
    Ss2022Multi(Arc<xray_proxy_ss::ss2022::MultiUserInbound>),
    /// SS-2022 中继。
    Ss2022Relay(Arc<xray_proxy_ss::ss2022::RelayInbound>),
}

/// SS 连接：握手后的 `SSStream` 直接包成 [`xray_proxy_ss::SsStreamConn`]，读写两半
/// 直挂 SS wire 交给 dispatcher（**无 duplex 中转层、无泵任务**）。
///
/// 帧/seal 逻辑全在 `xray_proxy_ss::conn`（与出站同一份）；连接生命周期 = `dispatch`
/// 的 await（不再需要连接级 scope 托管泵任务）。
///
/// `access` 带 SS 用户的 `level`（Go `sessionPolicy = ForLevel(request.User.Level)`，
/// `proxy/shadowsocks/server.go:235`）：dispatcher 据此取 per-level policy
/// （buffer 上限 + connIdle）。空 `AccessContext` = level 0，与未配 policy 等价。
async fn ss_dispatch<C>(
    ss_stream: xray_proxy_ss::stream::SSStream<C>,
    dest: Destination,
    handler: std::sync::Arc<dyn DispatchHandler>,
    access: xray_app_dispatcher::AccessContext,
) where
    // Sync：wrap_conn 需 `Connection`（Send+Sync）；TLS/TCP wire 流均满足。
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync + 'static,
{
    // 写聚合（bd lqvkk）：响应帧写进积压攒批，读腿（upstream 读）回合边界
    // 非阻塞推积压。env 门 XRAY_WRITE_AGG=0 关闭。
    let conn =
        xray_transport::writeagg::wrap_conn(Box::new(xray_proxy_ss::SsStreamConn::new(ss_stream))
            as Box<dyn xray_transport::connection::Connection>);
    // bd 6eirh：SsStreamConn 一次 poll_read 交付整 chunk（READ_BUF_CAP 64KiB）；
    // 读器按报告窗口建，缺省 8KiB 会把每 chunk 劈成多批。
    let readbuf = xray_transport::connection::Connection::tls_readbuf_size(&*conn);
    let (r, w) = tokio::io::split(conn);
    let link =
        Link::new(new_reader_with_capacity(r, readbuf), xray_proxy_ss::conn::new_link_writer(w));
    let _ = handler.dispatch_with_access(&dest, link, access).await;
}

/// Legacy SS 单条 TCP 连接完整 pipeline：握手 → pump → dispatch。
///
/// serve_ss accept loop 与 transport inbound（grpc/kcp/ws hub）共用；
/// transport 分支的 conn 已被 hub 解包为明文流。
pub(crate) async fn ss_legacy_pipeline<C>(
    ib: std::sync::Arc<xray_proxy_ss::inbound::SsInbound>,
    handler: std::sync::Arc<dyn DispatchHandler>,
    stream: C,
    // sm80④：policy Timeouts.Handshake（Go SessionDefault 60s 同源；装配层注入）
    handshake_timeout: std::time::Duration,
) where
    // Sync：下行 ss_dispatch 经 wrap_conn 装 `Connection`（Send+Sync）。
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync + 'static,
{
    // 首包读超时：静默连接占位防护；transport 分支共用本函数，一并覆盖。
    let handshake = match tokio::time::timeout(handshake_timeout, ib.handle_conn(stream)).await {
        Ok(r) => r,
        Err(_) => {
            tracing::debug!("ss legacy inbound handshake timeout");
            return;
        },
    };
    match handshake {
        Ok((header, ss_stream)) => {
            // 用户被删除关在途连接（Go 760df396：ctx 派生自 account.Ctx）。
            let user_cancel = header.user.account.cancel.token();
            if user_cancel.is_cancelled() {
                return;
            }
            // 会话 policy 层级 = 命中用户的 level（Go server.go:235）。
            let access = xray_app_dispatcher::AccessContext {
                email: header.user.email.clone(),
                level: header.user.level,
                user_cancel: Some(user_cancel),
                ..Default::default()
            };
            let dest = Destination::new(header.address, Port::new(header.port), Network::TCP);
            ss_dispatch(ss_stream, dest, handler, access).await;
        },
        Err(e) => {
            tracing::debug!(error = %e, "ss inbound handshake failed");
        },
    }
}

/// SS 同端口 UDP socket 装配（bd zhjhv）。
///
/// 地址取 **TCP listener 的实际绑定地址**（= 配置的 `listen`，含端口），对齐 Go
/// `app/proxyman/inbound/worker.go:413` 的 `udp.ListenUDP(ctx, w.address, w.port)`。
/// 旧实现硬编 `0.0.0.0`：配 `listen: 127.0.0.1` 时 TCP 只绑 loopback、UDP 却
/// 全接口暴露（ss UDP 直接对外提供代理/放大面）。
///
/// 失败一律上抛（bind 失败 / finalmask 包装失败）——Go 的 `udpWorker.Start()`
/// 返回错误即整 inbound 启动失败；旧实现只 `warn!` 后继续 ⇒ 用户以为 UDP 中继
/// 在用、实际半启动。装配期失败 = 拒启（fail-visible）。
pub(crate) async fn bind_ss_udp(
    listener: &InboundTcpListener,
    udpmask: Option<xray_transport::finalmask::UdpmaskManager>,
) -> std::io::Result<Arc<dyn xray_transport::finalmask::UdpIo>> {
    let bound = listener.local_addr()?;
    let listen = std::net::SocketAddr::new(bound.ip(), bound.port());
    // 走掩码 UDP 监听专用绑定：Windows 上关掉 ICMP-unreachable 的错误上报
    // （bd quznp；否则一个伪造包就能让 xdns 的 recv 泵拿假错误自旋）。
    // 保留底层 kind（AddrInUse 等）：调用方与测试按错误语义判别，不靠文案漂移。
    let sock = xray_transport::udp::bind_udp_no_connreset(listen)
        .await
        .map_err(|e| std::io::Error::new(e.kind(), format!("ss udp bind {listen}: {e}")))?;
    // finalmask.udp（bd 05js，Go udp/hub.go:71-77 WrapPacketConnServer）：
    // recv 侧 decode、回包 send_to 侧 encode；未配置 → 裸 socket 原样。
    match udpmask {
        Some(mgr) if !mgr.udpmasks.is_empty() => {
            let wrapped = mgr
                .wrap_packet_conn_server(Box::new(sock))
                .map_err(|e| std::io::Error::other(format!("ss udp mask wrap: {e}")))?;
            Ok(Arc::from(wrapped))
        },
        _ => Ok(Arc::new(sock)),
    }
}

/// Shadowsocks inbound 服务入口。
///
/// 接受连接 → handle_conn → parse dest → dispatch。
pub async fn serve_ss(
    listener: InboundTcpListener,
    ohm: Arc<SimpleOhm>,
    inbound: SsInboundMode,
    // sm80④：policy Timeouts.Handshake（legacy 与 ss2022 TCP 握手共用）
    handshake_timeout: std::time::Duration,
    // 同端口 UDP relay 的已绑定 socket（finalmask 已套好）。装配期经
    // [`bind_ss_udp`] 建好：**地址取配置的监听地址**、失败拒启（bd zhjhv）。
    udp: Option<Arc<dyn xray_transport::finalmask::UdpIo>>,
    plugin_ctx: Arc<PluginContext>,
) -> std::io::Result<()> {
    let handler = ohm
        .get_default_handler()
        .ok_or_else(|| std::io::Error::other("no default outbound handler registered"))?;
    // SS UDP relay：同端口 UDP 监听（Go Process(UDP) 分支；legacy 与 2022 均有）
    enum SsUdpFlavor {
        Legacy(Arc<SsInbound>),
        Ss2022 {
            kind: xray_proxy_ss::ss2022::key::CipherKind2022,
            server_psk: Vec<u8>,
            users: Vec<xray_proxy_ss::ss2022::Ss2022UdpUserRow>,
            /// 单用户模式（`users` 空）的会话 identity：配置的 email/level
            /// （Go `sessionItem.User = i.user`，inbound.go:172-176，GH #524）。
            single_identity: (String, u32),
        },
        Relay(Arc<xray_proxy_ss::ss2022::RelayInbound>),
    }
    let udp_flavor = match &inbound {
        SsInboundMode::Legacy(ib) => Some(SsUdpFlavor::Legacy(Arc::clone(ib))),
        SsInboundMode::Ss2022(ib) => Some(SsUdpFlavor::Ss2022 {
            kind: ib.kind(),
            server_psk: ib.psk().to_vec(),
            users: Vec::new(),
            single_identity: (ib.email().to_string(), ib.level()),
        }),
        SsInboundMode::Ss2022Multi(ib) => Some(SsUdpFlavor::Ss2022 {
            kind: ib.kind(),
            server_psk: ib.server_psk().to_vec(),
            users: ib.udp_user_table(),
            single_identity: (String::new(), 0),
        }),
        // 中继模式 Go 走 RelayInbound.Process(UDP)：同端口 UDP 监听 +
        // 按 sessionId 的 PacketConn 中继（proto 默认 network = TCP+UDP）。
        SsInboundMode::Ss2022Relay(ib) => Some(SsUdpFlavor::Relay(Arc::clone(ib))),
    };
    if let (Some(flavor), Some(udp)) = (udp_flavor, udp) {
        let handler = Arc::clone(&handler);
        // scope 生命周期锚 + 嵌套 relay serve 的 spawn 句柄（克隆体各自再锚）
        let task_ctx = Arc::clone(&plugin_ctx);
        plugin_ctx
            .spawn(async move {
                let ctx = task_ctx;
                let _ = match flavor {
                    SsUdpFlavor::Legacy(ib) => {
                        serve_ss_udp(udp, ib, handler, Arc::clone(&ctx)).await
                    },
                    SsUdpFlavor::Ss2022 { kind, server_psk, users, single_identity } => {
                        serve_ss2022_udp(
                            udp,
                            kind,
                            server_psk,
                            users,
                            single_identity,
                            handler,
                            Arc::clone(&ctx),
                        )
                        .await
                    },
                    SsUdpFlavor::Relay(ib) => {
                        serve_ss2022_relay_udp(udp, ib, handler, Arc::clone(&ctx)).await
                    },
                };
            })
            .at_shutdown("ss mode loop");
    }
    tracing::info!(addr = %listener.local_addr()?, "ss inbound listening");
    loop {
        // finalmask.tcp：accept 后立即套上（wire 最外层，ss 握手在其内；
        // 未配 mask → Plain 直通，与原 accept 路径逐字节一致）
        let (stream, _peer) = match listener.accept_masked().await {
            Ok(v) => v,
            Err(e) => {
                log_and_backoff_accept("ss accept failed", &e).await;
                continue;
            },
        };
        let handler = Arc::clone(&handler);
        let mode = inbound.clone();
        // 每连接任务归 conn 域（ConnScope::child_of(arm)，bd 34nb2）。
        let task_ctx = Arc::clone(&plugin_ctx);
        plugin_ctx
            .spawn_conn(async move {
                let _ctx = Arc::clone(&task_ctx);
                ss_mode_conn_pipeline(mode, handler, stream, handshake_timeout).await;
            })
            .at_shutdown("ss conn pipeline");
    }
}

/// SS inbound 单条连接 pipeline（按 [`SsInboundMode`] 分派）。
///
/// raw TCP accept loop（[`serve_ss`]）与 transport inbound（ws/grpc/kcp 等 hub
/// 解包后的明文流）共用：握手限时 → handle_conn → [`ss_dispatch`]（读写两半直挂）。
pub(crate) async fn ss_mode_conn_pipeline<C>(
    mode: SsInboundMode,
    handler: std::sync::Arc<dyn DispatchHandler>,
    stream: C,
    // Legacy / Ss2022 单用户的握手限时；Multi / Relay 保持既有 DEFAULT_HANDSHAKE_TIMEOUT
    handshake_timeout: std::time::Duration,
) where
    // Sync：ss_dispatch 经 wrap_conn 装 `Connection`（Send+Sync）；wire 流均满足。
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync + 'static,
{
    match mode {
        SsInboundMode::Legacy(ib) => {
            ss_legacy_pipeline(ib, handler, stream, handshake_timeout).await;
        },
        SsInboundMode::Ss2022(ib) => {
            let handshake = tokio::time::timeout(handshake_timeout, ib.handle_conn(stream)).await;
            let handshake = match handshake {
                Ok(r) => r.map_err(|e| std::io::Error::other(e.to_string())),
                Err(_) => {
                    tracing::debug!("ss2022 inbound handshake timeout");
                    return;
                },
            };
            match handshake {
                Ok(resp) => {
                    let access = xray_app_dispatcher::AccessContext {
                        email: resp.user_email,
                        level: resp.level,
                        user_cancel: resp.user_cancel,
                        ..Default::default()
                    };
                    let dest = Destination::new(resp.address, Port::new(resp.port), Network::TCP);
                    ss_dispatch(resp.stream, dest, handler, access).await;
                },
                Err(e) => tracing::debug!(error = %e, "ss inbound handshake failed"),
            }
        },
        SsInboundMode::Ss2022Multi(ib) => {
            let handshake =
                tokio::time::timeout(DEFAULT_HANDSHAKE_TIMEOUT, ib.handle_conn(stream)).await;
            let handshake = match handshake {
                Ok(r) => r.map_err(|e| std::io::Error::other(e.to_string())),
                Err(_) => {
                    tracing::debug!("ss2022 multi inbound handshake timeout");
                    return;
                },
            };
            match handshake {
                Ok(resp) => {
                    // 用户被删除关在途连接（Go 760df396：ctx 派生自 account.Ctx，
                    // 握手命中后删除的竞态在派发前收口）。
                    if resp.user_cancel.as_ref().is_some_and(|t| t.is_cancelled()) {
                        return;
                    }
                    let access = xray_app_dispatcher::AccessContext {
                        email: resp.user_email,
                        level: resp.level,
                        user_cancel: resp.user_cancel,
                        ..Default::default()
                    };
                    let dest = Destination::new(resp.address, Port::new(resp.port), Network::TCP);
                    ss_dispatch(resp.stream, dest, handler, access).await;
                },
                Err(e) => tracing::debug!(error = %e, "ss inbound handshake failed"),
            }
        },
        SsInboundMode::Ss2022Relay(ib) => {
            // relay：身份匹配 + 剥 identity header，字节原样桥（无 chunk 解密）
            let handshake =
                tokio::time::timeout(DEFAULT_HANDSHAKE_TIMEOUT, ib.handle_conn_relay(stream)).await;
            let handshake = match handshake {
                Ok(v) => v,
                Err(_) => {
                    tracing::debug!("ss2022 relay inbound handshake timeout");
                    return;
                },
            };
            let Ok((_addr, port, prefix, email, level, tcp)) = handshake else {
                tracing::debug!("ss2022 relay inbound handshake failed");
                return;
            };
            // Go inbound_relay.go:171-174：命中 destination 的 {Email, Level} 挂
            // session.Inbound.User；:202 会话 policy 取命中目标的 level。
            let access = xray_app_dispatcher::AccessContext { email, level, ..Default::default() };
            let dest = Destination::new(_addr, Port::new(port), Network::TCP);
            let (r, w) = tokio::io::split(tcp);
            let link = Link::new(new_reader(SsRelayReader::new(prefix, r)), new_writer(w));
            let _ = handler.dispatch_with_access(&dest, link, access).await;
        },
    }
}

/// 前缀字节回灌 reader（relay 模式把 salt 回灌到流头，与 vless/tuic InitialedReader 同模式）。
struct SsRelayReader<R> {
    initial: std::io::Cursor<Vec<u8>>,
    inner: R,
}

impl<R> SsRelayReader<R> {
    fn new(initial: Vec<u8>, inner: R) -> Self {
        Self { initial: std::io::Cursor::new(initial), inner }
    }
}

impl<R: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for SsRelayReader<R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.initial.position() < self.initial.get_ref().len() as u64 {
            let unfilled = buf.initialize_unfilled();
            let n = std::io::Read::read(&mut self.initial, unfilled)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            buf.advance(n);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
/// SS UDP per-client relay 的 channel 项：(目标, payload, 发起用户 account)。
type SsUdpItem = (Destination, Vec<u8>, xray_proxy_ss::config::MemoryAccount);

/// SS UDP per-client 会话空闲淘汰时限（Go `CancelAfterInactivity(1min)`）。
const SS_UDP_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// SS UDP per-client 会话数上限（C1，audit 2026-11-15；口径搬 dokodemo 的
/// [`DOKODEMO_UDP_MAX_SESSIONS`]）：源地址可伪造 ⇒ 无门即"任意会话数"，每个会话
/// 含 64KiB 回包缓冲 + 16 深队列。4096 会话对正常客户端量级零感知，空闲 60s 回收。
const SS_UDP_MAX_SESSIONS: usize = 4096;

/// SS UDP 会话准入判定：既有 client 恒放行，新 client 仅在表未满时放行（超限丢包）。
fn ss_udp_admits(count: usize, is_new_client: bool) -> bool {
    !is_new_client || count < SS_UDP_MAX_SESSIONS
}

/// SS-2022 UDP AEAD 会话表存活期（bd 29nk，对齐 sing-shadowsocks
/// `udpSessions: LruCache{WithAge(udpTimeout)}`——Go Xray inbound.go:57
/// `NewServiceWithPassword(..., 500, ...)` 传 udpTimeout=500s）。
const SS2022_UDP_SESSION_LIFETIME: std::time::Duration = std::time::Duration::from_secs(500);

/// 惰性清扫过期的 AEAD 会话条目（对齐 sing LruCache `maybeDeleteOldest`：
/// Store/Load 时从表里删 `expires <= now`；`WithUpdateAgeOnGet` 由调用方
/// 命中时刷新 deadline 表达）。返回清扫后条数。
fn sweep_expired_ss2022_sessions(
    server_sessions: &mut HashMap<
        u64,
        (Arc<xray_proxy_ss::ss2022::packet::ServerUdpSession2022>, std::time::Instant),
    >,
    now: std::time::Instant,
) -> usize {
    server_sessions.retain(|_, (_, deadline)| *deadline > now);
    server_sessions.len()
}

/// 有损投递：UDP 分发 channel 满即丢（对齐 tuic/hysteria 的 `try_send` 先例）。
///
/// 共享 recv 循环里 `send().await` 会队头阻塞：一个（已认证）客户端刷包即可让
/// 全体会话停摆（bd p56lk）。UDP 事件有损优于全站阻塞。返回 `true` = 会话已
/// 关闭（relay task 退出），调用方应移除该 entry 让下一包重建。
fn udp_try_dispatch<T>(tx: &tokio::sync::mpsc::Sender<T>, item: T, dropped: &mut u64) -> bool {
    match tx.try_send(item) {
        Ok(()) => false,
        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
            *dropped = dropped.saturating_add(1);
            if *dropped == 1 || *dropped % 1024 == 0 {
                tracing::warn!(dropped = *dropped, "udp session queue full, packet dropped");
            }
            false
        },
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => true,
    }
}

/// 建派发会话失败留痕限频：首条 + 每 1024 条（同 `udp_try_dispatch` 口径）。
///
/// 计数器**作用域 = serve 循环（每入站实例一份）**，跨该入口按包重建的所有 relay
/// 任务共享——relay 会话按包重建，每 relay 自持计数器等于每个都是「首条」。
fn udp_establish_failure_logged(failures: &AtomicU64) -> bool {
    let n = failures.fetch_add(1, Ordering::Relaxed) + 1;
    n == 1 || n % 1024 == 0
}

/// SS Legacy UDP relay 入口。
/// 对应 Go `proxy/shadowsocks/server.go::handleUDPPayload`：recv_from →
/// decode_udp_packet（匹配用户 + 解出目标/payload）→ 按客户端源地址分发到
/// per-client [`UdpDispatchSession`]（Go `udp.Dispatcher` cone 会话模型）。
/// 回包由 `ss_udp_client_relay` 用发起用户的 account `encode_udp_packet`
/// 后 send_to 客户端。
pub async fn serve_ss_udp(
    udp: Arc<dyn xray_transport::finalmask::UdpIo>,
    ib: Arc<SsInbound>,
    handler: Arc<dyn DispatchHandler>,
    plugin_ctx: Arc<PluginContext>,
) -> std::io::Result<()> {
    use xray_proxy_ss::protocol::decode_udp_packet;
    tracing::info!(addr = %udp.local_addr()?, "ss udp relay listening");
    let mut buf = vec![0u8; 65_536];
    let mut clients: HashMap<SocketAddr, tokio::sync::mpsc::Sender<SsUdpItem>> = HashMap::new();
    let mut dropped: u64 = 0;
    // 建派发会话失败计数：跨本入口按包重建的全部 relay 共享（每 relay 自持 = 仍按包刷屏）。
    let establish_failures = Arc::new(AtomicU64::new(0));
    loop {
        let (n, client) = match udp.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "ss udp recv failed");
                continue;
            },
        };
        // ponytail: 收包时顺带清扫已退出（60s 空闲淘汰）会话的残留 sender；
        // O(clients)/包，海量并发 UDP 客户端时换后台定时清扫
        clients.retain(|_, tx| !tx.is_closed());
        let (header, payload) = match decode_udp_packet(ib.validator(), &buf[..n]) {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!(error = %e, "ss udp decode failed (unknown user?)");
                continue;
            },
        };
        let dest = Destination::new(header.address.clone(), Port::new(header.port), Network::UDP);
        let item = (dest, payload, header.user.account.clone());
        // 会话表容量门（C1）：超限的新 client 包直接丢（有损 UDP 语义，不阻塞、不 panic），
        // 既有 client 恒放行。
        if !ss_udp_admits(clients.len(), !clients.contains_key(&client)) {
            dropped = dropped.saturating_add(1);
            if dropped == 1 || dropped % 1024 == 0 {
                tracing::warn!(
                    dropped,
                    limit = SS_UDP_MAX_SESSIONS,
                    "ss udp session table full, packet dropped"
                );
            }
            continue;
        }
        let tx = clients.entry(client).or_insert_with(|| {
            let (tx, rx) = tokio::sync::mpsc::channel(16);
            let relay_udp = Arc::clone(&udp);
            let relay_handler = Arc::clone(&handler);
            let ctx_pin = Arc::clone(&plugin_ctx);
            let relay_failures = Arc::clone(&establish_failures);
            // 会话 identity 取首包认证用户（Go `sessionItem.User` 置一次即定，
            // server.go handleUDPPayload；后续同源地址异用户不换 identity——GH #524）。
            let (email, level) = (header.user.email.clone(), header.user.level);
            // 用户被删除关在途会话（Go 760df396：ctx 派生自 account.Ctx）。
            let user_cancel = header.user.account.cancel.token();
            plugin_ctx
                .spawn_conn(async move {
                    // scope 生命周期锚：client 会话任务存活期间 arm scope 不 drop
                    let _ctx = ctx_pin;
                    ss_udp_client_relay(
                        relay_udp,
                        client,
                        (email, level),
                        user_cancel,
                        rx,
                        relay_handler,
                        relay_failures,
                    )
                    .await;
                })
                .at_shutdown("ss udp client relay");
            tx
        });
        if udp_try_dispatch(tx, item, &mut dropped) {
            // relay task 已退出（空闲淘汰）：丢弃 entry，该 client 下一包重建会话
            clients.remove(&client);
        }
    }
}

/// 单客户端 SS UDP relay（Go 每个 NAT entry 的读写 task）。
///
/// - up：主循环 decode 后的 (dest, payload) → [`UdpDispatchSession::send_packet`] （首包懒建
///   dispatch link，域名目标原样透传由 outbound 解析）
/// - down：`recv_packet` 回包 → 发起用户 account `encode_udp_packet` → send_to 客户端
///
/// 60s 双向无活动自动退出（Go `CancelAfterInactivity(1min)`）。
async fn ss_udp_client_relay(
    udp: Arc<dyn xray_transport::finalmask::UdpIo>,
    client: SocketAddr,
    // 会话 identity：首包认证用户的 email/level（Go inbound.User =
    // request.User → access log / stats / per-level policy 同源，GH #524）。
    identity: (String, u32),
    // 首包认证用户的在途取消令牌（Go 760df396：ctx 派生自 account.Ctx）。
    user_cancel: xray_frame::CancelToken,
    mut rx: tokio::sync::mpsc::Receiver<SsUdpItem>,
    handler: Arc<dyn DispatchHandler>,
    establish_failures: Arc<AtomicU64>,
) {
    use xray_proxy_ss::protocol::encode_udp_packet_into;
    if user_cancel.is_cancelled() {
        return;
    }
    let (email, level) = identity;
    // bd kol4a：源 + 协议名随 relay 下传（GlobalID 白名单族 "shadowsocks"）。
    let mut session =
        UdpDispatchSession::new(handler).with_access(xray_app_dispatcher::AccessContext {
            from: client.to_string(),
            inbound_name: "shadowsocks".to_string(),
            email,
            level,
            user_cancel: Some(user_cancel.clone()),
            ..xray_app_dispatcher::AccessContext::default()
        });
    // 回包加密 account：跟随最近请求的用户（Go 按 client NAT entry 记 user）
    let mut account: Option<xray_proxy_ss::config::MemoryAccount> = None;
    // 回包帧编码 scratch（每包复用，AUDIT-PERF-003）
    let mut enc = Vec::with_capacity(2048);
    // W4 面 3：取时统一走 Budget::tokio()（Tokio 源内部 = tokio Instant，pause 可推进不变）。
    let mut idle = Budget::tokio().deadline(SS_UDP_IDLE_TIMEOUT);
    loop {
        tokio::select! {
            item = rx.recv() => {
                match item {
                    Some((dest, payload, acct)) => {
                        // 用户被删除（Go 每包按 request.User 重派生 ctx）：结束会话。
                        if acct.cancel.is_cancelled() {
                            break;
                        }
                        account = Some(acct);
                        // bd xahsj：建派发会话失败（典型：进程级 UDP 会话上限）必须
                        // 默认可见——旧实现直接 break，运维只见「无回包」。限频判定
                        // 在失败当次自增：首条 + 每 1024 条留痕。
                        if let Err(e) = session.send_packet(&dest, &payload).await {
                            if udp_establish_failure_logged(&establish_failures) {
                                tracing::warn!(
                                    protocol = "shadowsocks",
                                    client = %client,
                                    error = %e,
                                    "ss udp dispatch session failed; ending client relay"
                                );
                            }
                            break;
                        }
                        idle = Budget::tokio().deadline(SS_UDP_IDLE_TIMEOUT);
                    }
                    None => break, // 主循环丢弃本 entry（会话被替换）
                }
            }
            r = session.recv_packet() => {
                match r {
                    Ok(Some((source, payload))) => {
                        if let Some(acct) = &account {
                            if encode_udp_packet_into(
                                acct,
                                source.address(),
                                source.port().value(),
                                &payload,
                                &mut enc,
                            )
                            .is_ok()
                            {
                                let _ = udp.send_to(&enc, client).await;
                            }
                        }
                        idle = Budget::tokio().deadline(SS_UDP_IDLE_TIMEOUT);
                    }
                    Ok(None) => break, // outbound 关闭，会话结束
                    Err(e) => {
                        // qyn8：recv 错误结束会话（Go read 错误语义），
                        // continue 与滞留坏帧构成忙旋
                        tracing::debug!(error = %e, "ss udp dispatch recv failed");
                        break;
                    }
                }
            }
            // 构造式（同上：巨型 select 环）。
            _ = xray_frame::deadline::timeout(
                std::future::pending::<()>(),
                idle.remaining(),
            ) => break, // 60s 空闲淘汰
            _ = user_cancel.cancelled() => break, // 用户被删除：会话结束
        }
    }
}

/// SS-2022 UDP relay 入口（Go `MultiService.newPacket` + `udpNat`）。
///
/// recv_from → `server_decode_header`（ECB 头 + EIH 用户识别）→ 按 client
/// sessionId 分发到 per-session NAT entry（`ServerUdpSession2022` +
/// `ss2022_udp_client_relay`，Go `udpNat` cone 会话模型）。回包由 relay
/// task 用该会话的 server sessionId/cipher `encode` 后 send_to 客户端。
///
/// `users` = (identity, psk, email, level, 取消令牌) 行（多用户）；空 = 单用户，
/// 会话 identity 取 `single_identity`（Go `sessionItem.User = i.user`，GH #524）。
pub async fn serve_ss2022_udp(
    udp: Arc<dyn xray_transport::finalmask::UdpIo>,
    kind: xray_proxy_ss::ss2022::key::CipherKind2022,
    server_psk: Vec<u8>,
    users: Vec<xray_proxy_ss::ss2022::Ss2022UdpUserRow>,
    single_identity: (String, u32),
    handler: Arc<dyn DispatchHandler>,
    plugin_ctx: Arc<PluginContext>,
) -> std::io::Result<()> {
    use xray_proxy_ss::ss2022::packet::{ServerUdpSession2022, server_decode_header};

    tracing::info!(addr = %udp.local_addr()?, "ss2022 udp relay listening");
    let mut buf = vec![0u8; 65_536];
    type Item = (Destination, Vec<u8>, SocketAddr);
    // EIH 识别表一次性建好（每包零重建）：identity → psk。
    let eih_rows: Vec<([u8; 16], Vec<u8>)> =
        users.iter().map(|(id, psk, _, _, _)| (*id, psk.clone())).collect();
    let mut sessions: HashMap<u64, tokio::sync::mpsc::Sender<Item>> = HashMap::new();
    let mut server_sessions: HashMap<u64, (Arc<ServerUdpSession2022>, std::time::Instant)> =
        HashMap::new();
    let mut dropped: u64 = 0;
    // 建派发会话失败计数：跨本入口按包重建的全部 relay 共享（每 relay 自持 = 仍按包刷屏）。
    let establish_failures = Arc::new(AtomicU64::new(0));
    loop {
        let (n, client) = match udp.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "ss2022 udp recv failed");
                continue;
            },
        };
        // ponytail: 收包时顺带清扫已退出（60s 空闲淘汰）会话的残留 sender；
        // O(sessions)/包，海量并发 UDP 客户端时换后台定时清扫
        sessions.retain(|_, tx| !tx.is_closed());
        // bd 29nk：顺带惰性清扫超龄（500s 无活动）AEAD 会话——表此前只增不删，
        // 海量 UDP 客户端下是内存泄漏；对齐 Go sing udpSessions LRU 淘汰。
        // L3 台账（713x6 判定）：std 墙钟取时位，`serve_ss2022_udp` 无 ctx 形参
        // （生产调用点在 legacy inbound spawn 区，收口归 bd 39hko）→ 保留 + 逐点
        // allow 登记。面 3 迁的是 tokio 虚拟钟预算面（Budget），此处为 std 墙钟
        // 惰性清扫锚点 = 面 2（compat clock）域，不在本波范围。
        #[allow(
            clippy::disallowed_methods,
            reason = "std 墙钟取时（ss2022 会话 500s 惰性清扫锚点）：serve_ss2022_udp 无 ctx 形参，收口归 bd 39hko；面 3 迁的是 tokio 虚拟钟预算面"
        )]
        let now = std::time::Instant::now();
        sweep_expired_ss2022_sessions(&mut server_sessions, now);
        // 1. ECB 解头 + EIH 用户识别（chacha：整包一次 XChaCha 解开， body 明文随 hdr.chacha_plain
        //    交付）
        let hdr = match server_decode_header(kind, &server_psk, &eih_rows, &buf[..n]) {
            Ok(h) => h,
            Err(e) => {
                tracing::debug!(error = %e, "ss2022 udp decode header failed (unknown user?)");
                continue;
            },
        };
        let sid = hdr.session_id;
        #[allow(clippy::map_entry)] // 存量清零批次
        // 2. 查/建 per-sessionId NAT entry
        if !server_sessions.contains_key(&sid) {
            match ServerUdpSession2022::new(kind, hdr.aead_psk.to_vec(), sid) {
                Ok(s) => {
                    server_sessions.insert(sid, (Arc::new(s), now + SS2022_UDP_SESSION_LIFETIME));
                },
                Err(e) => {
                    tracing::debug!(error = %e, "ss2022 udp session init failed");
                    continue;
                },
            }
        }
        // 命中即刷新存活期（sing WithUpdateAgeOnGet 语义）。
        let Some((session, deadline)) = server_sessions.get_mut(&sid) else {
            continue;
        };
        *deadline = now + SS2022_UDP_SESSION_LIFETIME;
        let session = Arc::clone(session);
        // 3. AEAD 解 body + 解析目标（重放/时间戳校验在 decode 内）
        let decoded = match &hdr.chacha_plain {
            Some(plain) => session.decode_chacha_body(plain, hdr.packet_id),
            None => session.decode_body(&hdr.hdr, hdr.packet_id, &buf[16 + hdr.eih_len..n]),
        };
        let (address, port, payload) = match decoded {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!(error = %e, "ss2022 udp decode body failed");
                continue;
            },
        };
        let dest = Destination::new(address, Port::new(port), Network::UDP);
        // 4. 分发到 relay task（首包懒建）
        let tx = sessions.entry(sid).or_insert_with(|| {
            let (tx, rx) = tokio::sync::mpsc::channel(16);
            let relay_udp = Arc::clone(&udp);
            let relay_handler = Arc::clone(&handler);
            let relay_session = Arc::clone(&session);
            let ctx_pin = Arc::clone(&plugin_ctx);
            let relay_failures = Arc::clone(&establish_failures);
            // 会话 identity：命中用户（多用户）/ 配置 identity（单用户）——首包定，
            // Go `sessionItem.User` 置一次即定（inbound.go:172-176 / inbound_multi.go，
            // GH #524）。
            let (email, level, user_cancel) = match hdr.user_index {
                Some(i) => (users[i].2.clone(), users[i].3, Some(users[i].4.clone())),
                None => (single_identity.0.clone(), single_identity.1, None),
            };
            plugin_ctx
                .spawn_conn(async move {
                    // scope 生命周期锚：session relay 存活期间 arm scope 不 drop
                    let _ctx = ctx_pin;
                    ss2022_udp_client_relay(
                        relay_udp,
                        client,
                        Some(relay_session),
                        (email, level, user_cancel),
                        rx,
                        relay_handler,
                        relay_failures,
                    )
                    .await;
                })
                .at_shutdown("ss relay udp client relay");
            tx
        });
        if udp_try_dispatch(tx, (dest, payload, client), &mut dropped) {
            // relay task 已退出（空闲淘汰）：丢弃 entry，该 session 下一包重建
            sessions.remove(&sid);
        }
    }
}

/// SS-2022 中继 UDP 入口（Go `RelayInbound.processUDP`）。
///
/// recv_from → `RelayInbound::relay_udp_packet`（剥 relay 层 + 用下一跳 PSK
/// 重加密包头）→ 按 client sessionId 分发到 per-session relay task，整帧（已换成
/// 下一跳可见的 `[ECB(destPSK,hdr)][body]`）转发到 destinations 表指定目标。
/// 回包原样回送客户端（`session = None`，见 `ss2022_udp_client_relay`）。
pub async fn serve_ss2022_relay_udp(
    udp: Arc<dyn xray_transport::finalmask::UdpIo>,
    relay: Arc<xray_proxy_ss::ss2022::RelayInbound>,
    handler: Arc<dyn DispatchHandler>,
    plugin_ctx: Arc<PluginContext>,
) -> std::io::Result<()> {
    tracing::info!(addr = %udp.local_addr()?, "ss2022 relay udp listening");
    let mut buf = vec![0u8; 65_536];
    type Item = (Destination, Vec<u8>, SocketAddr);
    let mut sessions: HashMap<u64, tokio::sync::mpsc::Sender<Item>> = HashMap::new();
    let mut dropped: u64 = 0;
    // 建派发会话失败计数：跨本入口按包重建的全部 relay 共享（每 relay 自持 = 仍按包刷屏）。
    let establish_failures = Arc::new(AtomicU64::new(0));
    loop {
        let (n, client) = match udp.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "ss2022 relay udp recv failed");
                continue;
            },
        };
        // ponytail: 收包时顺带清扫已退出（60s 空闲淘汰）会话的残留 sender；
        // O(sessions)/包，海量并发 UDP 客户端时换后台定时清扫
        sessions.retain(|_, tx| !tx.is_closed());
        let mut frame = Vec::new();
        let (sid, address, port, email, level) = match relay.relay_udp_packet(&buf[..n], &mut frame)
        {
            Ok(v) => v,
            Err(e) => {
                // Go 同款：身份不匹配/坏帧静默丢弃（不产生回包，只在 debug 留痕）
                tracing::debug!(error = %e, "ss2022 relay udp packet rejected");
                continue;
            },
        };
        let dest = Destination::new(address, Port::new(port), Network::UDP);
        let tx = sessions.entry(sid).or_insert_with(|| {
            let (tx, rx) = tokio::sync::mpsc::channel(16);
            let relay_udp = Arc::clone(&udp);
            let relay_handler = Arc::clone(&handler);
            let ctx_pin = Arc::clone(&plugin_ctx);
            let relay_failures = Arc::clone(&establish_failures);
            plugin_ctx
                .spawn_conn(async move {
                    // scope 生命周期锚：session relay 存活期间 arm scope 不 drop
                    let _ctx = ctx_pin;
                    ss2022_udp_client_relay(
                        relay_udp,
                        client,
                        None,
                        (email, level, None),
                        rx,
                        relay_handler,
                        relay_failures,
                    )
                    .await;
                })
                .at_shutdown("ss2022 udp client relay");
            tx
        });
        if udp_try_dispatch(tx, (dest, frame, client), &mut dropped) {
            // relay task 已退出（空闲淘汰）：丢弃 entry，该 session 下一包重建
            sessions.remove(&sid);
        }
    }
}

/// 单 client session 的 SS-2022 UDP relay（Go 每个 udpNat entry 的读写 task）。
///
/// - up：主循环 decode 后的 (dest, payload) → [`UdpDispatchSession::send_packet`]
/// - down：`recv_packet` 回包 → `session.encode_into` → send_to 客户端
///   （最新源地址，随每包更新）；`session = None`（中继）时回包原样透传
///
/// `identity` = 会话 identity `(email, level)`（命中用户 / 命中 relay destination；
/// Go `sessionItem.User`，inbound.go:172-176 / inbound_relay.go:249-252，GH #524/#525）。
///
/// 60s 双向无活动自动退出。
async fn ss2022_udp_client_relay(
    udp: Arc<dyn xray_transport::finalmask::UdpIo>,
    mut client: SocketAddr,
    session: Option<Arc<xray_proxy_ss::ss2022::packet::ServerUdpSession2022>>,
    // (email, level, 在途取消令牌)：Go sessionItem.User + MemoryAccount.Ctx（760df396）。
    identity: (String, u32, Option<xray_frame::CancelToken>),
    mut rx: tokio::sync::mpsc::Receiver<(Destination, Vec<u8>, SocketAddr)>,
    handler: Arc<dyn DispatchHandler>,
    establish_failures: Arc<AtomicU64>,
) {
    let (email, level, user_cancel) = identity;
    if user_cancel.as_ref().is_some_and(|t| t.is_cancelled()) {
        return;
    }
    // bd kol4a：源 + 协议名随 relay 下传（GlobalID 白名单族 "shadowsocks"）。
    // client 随每包更新（最新源地址），会话建立取首包源——Go udpNat entry 同语义。
    let mut dispatch =
        UdpDispatchSession::new(handler).with_access(xray_app_dispatcher::AccessContext {
            from: client.to_string(),
            inbound_name: "shadowsocks".to_string(),
            email,
            level,
            user_cancel: user_cancel.clone(),
            ..xray_app_dispatcher::AccessContext::default()
        });
    // 回包帧编码 scratch（每包复用，AUDIT-PERF-003）
    let mut enc = Vec::with_capacity(2048);
    let mut plain = Vec::with_capacity(2048);
    // W4 面 3：取时统一走 Budget::tokio()（Tokio 源内部 = tokio Instant，pause 可推进不变）。
    let mut idle = Budget::tokio().deadline(SS_UDP_IDLE_TIMEOUT);
    loop {
        tokio::select! {
            item = rx.recv() => {
                match item {
                    Some((dest, payload, src)) => {
                        client = src;
                        // bd xahsj：同 ss_udp_client_relay——建派发会话失败必须留痕，
                        // 失败当次自增判定：首条 + 每 1024 条（计数器跨 relay 共享）。
                        if let Err(e) = dispatch.send_packet(&dest, &payload).await {
                            if udp_establish_failure_logged(&establish_failures) {
                                tracing::warn!(
                                    protocol = "shadowsocks-2022",
                                    client = %client,
                                    error = %e,
                                    "ss2022 udp dispatch session failed; ending client relay"
                                );
                            }
                            break;
                        }
                        idle = Budget::tokio().deadline(SS_UDP_IDLE_TIMEOUT);
                    }
                    None => break, // 主循环丢弃本 entry（会话被替换）
                }
            }
            r = dispatch.recv_packet() => {
                match r {
                    Ok(Some((source, payload))) => {
                        match &session {
                            Some(session) => {
                                if session
                                    .encode_into(
                                        source.address(),
                                        source.port().value(),
                                        &payload,
                                        &mut enc,
                                        &mut plain,
                                    )
                                    .is_ok()
                                {
                                    let _ = udp.send_to(&enc, client).await;
                                }
                            },
                            // 中继模式：回包已由下一跳以链尾 PSK 加密，客户端就按它解，
                            // 原样回送（Go `handleUDPResponse` 的 nil 编码器分支）。
                            None => {
                                let _ = udp.send_to(&payload, client).await;
                            },
                        }
                        idle = Budget::tokio().deadline(SS_UDP_IDLE_TIMEOUT);
                    }
                    Ok(None) => break, // outbound 关闭，会话结束
                    Err(e) => {
                        tracing::debug!(error = %e, "ss2022 udp dispatch recv failed");
                        continue; // 坏帧跳过（与 SOCKS relay 一致）
                    }
                }
            }
            // 构造式（同上：巨型 select 环）。
            _ = xray_frame::deadline::timeout(
                std::future::pending::<()>(),
                idle.remaining(),
            ) => break, // 60s 空闲淘汰
            _ = async {
                match &user_cancel {
                    Some(t) => t.cancelled().await,
                    None => std::future::pending::<()>().await,
                }
            } => break, // 用户被删除：会话结束
        }
    }
}

/// hysteria `TcpDispatcher` → xray `DispatchHandler` 适配器（rxw）。
///
/// InterStreamConn 用现成 `HysteriaConn` 包装成 Connection 后按 dispatch Link 桥接。
#[derive(Debug)]
pub(crate) struct HysteriaTcpDispatch(pub(crate) Arc<dyn xray_app_dispatcher::DispatchHandler>);

impl xray_proxy_hysteria::TcpDispatcher for HysteriaTcpDispatch {
    fn dispatch_tcp(
        &self,
        dest_addr: &str,
        stream: std::sync::Arc<xray_transport_hysteria::conn::InterStreamConn>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send + '_>> {
        let handler = Arc::clone(&self.0);
        // 解析 "host:port" → Destination（IPv4/IPv6/域名）
        let Some((host, port_str)) = dest_addr.rsplit_once(':') else {
            return Box::pin(std::future::ready(Err(std::io::Error::other(format!(
                "hysteria dest parse: {dest_addr}"
            )))));
        };
        let Ok(port) = port_str.parse::<u16>() else {
            return Box::pin(std::future::ready(Err(std::io::Error::other(format!(
                "hysteria dest port: {dest_addr}"
            )))));
        };
        let address = if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
            Address::IPv4(v4)
        } else if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
            Address::IPv6(v6)
        } else {
            Address::Domain(host.to_string())
        };
        let dest = Destination::new(address, Port::new(port), Network::TCP);
        Box::pin(async move {
            let conn = xray_transport_hysteria::HysteriaConn::new(stream);
            let (r, w) = tokio::io::split(conn);
            let link = Link::new(new_reader(r), new_writer(w));
            let _ = handler.dispatch(&dest, link).await;
            Ok(())
        })
    }
}

/// DNS inbound 服务入口。
///
/// 同时监听 UDP 和 TCP：
/// - UDP：recv_from → handle_packet → send_to 响应
/// - TCP：accept → handle_conn（2B 长度前缀帧循环）
///
/// rd8yj③ 已核：TCP 帧读并非无窗——连接级 inactivity 窗在
/// `xray-proxy-dns` 的 `DnsInbound::handle_conn`（ActivityTimer = policy
/// ConnectionIdle，读帧即重置窗口；同 Go proxy/dns/dns.go:226
/// CancelAfterInactivity 形态，Go 26.10.17 inbound 协议表无 dns、无对位面）。
pub async fn serve_dns(
    udp: UdpSocket,
    tcp: InboundTcpListener,
    inbound: Arc<DnsInbound>,
    plugin_ctx: Arc<PluginContext>,
) -> std::io::Result<()> {
    // UDP task：Linux gnu 走 recvmmsg 批收（bd yblz），其余平台 recv_from 单收。
    let udp_inbound = Arc::clone(&inbound);
    let udp_handle = plugin_ctx
        .spawn({
            // scope 生命周期锚：loop 任务存活期间 arm scope 不 drop（detach 等价）
            let ctx_pin = Arc::clone(&plugin_ctx);
            async move {
                let _ctx = ctx_pin;
                dns_udp_recv_loop(udp, udp_inbound).await
            }
        })
        .at_shutdown_handle("dns udp recv loop");
    // TCP accept loop
    let tcp_inbound = Arc::clone(&inbound);
    // scope 生命周期锚（loop 任务）+ 嵌套 per-conn spawn 句柄（克隆体各自再锚）
    let loop_ctx = Arc::clone(&plugin_ctx);
    let conn_ctx = Arc::clone(&plugin_ctx);
    let tcp_handle = plugin_ctx
        .spawn(async move {
            let _ctx = loop_ctx;
            loop {
                // finalmask.tcp：accept 后立即套上（mask 在 DNS 帧之前）
                match tcp.accept_masked().await {
                    Ok((conn, _peer)) => {
                        let inbound = Arc::clone(&tcp_inbound);
                        let task_ctx = Arc::clone(&conn_ctx);
                        conn_ctx
                            .spawn(async move {
                                let _ctx = task_ctx;
                                if let Err(e) = inbound.handle_conn(conn).await {
                                    tracing::debug!(error = %e, "dns tcp conn failed");
                                }
                            })
                            .at_shutdown("dns tcp conn");
                    },
                    Err(e) => {
                        log_and_backoff_accept("dns tcp accept failed", &e).await;
                    },
                }
            }
        })
        .at_shutdown_handle("dns tcp accept loop");
    // 启动即遇停机（arm scope 闸已关）：无任务可监视，直接收（debug 已留痕）。
    let (Some(udp_handle), Some(tcp_handle)) = (udp_handle, tcp_handle) else {
        return Ok(());
    };
    // 等待任一 task 结束（正常情况不会结束）
    tokio::select! {
        r = udp_handle.join() => {
            r.map_err(|e| std::io::Error::other(format!("dns udp task: {e}")))
        }
        r = tcp_handle.join() => {
            r.map_err(|e| std::io::Error::other(format!("dns tcp task: {e}")))
        }
    }
}

/// DNS 单批 recvmmsg 上限（msgvec 长度）：足够摊薄 syscall 开销且有界。
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const DNS_UDP_RECV_BATCH: usize = 16;

/// DNS UDP 单包缓冲（常规 MTU；超长 query 由 MSG_TRUNC 检出丢弃）。
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const DNS_UDP_PACKET_BUF: usize = 1500;

/// DNS UDP 收包循环（Linux gnu）：`recvmmsg(2)` 一次 syscall 批量收多 query。
///
/// bd yblz：单 socket 多 client query 在内核排队时，批收把 N 次 recv_from
/// 合并为一次 syscall，降低 DNS p99。缓冲组预分配一次循环复用（无
/// per-query 分配）。非阻塞 + MSG_DONTWAIT：收空（WouldBlock）回
/// [`dns_udp_recv_loop`] 外圈 `readable()` 等新就绪。musl/uclibc 的 libc
/// 未导出 recvmmsg 函数，走下方 recv_from 回退版。
#[cfg(all(target_os = "linux", target_env = "gnu"))]
async fn dns_udp_recv_loop(udp: UdpSocket, inbound: Arc<DnsInbound>) {
    use std::os::fd::AsRawFd;

    let mut batch = DnsUdpRecvBatch::new();
    let fd = udp.as_raw_fd();
    loop {
        if let Err(e) = udp.readable().await {
            tracing::warn!(error = %e, "dns udp readable failed");
            return;
        }
        loop {
            // namelen 是内核写回字段，每轮还原容量，否则下轮长地址被截断。
            for m in batch.msgs.iter_mut() {
                m.msg_hdr.msg_namelen =
                    std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            }
            // SAFETY: fd 在 udp 存活期内有效；msgs 的 msg_name/msg_iov 指向
            // batch 的固定堆地址（Box 构造后不移动），各缓冲容量已预填。
            let n = unsafe {
                libc::recvmmsg(
                    fd,
                    batch.msgs.as_mut_ptr(),
                    DNS_UDP_RECV_BATCH as libc::c_uint,
                    libc::MSG_DONTWAIT,
                    std::ptr::null_mut(),
                )
            };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                match e.kind() {
                    std::io::ErrorKind::WouldBlock => break, // 本轮收空
                    std::io::ErrorKind::Interrupted => continue,
                    _ => {
                        tracing::warn!(error = %e, "dns udp recvmmsg failed");
                        return;
                    },
                }
            }
            let n = usize::try_from(n).unwrap_or_default();
            for i in 0..n {
                // MSG_TRUNC：query 超过单包缓冲被截断，报文不完整，丢弃。
                if (batch.msgs[i].msg_hdr.msg_flags & libc::MSG_TRUNC) != 0 {
                    tracing::debug!("dns udp query too large, dropped");
                    continue;
                }
                let Some(peer) = sockaddr_storage_to_addr(&batch.addrs[i]) else {
                    continue;
                };
                let len = usize::try_from(batch.msgs[i].msg_len).unwrap_or_default();
                let packet = &batch.bufs[i][..len];
                match inbound.handle_packet(packet).await {
                    Ok(Some(resp)) => {
                        if let Err(e) = udp.send_to(&resp, peer).await {
                            tracing::debug!(error = %e, "dns udp send failed");
                        }
                    },
                    Ok(None) => {}, // Drop: 不响应
                    Err(e) => {
                        tracing::debug!(error = %e, "dns udp handle_packet failed");
                    },
                }
            }
            if n < DNS_UDP_RECV_BATCH {
                break; // 未收满，回外圈等新就绪
            }
        }
    }
}

/// DNS UDP 收包循环（非 Linux gnu 平台）：`recv_from` 单包收。
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
async fn dns_udp_recv_loop(udp: UdpSocket, inbound: Arc<DnsInbound>) {
    let mut buf = [0u8; 1500];
    loop {
        match udp.recv_from(&mut buf).await {
            Ok((len, peer)) => {
                match inbound.handle_packet(&buf[..len]).await {
                    Ok(Some(resp)) => {
                        if let Err(e) = udp.send_to(&resp, peer).await {
                            tracing::debug!(error = %e, "dns udp send failed");
                        }
                    },
                    Ok(None) => {}, // Drop: 不响应
                    Err(e) => {
                        tracing::debug!(error = %e, "dns udp handle_packet failed");
                    },
                }
            },
            Err(e) => {
                tracing::warn!(error = %e, "dns udp recv failed");
            },
        }
    }
}

/// recvmmsg 批收缓冲组：预分配一次循环复用。
///
/// Box 固定堆地址后填充 msg_name/msg_iov 自引用指针；构造后整体不移动。
#[cfg(all(target_os = "linux", target_env = "gnu"))]
struct DnsUdpRecvBatch {
    /// 各 slot 收包数据缓冲。
    bufs: Box<[[u8; DNS_UDP_PACKET_BUF]]>,
    /// 各 slot 发送方地址（内核写回）。
    addrs: Box<[libc::sockaddr_storage]>,
    /// iovec 数组：仅经 msg_hdr.msg_iov 指针间接访问。
    #[allow(dead_code)]
    // iovs 仅经 msgs[i].msg_hdr.msg_iov 指针间接引用，字段持所有权保地址固定
    iovs: Box<[libc::iovec]>,
    /// recvmmsg 消息向量（msg_len 为内核写回的各包实际长度）。
    msgs: Box<[libc::mmsghdr]>,
}
// SAFETY: msgs 的 msg_name/msg_iov 与 iovs 的 iov_base 均指向本结构自身
// Box 固定的堆缓冲（构造后不移动），无别名可变访问；整批仅在收包 task
// 内使用，不跨线程共享。裸指针使类型默认 !Send，但所有权语义实为
// 自包含——跨 .await 持有（handle_packet）不产生数据竞争。
#[cfg(all(target_os = "linux", target_env = "gnu"))]
unsafe impl Send for DnsUdpRecvBatch {}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
impl DnsUdpRecvBatch {
    /// 零值分配，地址固定后填充自引用指针。
    fn new() -> Self {
        // SAFETY: sockaddr_storage/mmsghdr 是 POD，全零为合法待填充状态
        // （msg_control 恒 null = 不取 ancillary，与 recv_from 语义一致）。
        let mut bufs: Box<[[u8; DNS_UDP_PACKET_BUF]]> =
            vec![[0u8; DNS_UDP_PACKET_BUF]; DNS_UDP_RECV_BATCH].into_boxed_slice();
        let mut addrs: Box<[libc::sockaddr_storage]> =
            vec![unsafe { std::mem::zeroed() }; DNS_UDP_RECV_BATCH].into_boxed_slice();
        let mut iovs: Box<[libc::iovec]> =
            vec![libc::iovec { iov_base: std::ptr::null_mut(), iov_len: 0 }; DNS_UDP_RECV_BATCH]
                .into_boxed_slice();
        let mut msgs: Box<[libc::mmsghdr]> =
            // SAFETY: mmsghdr 为 POD，全零为合法待填充态（msg_control 恒 null = 不取 ancillary）
            vec![unsafe { std::mem::zeroed() }; DNS_UDP_RECV_BATCH].into_boxed_slice();

        for i in 0..DNS_UDP_RECV_BATCH {
            iovs[i].iov_base = bufs[i].as_mut_ptr().cast();
            iovs[i].iov_len = DNS_UDP_PACKET_BUF;
            msgs[i].msg_hdr.msg_name = std::ptr::addr_of_mut!(addrs[i]).cast();
            msgs[i].msg_hdr.msg_namelen =
                std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            msgs[i].msg_hdr.msg_iov = std::ptr::addr_of_mut!(iovs[i]);
            msgs[i].msg_hdr.msg_iovlen = 1;
        }
        Self { bufs, addrs, iovs, msgs }
    }
}

/// 解析内核写回的 `sockaddr_storage` 为 `SocketAddr`（按 ss_family 判别）。
#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn sockaddr_storage_to_addr(ss: &libc::sockaddr_storage) -> Option<std::net::SocketAddr> {
    match ss.ss_family as libc::c_int {
        libc::AF_INET => {
            // SAFETY: ss_family == AF_INET 保证布局为 sockaddr_in。
            let a = unsafe { &*(ss as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            Some(std::net::SocketAddr::from(std::net::SocketAddrV4::new(
                std::net::Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)),
                u16::from_be(a.sin_port),
            )))
        },
        libc::AF_INET6 => {
            // SAFETY: ss_family == AF_INET6 保证布局为 sockaddr_in6。
            let a = unsafe { &*(ss as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>() };
            Some(std::net::SocketAddr::from(std::net::SocketAddrV6::new(
                std::net::Ipv6Addr::from(a.sin6_addr.s6_addr),
                u16::from_be(a.sin6_port),
                a.sin6_flowinfo,
                a.sin6_scope_id,
            )))
        },
        _ => None,
    }
}

/// [`spawn_inbounds`] 的部分成功错误（GH #592）：已起 listener 的 JoinHandle 随
/// 错误一并交回，让启动事务能显式 abort+join 收回端口。
///
/// 只丢弃这些 handle 等于 detach——listener 任务继续 accept，端口不释放。
#[derive(Debug)]
pub struct InboundStartError {
    /// 失败前已成功启动的 inbound listener 任务（启动序）。
    pub handles: Vec<JoinHandle<()>>,
    /// 原始启动错误（已带 inbound tag 上下文）。
    pub error: std::io::Error,
}

/// 遍历 BuiltConfig 的 inbounds，经 [`InboundRuntime`] spawn listener tasks。
///
/// 成功返回每个 inbound 的 JoinHandle（用于优雅关闭）。任一入站启动失败即带
/// tag 上抛（对齐 Go：入站创建失败 → core 启动失败退出），**已起 listener 的
/// handle 随 [`InboundStartError`] 交回调用方回滚**——本函数不自停已起任务。
pub async fn spawn_inbounds(
    built: &BuiltConfig,
    runtime: &Arc<InboundRuntime>,
) -> Result<Vec<JoinHandle<()>>, InboundStartError> {
    let mut handles = Vec::new();
    for ib in &built.inbounds {
        let handle = match runtime.start_inbound(ib).await {
            Ok(handle) => handle,
            Err(e) => {
                // bd 0z7u：绑定失败带 tag 上下文 ERROR 日志后 fatal（对齐 Go xray
                // 入站创建失败 → core 启动失败退出；裸 io::Error 无 tag 无法定位）。
                tracing::error!(tag = %ib.tag, protocol = %ib.entry.kind, error = %e, "inbound bind failed, aborting startup");
                return Err(InboundStartError {
                    handles,
                    error: std::io::Error::other(format!(
                        "inbound `{}` ({}) start failed: {e}",
                        ib.tag, ib.entry.kind
                    )),
                });
            },
        };
        handles.extend(handle);
    }
    // bd 0z7u：启动结束入站绑定汇总（哪些 tag 成功在监听）。
    tracing::info!(
        listening = handles.len(),
        tags = ?built.inbounds.iter().map(|ib| ib.tag.as_str()).collect::<Vec<_>>(),
        "inbound bind summary"
    );
    Ok(handles)
}

/// 单入站的 ohm 视图（方案 B）。
///
/// 生产链经 DefaultDispatcher（sniffing + stats + routing）：每个 inbound 一份 ohm
/// 快照，default 替换为携带该 inbound sniffing 配置与 tag 的 wrapper；master ohm 的
/// default 保持真实出站（避免递归）。wrapper 外再包 MuxCarrierHandler（Go
/// always.go:89 mux.NewServer 装饰器）：v1.mux.cool carrier 由 mux ServerWorker 接管，
/// 子会话回 wrapper。
///
/// bd vdl95：sniffing 配置（含 domainsExcluded/ipsExcluded）解析失败即 Err →
/// 入站构造失败 → 启动拒启；不再"排除了却不生效"。
fn per_inbound_ohm(
    ohm: &Arc<SimpleOhm>,
    dispatcher: Option<&Arc<xray_app_dispatcher::DefaultDispatcher>>,
    ib: &BuiltInbound,
    arm_scopes: &Arc<xray_frame::ArmScopeRegistry>,
    generation: u64,
    xudp_manager: Arc<xray_mux::session::XUDPManager>,
) -> std::io::Result<(Arc<SimpleOhm>, Option<Arc<PluginContext>>)> {
    let Some(d) = dispatcher else {
        return Ok((Arc::clone(ohm), None));
    };
    let snap = Arc::new(ohm.snapshot());
    let sniff = crate::wiring::try_sniffing_request_from_json(ib.sniffing_json.as_ref())?;
    let inbound_handler: Arc<dyn xray_app_dispatcher::DispatchHandler> =
        Arc::new(crate::wiring::InboundDispatchHandler::new(Arc::clone(d), sniff, &ib.tag));
    // §3.5.6 ①类托管：mux carrier ctx 随 inbound 登记进宿主注册表，
    // Instance::close 逆序关停（None 接线 = 测试装配，scope 走 Drop 兜底）。
    //
    // 登记凭据（GH #363）：mux ctx 长活 ⇒ 凭据随 ctx 存活 ⇒ 登记表条目随 mux
    // arm scope 关停摘除（表内不留已关 scope 的历史条目）。此处的调用方副本随
    // 本函数结束释放（scope 自持副本仍在 ⇒ 条目不摘——mux arm 仍活，宿主 close
    // 仍须经本表关停它）。
    let mux_ctx = Arc::new(xray_frame::PluginContext::for_plugin("muxcarrier"));
    // 无 tag 入站共用空 tag：mux arm 登记用代际号作内部键（GH #367），否则同 tag
    // upsert 会把先前 untagged 入站的 mux scope 替换并取消。
    let mux_scope_key = if ib.tag.is_empty() {
        format!("\u{0}u-mux:{generation}")
    } else {
        format!("mux:{}", ib.tag)
    };
    let _mux_registration = arm_scopes.register_with_generation(
        mux_scope_key,
        generation,
        Arc::clone(mux_ctx.arm_scope()),
    );
    snap.set_default(Arc::new(crate::wiring::MuxCarrierHandler::new(
        inbound_handler,
        Arc::clone(&mux_ctx),
        xudp_manager,
    )));
    Ok((snap, Some(mux_ctx)))
}

// ===========================================================================
// gRPC inbound 运行时（bd jezb）
// ===========================================================================

/// gRPC inbound 用户管理后端（`AlterInbound` 的 AddUser/RemoveUser 与
/// `GetInboundUsers` 的协议侧接线点）。
///
/// 对应 Go `handler.(proxy.UserManager)`：协议实现了即支持用户增删查，未实现时
/// 调用方按 [`ProxymanError::NotUserManager`] 明确拒绝（不静默成功）。
pub trait ApiUserManager: Send + Sync {
    fn add_user(&self, user: &ProtoUser) -> Result<(), ProxymanError>;
    fn remove_user(&self, email: &str) -> Result<(), ProxymanError>;
    fn get_user(&self, email: &str) -> Option<ProtoUser>;
    fn list_users(&self) -> Vec<ProtoUser>;
}

/// shadowsocks（legacy AEAD）用户管理适配：委托 [`SsInbound::server`] 的 validator。
///
/// validator 的 `Arc` 与 serve loop 共享，运行时增删对后续连接立即生效。
struct SsUserManager(Arc<SsInbound>);

impl ApiUserManager for SsUserManager {
    fn add_user(&self, user: &ProtoUser) -> Result<(), ProxymanError> {
        // Account 载荷沿用仓库既有约定（TypedMessage.value = account JSON，
        // 与 CLI `api add-user` 一致）。
        let account = user
            .account
            .as_ref()
            .ok_or_else(|| ProxymanError::UserParse("ss add_user requires account".into()))?;
        let js: serde_json::Value = serde_json::from_slice(&account.value)
            .map_err(|e| ProxymanError::UserParse(format!("ss account is not JSON: {e}")))?;
        let password = js
            .get("password")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ProxymanError::UserParse("ss account requires password".into()))?;
        let method =
            js.get("method").or_else(|| js.get("cipher")).and_then(|v| v.as_str()).unwrap_or("");
        let cipher = ss_cipher_from_str(method)
            .ok_or_else(|| ProxymanError::UserParse(format!("unknown ss method: {method}")))?;
        let account = xray_proxy_ss::config::MemoryAccount::from_proto(
            &xray_proto::xray::proxy::shadowsocks::Account {
                password: password.to_string(),
                cipher_type: cipher.as_i32(),
                iv_check: false,
            },
        )
        .map_err(|e| ProxymanError::UserParse(e.to_string()))?;
        self.0
            .server()
            .add_user(xray_proxy_ss::validator::MemoryUser {
                email: user.email.clone(),
                level: user.level,
                account,
            })
            .map_err(|e| ProxymanError::UserParse(e.to_string()))
    }

    fn remove_user(&self, email: &str) -> Result<(), ProxymanError> {
        self.0.server().remove_user(email).map_err(|e| ProxymanError::UserParse(e.to_string()))
    }

    /// account 不回填：ss validator 不保留原始 account 载荷（email/level 之外
    /// 无对应关系），GetInboundUsers 因此只回 email+level（Go 回完整 account）。
    fn get_user(&self, email: &str) -> Option<ProtoUser> {
        self.0.server().get_user(email).map(|u| user_proto(&u.email, u.level))
    }

    fn list_users(&self) -> Vec<ProtoUser> {
        self.0
            .server()
            .validator
            .get_all()
            .into_iter()
            .map(|u| user_proto(&u.email, u.level))
            .collect()
    }
}

/// (email, level) → proto `User`（account 不回填，见 [`SsUserManager::get_user`]）。
fn user_proto(email: &str, level: u32) -> ProtoUser {
    ProtoUser { level, email: email.to_string(), account: None }
}

// ===========================================================================
// 各协议用户热更（bd hl8q6，对标 Go `proxy/*.AddUser/RemoveUser`）
// ===========================================================================
//
// 载荷约定：`user.account.value` = 该协议配置里同一用户的 **JSON**（与 CLI
// `api add-user` 用 `extract_users_from_inbound` 产出的形态同源，也与既有 ss
// 实现一致）。各协议的 validator 都在 serve 循环里以 `Arc` 共享，故运行时增删
// 对**后续**连接立即生效；**删除**同时取消该用户在途连接（Go 760df396
// `MemoryAccount.Ctx/Cancel`：vless/vmess/trojan/ss/ss2022 已接线，wireguard 经
// `remove_peer` 拆 peer；hysteria/masque 尚未接线，见 2026-12-23 报告）。
//
// `get_user`/`list_users` 只回 email+level：validator 不保留原始 account 载荷
// （与 [`SsUserManager`] 同款已知差异，避免把凭据经 gRPC 回吐）。

/// 取 `user.account` 的 JSON 载荷。
fn account_json(user: &ProtoUser) -> Result<serde_json::Value, ProxymanError> {
    let account = user
        .account
        .as_ref()
        .ok_or_else(|| ProxymanError::UserParse("add_user requires account payload".into()))?;
    serde_json::from_slice(&account.value)
        .map_err(|e| ProxymanError::UserParse(format!("account payload is not JSON: {e}")))
}

/// 取 account JSON 里的非空字符串字段。
fn account_str(js: &serde_json::Value, key: &str) -> Result<String, ProxymanError> {
    js.get(key)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| ProxymanError::UserParse(format!("account requires non-empty `{key}`")))
}

/// vless 用户管理：委托 validator（与 serve loop 共享 Arc）。
struct VlessUserManager(Arc<dyn VlessValidator>);

impl ApiUserManager for VlessUserManager {
    fn add_user(&self, user: &ProtoUser) -> Result<(), ProxymanError> {
        let js = account_json(user)?;
        let proto = VlessProtoAccount {
            id: account_str(&js, "id")?,
            flow: js.get("flow").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            encryption: "none".to_string(),
            ..Default::default()
        };
        let account = VlessMemoryAccount::from_proto_account(&proto)
            .map_err(|e| ProxymanError::UserParse(format!("vless account: {e}")))?;
        self.0
            .add(VlessMemoryUser::new(user.email.clone(), user.level, account))
            .map_err(|e| ProxymanError::UserParse(e.to_string()))
    }

    fn remove_user(&self, email: &str) -> Result<(), ProxymanError> {
        self.0.del(email).map_err(|e| ProxymanError::UserParse(e.to_string()))
    }

    fn get_user(&self, email: &str) -> Option<ProtoUser> {
        self.0.get_by_email(email).map(|u| user_proto(&u.email, u.level))
    }

    fn list_users(&self) -> Vec<ProtoUser> {
        self.0.get_all().into_iter().map(|u| user_proto(&u.email, u.level)).collect()
    }
}

/// vmess 用户管理：validator 只提供 add/remove/count（无枚举面），列表面自持
/// (email → level) 索引；启动期由 settings JSON 种入。
struct VmessUserManager {
    validator: Arc<VmessTimedUserValidator>,
    users: parking_lot::Mutex<std::collections::BTreeMap<String, u32>>,
}

impl VmessUserManager {
    /// 从 settings JSON 种入初始用户索引（`clients`/`users`）。
    fn new(validator: Arc<VmessTimedUserValidator>, settings: &[u8]) -> Self {
        let mut users = std::collections::BTreeMap::new();
        let parsed = serde_json::from_slice::<serde_json::Value>(settings).ok();
        let list = parsed
            .as_ref()
            .and_then(|v| v.get("clients").filter(|c| !c.is_null()).or_else(|| v.get("users")))
            .and_then(|c| c.as_array());
        if let Some(clients) = list {
            for c in clients {
                let email = c.get("email").and_then(|x| x.as_str()).unwrap_or("");
                if !email.is_empty() {
                    let level = c.get("level").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
                    users.insert(email.to_string(), level);
                }
            }
        }
        Self { validator, users: parking_lot::Mutex::new(users) }
    }
}

impl ApiUserManager for VmessUserManager {
    fn add_user(&self, user: &ProtoUser) -> Result<(), ProxymanError> {
        let js = account_json(user)?;
        let id = account_str(&js, "id")?;
        let uuid = UUID::parse(&id).ok_or_else(|| {
            ProxymanError::UserParse(format!("vmess invalid uuid: {} bytes", id.len()))
        })?;
        let account = VmessMemoryAccount::new(uuid);
        VmessValidator::add(
            &*self.validator,
            VmessMemoryUser::new(user.email.clone(), account).with_level(user.level),
        )
        .map_err(|e| ProxymanError::UserParse(e.to_string()))?;
        self.users.lock().insert(user.email.clone(), user.level);
        Ok(())
    }

    fn remove_user(&self, email: &str) -> Result<(), ProxymanError> {
        self.users.lock().remove(email);
        if VmessValidator::remove(&*self.validator, email) {
            Ok(())
        } else {
            Err(ProxymanError::UserParse(format!("vmess user not found: {email}")))
        }
    }

    fn get_user(&self, email: &str) -> Option<ProtoUser> {
        self.users.lock().get(email).map(|level| user_proto(email, *level))
    }

    fn list_users(&self) -> Vec<ProtoUser> {
        self.users.lock().iter().map(|(email, level)| user_proto(email, *level)).collect()
    }
}

/// trojan 用户管理：委托 validator（与 serve loop 共享 Arc）。
struct TrojanUserManager(Arc<xray_proxy_trojan::Validator>);

impl ApiUserManager for TrojanUserManager {
    fn add_user(&self, user: &ProtoUser) -> Result<(), ProxymanError> {
        let js = account_json(user)?;
        let account = TrojanMemoryAccount::new(account_str(&js, "password")?);
        self.0
            .add(TrojanMemoryUser::new(user.email.clone(), user.level, account))
            .map_err(|e| ProxymanError::UserParse(e.to_string()))
    }

    fn remove_user(&self, email: &str) -> Result<(), ProxymanError> {
        self.0.del(email).map_err(|e| ProxymanError::UserParse(e.to_string()))
    }

    fn get_user(&self, email: &str) -> Option<ProtoUser> {
        self.0.get_by_email(email).map(|u| user_proto(&u.email, u.level))
    }

    fn list_users(&self) -> Vec<ProtoUser> {
        self.0.get_all().into_iter().map(|u| user_proto(&u.email, u.level)).collect()
    }
}

/// ss2022 多用户管理（单用户/中继模式无用户表，仍按 NotUserManager 明确拒绝）。
struct Ss2022UserManager(Arc<xray_proxy_ss::ss2022::MultiUserInbound>);

impl ApiUserManager for Ss2022UserManager {
    fn add_user(&self, user: &ProtoUser) -> Result<(), ProxymanError> {
        let js = account_json(user)?;
        let psk = xray_proxy_ss::ss2022::psk_from_base64(&account_str(&js, "password")?)
            .map_err(|e| ProxymanError::UserParse(format!("ss2022 PSK: {e}")))?;
        self.0
            .add_user(xray_proxy_ss::ss2022::Ss2022User {
                email: user.email.clone(),
                level: user.level,
                psk,
            })
            .map_err(|e| ProxymanError::UserParse(e.to_string()))
    }

    fn remove_user(&self, email: &str) -> Result<(), ProxymanError> {
        self.0.remove_user(email).map_err(|e| ProxymanError::UserParse(e.to_string()))
    }

    /// account 不回填（同 [`SsUserManager`]）：用户表不保留原始 PSK 载荷。
    fn get_user(&self, email: &str) -> Option<ProtoUser> {
        self.list_users().into_iter().find(|u| u.email == email)
    }

    fn list_users(&self) -> Vec<ProtoUser> {
        self.0.user_emails().into_iter().map(|(email, level)| user_proto(&email, level)).collect()
    }
}

/// wireguard 用户管理：委托 handler 的 [`WgUserRegistry`]（与 accept loop 共享）。
struct WgUserManager(Arc<xray_proxy_wireguard::WireguardInboundHandler>);

impl ApiUserManager for WgUserManager {
    fn add_user(&self, user: &ProtoUser) -> Result<(), ProxymanError> {
        let js = account_json(user)?;
        let peer = xray_proxy_wireguard::PeerConfig {
            public_key: account_str(&js, "public_key")?,
            pre_shared_key: js
                .get("pre_shared_key")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            endpoint: js.get("endpoint").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            keep_alive: js.get("keep_alive").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            allowed_ips: js
                .get("allowed_ips")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect())
                .unwrap_or_default(),
            level: user.level,
            email: user.email.clone(),
        };
        self.0
            .user_registry()
            .add_user(user.email.clone(), user.level, peer)
            .map_err(|e| ProxymanError::UserParse(e.to_string()))
    }

    fn remove_user(&self, email: &str) -> Result<(), ProxymanError> {
        self.0
            .user_registry()
            .remove_user(email)
            .map_err(|e| ProxymanError::UserParse(e.to_string()))
    }

    fn get_user(&self, email: &str) -> Option<ProtoUser> {
        self.0.user_registry().get_user(email).map(|u| user_proto(&u.email, u.level))
    }

    fn list_users(&self) -> Vec<ProtoUser> {
        self.0
            .user_registry()
            .list_users()
            .into_iter()
            .map(|u| user_proto(&u.email, u.level))
            .collect()
    }
}

/// hysteria 用户管理（bd ctiwx）：委托 [`MultiUserValidator`]（与 serve loop 共享
/// 同一 `Arc`，增删对后续连接立即生效——Go `proxy/hysteria/server.go:62-75`）。
///
/// account 载荷沿本文件既有约定：gRPC `AlterInbound` 入口已把 wire 上的
/// `hysteria.account.Account{auth}` proto 经 `account::normalize_user_account`
/// 规范成内部 JSON `{"auth": …}`，此处按 JSON 消费。
struct HysteriaUserManager(Arc<xray_proxy_hysteria::MultiUserValidator>);

impl ApiUserManager for HysteriaUserManager {
    fn add_user(&self, user: &ProtoUser) -> Result<(), ProxymanError> {
        let js = account_json(user)?;
        let auth = account_str(&js, "auth")?;
        let u =
            xray_proxy_hysteria::HysteriaUser::new(user.email.clone(), auth).with_level(user.level);
        self.0.add(&u).map_err(|e| ProxymanError::UserParse(e.to_string()))
    }

    fn remove_user(&self, email: &str) -> Result<(), ProxymanError> {
        self.0.remove(email).map_err(|e| ProxymanError::UserParse(e.to_string()))
    }

    fn get_user(&self, email: &str) -> Option<ProtoUser> {
        self.0.list().into_iter().find(|u| u.email == email).map(|u| u.to_proto_user())
    }

    fn list_users(&self) -> Vec<ProtoUser> {
        self.0.list().into_iter().map(|u| u.to_proto_user()).collect()
    }
}

struct InboundSlot {
    /// 启动代际（GH #355）：同 tag 旧代的迟到回滚/登记不得触及新代 slot。
    generation: u64,
    /// proxy_settings 的 type_url（`xray.proxy.{kind}.Config`），ListInbounds 回填。
    proxy_type_url: String,
    /// 单入站取消令牌——shutdown token 的子令牌，RemoveInbound 只停这一个。
    cancel: CancellationToken,
    /// 停止完成信号（GH #369）：RemoveInbound 取消令牌后等它排空再返回。
    stop: Arc<InboundStopSignal>,
    users: Option<Arc<dyn ApiUserManager>>,
    /// 本入站的 mux carrier arm ctx（dispatcher 装配时存在，GH #363）：
    /// RemoveInbound 须显式关停它，否则 registry 条目永久滞留。
    mux_ctx: Option<Arc<PluginContext>>,
}

/// staged 启动候选（GH #355 redesign）：bind + serving task admission + arm registration
/// 全部成功前不进入 active 表（`contains` / `list` / `user_manager` 均不可见）。
struct InboundCandidateSlot {
    generation: u64,
    proxy_type_url: String,
    cancel: CancellationToken,
    stop: Arc<InboundStopSignal>,
    users: Option<Arc<dyn ApiUserManager>>,
    /// `spawn_one_inbound` 返回 Ok（listener / serve 壳 / arm 登记均已准入）。
    admitted: bool,
    /// per-inbound mux carrier arm ctx（启动失败/取消时须关停释放登记，GH #363）。
    mux_ctx: Option<Arc<PluginContext>>,
}

/// 已被 RemoveInbound 摘除、等待本代 listener/arm 排空的旧代（#369 drain receipt）。
struct RetiredInboundGeneration {
    generation: u64,
    stop: Arc<InboundStopSignal>,
}

/// Inbound 管理状态（GH #355 两阶段）：active 表 + staged candidates + 旧代 retired。
struct InboundRegistryState {
    active: BoundedRegistry<String, InboundSlot>,
    candidates: HashMap<String, InboundCandidateSlot>,
    retired: HashMap<String, Vec<RetiredInboundGeneration>>,
    /// 无 tag 入站（GH #367）：Go `untaggedHandlers` 切片；以代际号作内部唯一
    /// 身份（不占空字符串 tag 槽，按 tag 寻址的 API 看不到它们）。
    untagged: BTreeMap<u64, InboundSlot>,
}

impl InboundRegistryState {
    fn new() -> Self {
        Self {
            active: BoundedRegistry::new(INBOUND_REGISTRY_CAP, Eviction::Reject),
            candidates: HashMap::new(),
            retired: HashMap::new(),
            untagged: BTreeMap::new(),
        }
    }

    fn get(&self, tag: &str) -> Option<&InboundSlot> {
        self.active.get(tag)
    }

    /// 同 tag 尚未排空的旧代 drain 信号（清掉已排空的陈旧条目）。
    fn retired_waits(&mut self, tag: &str) -> Vec<Arc<InboundStopSignal>> {
        let Some(list) = self.retired.get_mut(tag) else { return Vec::new() };
        list.retain(|r| !r.stop.is_drained());
        let waits: Vec<_> = list.iter().map(|r| Arc::clone(&r.stop)).collect();
        if list.is_empty() {
            self.retired.remove(tag);
        }
        waits
    }

    fn cleanup_retired(&mut self, tag: &str, generation: u64) {
        if let Some(list) = self.retired.get_mut(tag) {
            list.retain(|r| r.generation != generation && !r.stop.is_drained());
            if list.is_empty() {
                self.retired.remove(tag);
            }
        }
    }
}

/// 单入站停止完成信号（GH #369）。
///
/// 每个逻辑入站的 serve 监视壳（[`spawn_inbound_serve`] 外层任务）进入时
/// `begin()` 记账、结束（listener 已 drop + arm scope 已排空）时 `complete()`
/// 记账；[`InboundRuntime::start_inbound`] 在全部 serve 壳提交完（含失败回滚）
/// 后 `seal()`。`RemoveInbound` 取消 per-inbound token 后等 `sealed && pending == 0`，
/// 再按 `timed_out` 区分「排空成功」与「超时兜底」——绝不提前报成功。
#[derive(Default)]
struct InboundStopSignal {
    state: parking_lot::Mutex<StopState>,
    notify: tokio::sync::Notify,
    timed_out: AtomicBool,
}

#[derive(Default)]
struct StopState {
    sealed: bool,
    pending: usize,
}

impl InboundStopSignal {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// 一个 serve 监视壳开始（在 spawn 前置记账，防 remove 先观察到 pending==0）。
    fn begin(&self) {
        self.state.lock().pending += 1;
    }

    /// 一个 serve 监视壳结束（含被 abort / panic 展开，由 Drop 守卫调用）。
    fn complete(&self, timed_out: bool) {
        if timed_out {
            self.timed_out.store(true, Ordering::Release);
        }
        {
            let mut s = self.state.lock();
            s.pending = s.pending.saturating_sub(1);
        }
        self.notify.notify_waiters();
    }

    /// 启动阶段已结束（之后不会再有本代 serve 壳登记）。
    fn seal(&self) {
        self.state.lock().sealed = true;
        self.notify.notify_waiters();
    }

    fn is_drained(&self) -> bool {
        let s = self.state.lock();
        s.sealed && s.pending == 0
    }

    /// 等启动封口且本代全部 serve 壳结束（listener drop + arm drain 完成）。
    async fn wait_drained(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_drained() {
                return;
            }
            notified.await;
        }
    }
}

/// [`InboundRuntime::start_inbound`] 退出（含任何错误返回）时封口停止信号。
struct StartStopSeal(Arc<InboundStopSignal>);

impl Drop for StartStopSeal {
    fn drop(&mut self) {
        self.0.seal();
    }
}

/// serve 监视壳的完成记账守卫（GH #369）：任务结束（含提前 return / panic 展开 /
/// 被 abort）时必减 pending 并唤醒等待者；`timed_out` 记排空超时结果。
struct ServeStopCompletion {
    signal: Option<Arc<InboundStopSignal>>,
    timed_out: bool,
}

impl ServeStopCompletion {
    fn mark_timed_out(&mut self) {
        self.timed_out = true;
    }
}

impl Drop for ServeStopCompletion {
    fn drop(&mut self) {
        if let Some(signal) = &self.signal {
            signal.complete(self.timed_out);
        }
    }
}

tokio::task_local! {
    /// 当前 task 正在启动的入站代际：协议 builder 的用户管理器登记与 arm scope
    /// 登记都按它做代际校验（GH #355/363）。
    static INBOUND_START_GENERATION: u64;
    /// 当前 task 正在启动的入站停止信号（GH #369）：`spawn_inbound_serve`
    /// 取它把每个 serve 监视壳的完成记账进 slot 信号。
    static INBOUND_STOP_SIGNAL: Arc<InboundStopSignal>;
}

/// 生产注册表容量上界（xiuvr-3a）：配置文件 inbound 数量工程上远小于此；
/// 超限 `Eviction::Reject` fail-closed（insert Err 显式上抛），不静默淘汰。
const INBOUND_REGISTRY_CAP: usize = 1024;

/// 并发回归测试用的启动相位（GH #355；仅测试编译单元可见）。
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StartPhase {
    /// staged candidate 已登记（尚未对外发布 active）、尚未构建/绑定 listener。
    AfterSlotInsert,
    /// `spawn_one_inbound` 已返回、尚未执行 retired drain 等待/active 提交判定。
    AfterSpawnBeforeCommit,
}

#[cfg(test)]
type StartHook = Arc<
    dyn Fn(StartPhase, String, u64) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

/// 生产 inbound 运行时（bd jezb）：gRPC `HandlerService` 的 inbound 域后端。
///
/// 持有真实 ohm / dispatcher / policy 与实例 shutdown token，使 `AddInbound` 走与
/// 配置期完全相同的 `spawn_one_inbound` 路径起 listener（bind 失败原样上抛），
/// `RemoveInbound` 通过 per-inbound 令牌单独停一个入站。
pub struct InboundRuntime {
    ohm: Arc<SimpleOhm>,
    dispatcher: Option<Arc<xray_app_dispatcher::DefaultDispatcher>>,
    /// dispatcher 装配时注入的 policy manager（http inbound 按 userLevel 查
    /// handshake 超时等 per-level 策略）。
    policy: Option<Arc<dyn xray_features::policy::PolicyManager>>,
    shutdown: CancellationToken,
    /// 宿主 arm scope 登记表（bd a9xgp：Instance 建一份，经本件注入各 inbound
    /// arm 的 `PluginContext`；`Instance::close` 逆序显式关停全部 arm）。
    arm_scopes: Arc<xray_frame::ArmScopeRegistry>,
    /// 本 Instance 的 MASQUE 认证闸登记表（GH #730）：masque proxy 入站登记 users
    /// 闸，同 Instance 的 transport 形态 listener 逐请求解析；跨 Instance 互不可见。
    masque_auth: Arc<xray_transport_masque::hub::MasqueAuthRegistry>,
    /// 本 Instance 的 XUDP 会话管理器（GH #710）：本实例的全部 mux/reverse
    /// carrier 注入同一份（cone-NAT 复用）；跨 Instance 互不可见。
    xudp_manager: Arc<xray_mux::session::XUDPManager>,
    /// 本 Instance 的出站网卡策略（GH #713）：TUN 入站发布绑定租约的槽。
    outbound_iface_policy: xray_transport::system_dialer::OutboundInterfacePolicy,
    /// 本 Instance 每 listener 的闸上限 `(handshake, established)`（GH #597）：
    /// 启动时 scope 进 spawn_one_inbound/serve future，不依赖可被覆盖的全局旋钮。
    listener_limits: Option<(usize, usize)>,
    /// 已发布入站 + staged 候选 + 旧代 retired（GH #355 两阶段；active 表由
    /// udf `BoundedRegistry` 承载——BTreeMap 确定序 = tag 升序，ListInbounds 顺序稳定）。
    slots: parking_lot::RwLock<InboundRegistryState>,
    /// 入站启动代际分配器（单调递增，同 tag 换代亦换号）。
    next_generation: AtomicU64,
    /// 测试相位闸（GH #355）：确定性并发用例在 slot 发布后/提交前插入屏障。
    #[cfg(test)]
    start_hook: parking_lot::Mutex<Option<StartHook>>,
}

impl InboundRuntime {
    #[must_use]
    pub fn new(
        ohm: Arc<SimpleOhm>,
        dispatcher: Option<Arc<xray_app_dispatcher::DefaultDispatcher>>,
        shutdown: CancellationToken,
        arm_scopes: Arc<xray_frame::ArmScopeRegistry>,
    ) -> Self {
        let policy = dispatcher.as_ref().and_then(|d| d.policy_manager.clone());
        Self {
            ohm,
            dispatcher,
            policy,
            shutdown,
            arm_scopes,
            masque_auth: Arc::new(xray_transport_masque::hub::MasqueAuthRegistry::new()),
            xudp_manager: {
                let mut manager = xray_mux::session::XUDPManager::new();
                manager.start_cleanup();
                Arc::new(manager)
            },
            outbound_iface_policy: xray_transport::system_dialer::OutboundInterfacePolicy::new(),
            listener_limits: None,
            slots: parking_lot::RwLock::new(InboundRegistryState::new()),
            next_generation: AtomicU64::new(0),
            #[cfg(test)]
            start_hook: parking_lot::Mutex::new(None),
        }
    }

    #[cfg(test)]
    async fn run_start_hook(&self, phase: StartPhase, tag: &str, generation: u64) {
        let hook = self.start_hook.lock().clone();
        if let Some(hook) = hook {
            hook(phase, tag.to_string(), generation).await;
        }
    }

    /// 宿主 arm scope 登记表（装配期接线 inbound arm `PluginContext` 用）。
    pub fn arm_scopes(&self) -> &Arc<xray_frame::ArmScopeRegistry> {
        &self.arm_scopes
    }

    /// 本 Instance 的 MASQUE 认证登记表（GH #730）：masque inbound 登记 users 闸，
    /// transport 形态 listener 注入同一张表。
    pub fn masque_auth(&self) -> &Arc<xray_transport_masque::hub::MasqueAuthRegistry> {
        &self.masque_auth
    }

    /// 本 Instance 的 XUDP 会话管理器（GH #710）。
    #[must_use]
    pub fn xudp_manager(&self) -> Arc<xray_mux::session::XUDPManager> {
        Arc::clone(&self.xudp_manager)
    }

    /// 注入所属 Instance 的 XUDP 管理器（生产装配链用；未注入 = 本 runtime 私有）。
    #[must_use]
    pub fn with_xudp_manager(mut self, manager: Arc<xray_mux::session::XUDPManager>) -> Self {
        self.xudp_manager = manager;
        self
    }

    /// 本 Instance 的出站网卡策略（GH #713）。
    #[must_use]
    pub fn outbound_iface_policy(&self) -> xray_transport::system_dialer::OutboundInterfacePolicy {
        self.outbound_iface_policy.clone()
    }

    /// 注入所属 Instance 的出站网卡策略（生产装配链用；未注入 = 本 runtime 私有）。
    #[must_use]
    pub fn with_outbound_iface_policy(
        mut self,
        policy: xray_transport::system_dialer::OutboundInterfacePolicy,
    ) -> Self {
        self.outbound_iface_policy = policy;
        self
    }

    /// 注入本 Instance 的每 listener 闸上限（GH #597）：配置期与 gRPC 动态
    /// AddInbound 起的 listener 都继承这组上限，不再读取会被其它 Instance 覆盖的
    /// 进程级旋钮。
    #[must_use]
    pub fn with_listener_limits(
        mut self,
        handshake_limit: usize,
        established_limit: usize,
    ) -> Self {
        self.listener_limits = Some((handshake_limit, established_limit));
        self
    }

    /// 启动一个 inbound：两阶段（GH #355）——`bind + serving task admission + arm
    /// registration` 全部成功前只登记为 **staged candidate**（不进入 active 表 ⇒
    /// `contains`/`list`/`user_manager` 不对外可见），提交时再发布 active generation。
    ///
    /// 同 tag 已有 active/candidate → `AlreadyExists`（锁内原子）；旧代已被
    /// RemoveInbound 摘除但仍在 drain 时，新候选可先 staged，提交前等待旧代
    /// retired stop 排空（bind-conflicting 资源释放）后才可发布。
    ///
    /// # Errors
    ///
    /// - 同 tag 已登记/正在启动 → [`std::io::ErrorKind::AlreadyExists`]
    /// - listener 绑定/协议配置失败 → 原错误上抛
    /// - 启动期间被取消/摘除 → [`std::io::ErrorKind::Interrupted`]
    pub async fn start_inbound(&self, ib: &BuiltInbound) -> std::io::Result<Vec<JoinHandle<()>>> {
        let cancel = self.shutdown.child_token();
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed) + 1;
        let stop = InboundStopSignal::new();
        // 无论从哪个分支返回（含 pre-spawn 失败）都要封口：并发 RemoveInbound
        // 可能已摘走本代候选并在等停止信号（GH #369）。
        let _seal = StartStopSeal(Arc::clone(&stop));
        let type_url = format!("xray.proxy.{}.Config", ib.entry.kind);
        // GH #367 Go parity：空 tag 不查重、不入表（多个无 tag 入站并存）。
        if !ib.tag.is_empty() {
            let mut state = self.slots.write();
            if state.active.get(ib.tag.as_str()).is_some()
                || state.candidates.contains_key(ib.tag.as_str())
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("existing tag found: {}", ib.tag),
                ));
            }
            state.candidates.insert(
                ib.tag.clone(),
                InboundCandidateSlot {
                    generation,
                    proxy_type_url: type_url.clone(),
                    cancel: cancel.clone(),
                    stop: Arc::clone(&stop),
                    users: None,
                    admitted: false,
                    mux_ctx: None,
                },
            );
        }
        #[cfg(test)]
        self.run_start_hook(StartPhase::AfterSlotInsert, &ib.tag, generation).await;
        let (per_ohm, mux_ctx) = match per_inbound_ohm(
            &self.ohm,
            self.dispatcher.as_ref(),
            ib,
            &self.arm_scopes,
            generation,
            Arc::clone(&self.xudp_manager),
        ) {
            Ok(o) => o,
            Err(e) => {
                self.remove_candidate_if_generation(&ib.tag, generation);
                return Err(e);
            },
        };
        if !ib.tag.is_empty() && mux_ctx.is_some() {
            let mut state = self.slots.write();
            if let Some(candidate) = state.candidates.get_mut(ib.tag.as_str())
                && candidate.generation == generation
            {
                candidate.mux_ctx = mux_ctx.clone();
            }
        }
        let listener_limits = self.listener_limits;
        let spawn_fut =
            spawn_one_inbound(ib, per_ohm, self.policy.clone(), cancel.clone(), Some(self));
        let started = INBOUND_START_GENERATION
            .scope(
                generation,
                INBOUND_STOP_SIGNAL.scope(Arc::clone(&stop), async move {
                    match listener_limits {
                        Some((handshake, established)) => {
                            xray_transport::handshake_gate::with_listener_limits(
                                handshake,
                                established,
                                spawn_fut,
                            )
                            .await
                        },
                        None => spawn_fut.await,
                    }
                }),
            )
            .await;
        if started.is_ok() {
            // bind + serving admission + arm registration 均成功：本代不再 spawn
            // serve 壳，提前封口 ⇒ Remove 可在提交等待期间观察 drain receipt。
            stop.seal();
            if !ib.tag.is_empty() {
                let mut state = self.slots.write();
                if let Some(candidate) = state.candidates.get_mut(ib.tag.as_str())
                    && candidate.generation == generation
                {
                    candidate.admitted = true;
                }
            }
        }
        #[cfg(test)]
        self.run_start_hook(StartPhase::AfterSpawnBeforeCommit, &ib.tag, generation).await;
        match started {
            Err(e) => {
                // 仅摘本代候选：旧代迟到失败不得删掉同 tag 新代替换者（GH #355）。
                self.remove_candidate_if_generation(&ib.tag, generation);
                let _ = shutdown_mux_ctx(mux_ctx.as_ref()).await;
                Err(e)
            },
            Ok(handles) => {
                let result = self
                    .commit_candidate(
                        &ib.tag,
                        generation,
                        &type_url,
                        mux_ctx.clone(),
                        &cancel,
                        &stop,
                        handles,
                    )
                    .await;
                if result.is_err() {
                    let _ = shutdown_mux_ctx(mux_ctx.as_ref()).await;
                }
                result
            },
        }
    }

    /// 提交 staged 候选：等待所有旧代 retired drain receipt 后发布 active generation；
    /// 等待/发布均按 `(tag, generation)` 校验，迟到候选不能发布、不能触碰新代。
    #[allow(clippy::too_many_arguments)]
    async fn commit_candidate(
        &self,
        tag: &str,
        generation: u64,
        proxy_type_url: &str,
        mux_ctx: Option<Arc<PluginContext>>,
        cancel: &CancellationToken,
        stop: &Arc<InboundStopSignal>,
        handles: Vec<JoinHandle<()>>,
    ) -> std::io::Result<Vec<JoinHandle<()>>> {
        let cancelled = || {
            std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                format!("inbound {tag} cancelled during start"),
            )
        };
        enum Publish {
            Done,
            Retry,
            Cancelled,
            Full(String),
        }
        if tag.is_empty() {
            if cancel.is_cancelled() {
                return Err(cancelled());
            }
            // 无 tag 入站（GH #367）：以本代 generation 作内部身份发布，对外列在
            // `list()`（Go `ListHandlers` 含 untagged）；容量与 tagged 共用总上限。
            let registry_full = {
                let mut state = self.slots.write();
                if state.active.len() + state.untagged.len() >= INBOUND_REGISTRY_CAP {
                    true
                } else {
                    state.untagged.insert(
                        generation,
                        InboundSlot {
                            generation,
                            proxy_type_url: proxy_type_url.to_string(),
                            cancel: cancel.clone(),
                            stop: Arc::clone(stop),
                            users: None,
                            mux_ctx,
                        },
                    );
                    false
                }
            };
            if registry_full {
                cancel.cancel();
                stop.wait_drained().await;
                return Err(std::io::Error::other(format!(
                    "inbound registry full: capacity {INBOUND_REGISTRY_CAP}"
                )));
            }
            return Ok(handles);
        }
        loop {
            if cancel.is_cancelled() {
                self.remove_candidate_if_generation(tag, generation);
                return Err(cancelled());
            }
            let waits = {
                let mut state = self.slots.write();
                if !state.candidates.get(tag).is_some_and(|c| c.generation == generation) {
                    cancel.cancel();
                    return Err(cancelled());
                }
                state.retired_waits(tag)
            };
            if waits.is_empty() {
                let outcome = {
                    let mut state = self.slots.write();
                    let still_mine =
                        state.candidates.get(tag).is_some_and(|c| c.generation == generation);
                    if !still_mine || cancel.is_cancelled() {
                        if still_mine {
                            state.candidates.remove(tag);
                        }
                        Publish::Cancelled
                    } else if state
                        .retired
                        .get(tag)
                        .is_some_and(|list| list.iter().any(|retired| !retired.stop.is_drained()))
                    {
                        Publish::Retry
                    } else if state.active.len() + state.untagged.len() >= INBOUND_REGISTRY_CAP {
                        // 总容量（tagged + untagged）共用上限（GH #367）。
                        state.candidates.remove(tag);
                        Publish::Full(format!("capacity {INBOUND_REGISTRY_CAP}"))
                    } else {
                        let slot = {
                            let candidate = state.candidates.get(tag).expect("checked above");
                            InboundSlot {
                                generation,
                                proxy_type_url: candidate.proxy_type_url.clone(),
                                cancel: candidate.cancel.clone(),
                                stop: Arc::clone(&candidate.stop),
                                users: candidate.users.clone(),
                                mux_ctx: candidate.mux_ctx.clone(),
                            }
                        };
                        match state.active.insert(tag.to_string(), slot) {
                            Ok(()) => {
                                state.candidates.remove(tag);
                                state.retired.remove(tag);
                                Publish::Done
                            },
                            Err(e) => {
                                state.candidates.remove(tag);
                                Publish::Full(e.to_string())
                            },
                        }
                    }
                };
                match outcome {
                    Publish::Done => return Ok(handles),
                    Publish::Retry => continue,
                    Publish::Cancelled => {
                        cancel.cancel();
                        return Err(cancelled());
                    },
                    Publish::Full(e) => {
                        cancel.cancel();
                        stop.wait_drained().await;
                        return Err(std::io::Error::other(format!("inbound registry full: {e}")));
                    },
                }
            }
            let drain = async {
                for old in &waits {
                    old.wait_drained().await;
                }
            };
            tokio::select! {
                _ = cancel.cancelled() => {
                    self.remove_candidate_if_generation(tag, generation);
                    return Err(cancelled());
                },
                _ = drain => {},
            }
        }
    }

    /// 仅摘除本代 staged 候选（GH #355）。
    fn remove_candidate_if_generation(&self, tag: &str, generation: u64) -> bool {
        if tag.is_empty() {
            return false;
        }
        let mut state = self.slots.write();
        if state.candidates.get(tag).is_some_and(|c| c.generation == generation) {
            state.candidates.remove(tag);
            true
        } else {
            false
        }
    }

    /// 代际校验摘除 active 或 candidate：仅 `(tag, generation)` 匹配才摘（GH #355）。
    #[cfg(test)]
    fn remove_slot_if_generation(&self, tag: &str, generation: u64) -> bool {
        if tag.is_empty() {
            return false;
        }
        let mut state = self.slots.write();
        if state.active.get(tag).is_some_and(|slot| slot.generation == generation) {
            if let Some(slot) = state.active.remove(tag)
                && let Some(mux_ctx) = slot.mux_ctx
            {
                mux_ctx.arm_scope().cancel();
            }
            return true;
        }
        if state.candidates.get(tag).is_some_and(|c| c.generation == generation) {
            if let Some(candidate) = state.candidates.remove(tag)
                && let Some(mux_ctx) = candidate.mux_ctx
            {
                mux_ctx.arm_scope().cancel();
            }
            return true;
        }
        false
    }

    /// tag 是否已发布为 active（对应 Go `ihm.GetHandler` 的存在性检查；staged candidate
    /// 不对外可见）。
    #[must_use]
    pub fn contains(&self, tag: &str) -> bool {
        self.slots.read().get(tag).is_some()
    }

    /// 停止并注销一个入站（active 或 staged candidate）。对应 Go `ihm.RemoveHandler`。
    ///
    /// GH #369/#355：摘除本代（active 或 candidate）后取消本代 token，等本代 serve
    /// 壳全部结束 + arm 排空（drain receipt）。已 admitted 的代进入 retired 表，直到
    /// 本代排空后才摘除；同 tag 新候选提交前必须等 retired 排空。旧代迟到 close/回滚
    /// 只摘自己的 generation，不会触碰同 tag 新代。
    ///
    /// # Errors
    ///
    /// - tag 不存在（无 active 无 candidate）→ [`ProxymanError::HandlerNotFound`]
    /// - 排空超时（剩余任务已 abort 兜底）→ [`ProxymanError::Other`]
    pub async fn remove_inbound(&self, tag: &str) -> Result<(), ProxymanError> {
        let (stop, cancel, retired_generation, mux_ctx) = {
            let mut state = self.slots.write();
            if let Some(slot) = state.active.remove(tag) {
                let generation = slot.generation;
                let stop = Arc::clone(&slot.stop);
                state
                    .retired
                    .entry(tag.to_string())
                    .or_default()
                    .push(RetiredInboundGeneration { generation, stop: Arc::clone(&stop) });
                (stop, slot.cancel, Some(generation), slot.mux_ctx)
            } else if let Some(candidate) = state.candidates.remove(tag) {
                let generation = candidate.generation;
                let stop = Arc::clone(&candidate.stop);
                let cancel = candidate.cancel.clone();
                let mux_ctx = candidate.mux_ctx;
                let retired_generation = if candidate.admitted {
                    state
                        .retired
                        .entry(tag.to_string())
                        .or_default()
                        .push(RetiredInboundGeneration { generation, stop: Arc::clone(&stop) });
                    Some(generation)
                } else {
                    None
                };
                (stop, cancel, retired_generation, mux_ctx)
            } else {
                return Err(ProxymanError::HandlerNotFound(tag.to_string()));
            }
        };
        cancel.cancel();
        // 旧代晚到的 serve 壳只完成本代 stop 信号（Arc 随条目所有权带走），摸不到
        // 同 tag 新代 active/candidate ⇒ 不会关掉替换者（GH #355 + #369）。
        let (_, mux_timed_out) =
            tokio::join!(stop.wait_drained(), shutdown_mux_ctx(mux_ctx.as_ref()));
        if let Some(generation) = retired_generation {
            let mut state = self.slots.write();
            state.cleanup_retired(tag, generation);
        }
        if stop.timed_out.load(Ordering::Acquire) || mux_timed_out {
            return Err(ProxymanError::Other(format!(
                "inbound `{tag}` removed but arm drain timed out (residual tasks aborted)"
            )));
        }
        Ok(())
    }

    /// 已启动入站的 (tag, proxy_settings type_url)：无 tag 条目在前（空 tag，
    /// Go `ListHandlers` 口径，GH #367），随后 tagged 按 tag 升序（BTreeMap 确定序）。
    #[must_use]
    pub fn list(&self) -> Vec<(String, String)> {
        let state = self.slots.read();
        let mut out: Vec<(String, String)> = state
            .untagged
            .values()
            .map(|slot| (String::new(), slot.proxy_type_url.clone()))
            .collect();
        out.extend(
            state.active.iter().map(|(tag, slot)| (tag.clone(), slot.proxy_type_url.clone())),
        );
        out
    }

    /// 取入站的用户管理器。
    ///
    /// # Errors
    ///
    /// tag 不存在 → [`ProxymanError::HandlerNotFound`]；协议不支持用户管理 →
    /// [`ProxymanError::NotUserManager`]（Go 类型断言失败的等价语义）。
    pub fn user_manager(&self, tag: &str) -> Result<Arc<dyn ApiUserManager>, ProxymanError> {
        let state = self.slots.read();
        let slot = state.get(tag);
        let slot = slot.ok_or_else(|| ProxymanError::HandlerNotFound(tag.to_string()))?;
        slot.users.clone().ok_or(ProxymanError::NotUserManager)
    }

    /// 协议 handler 启动时登记用户管理器（各协议 builder 在 spawn 前调用）。
    ///
    /// bd 9c8k6 ③：就地取 `get_mut` 写 `users`，**不再 remove+insert**——旧实现
    /// 与 `RemoveInbound`（同一把写锁摘 slot）交错时会把已删 tag 的 slot
    /// 重新插回去（复活已删 tag + 泄漏孤儿 slot）。
    fn register_user_manager(&self, tag: &str, users: Arc<dyn ApiUserManager>) {
        let expected = INBOUND_START_GENERATION.try_with(|g| *g).ok();
        let mut state = self.slots.write();
        let Some(generation) = expected else {
            tracing::debug!(tag = %tag, "user manager registration rejected: no startup generation");
            return;
        };
        // 启动期间登记到 staged candidate（提交时发布到 active），已发布则登记 active。
        if let Some(slot) = state.active.get_mut(tag) {
            if slot.generation == generation {
                slot.users = Some(users);
            } else {
                tracing::debug!(
                    tag = %tag,
                    expected = generation,
                    slot = slot.generation,
                    "stale user manager registration rejected"
                );
            }
            return;
        }
        if let Some(candidate) = state.candidates.get_mut(tag) {
            if candidate.generation == generation {
                candidate.users = Some(users);
            } else {
                tracing::debug!(
                    tag = %tag,
                    expected = generation,
                    candidate = candidate.generation,
                    "stale user manager registration rejected"
                );
            }
            return;
        }
        // tag 已被 RemoveInbound 摘除：丢弃登记，不复活。
        tracing::debug!(tag = %tag, "user manager registration skipped: tag removed");
    }
}

/// proto `InboundHandlerConfig`（gRPC AddInbound）→ [`BuiltInbound`]。
///
/// 解码协议与类型校验由共享解码器（`proto_config::built_inbound_from_proto`）
/// 统一承担（GH #396 / bd inv04）：标准 `xray.*` TypedMessage 按 protobuf wire
/// 严格解码（`ReceiverConfig` / 选中 proxy Config 的类型名必须精确匹配）；仅
/// `xray.rust.json.` 显式前缀走 Rust CLI 旧 JSON 便利方言。
pub fn built_inbound_from_proto(cfg: &ProtoInboundConfig) -> Result<BuiltInbound, ProxymanError> {
    crate::proto_config::built_inbound_from_proto(cfg)
        .map_err(|e| ProxymanError::Other(e.to_string()))
}

/// inbound arm scope 停机排空预算（bd a9xgp）。
///
/// 保守默认 = 5s，对齐 xray-frame `DEFAULT_SHUTDOWN_TIMEOUT`（P0-8 拍板）与
/// `shutdown_bridge::DEFAULT_CLOSE_TIMEOUT` 同族停机档。语义：cancel 广播后
/// 至多等 5s 收净 arm 托管任务，超时剩余任务已被 abort 兜底（udf
/// `FxScope::shutdown_timeout` close_and_take，零残留）——**停机永不无限等**。
/// 排空在后台监视任务进行，不阻塞 `Instance::close` 同步段（close 只做逆序
/// 广播，在途连接毫秒级终止）。
const ARM_SCOPE_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// inbound serve 死亡台账（bd lh4az E1）。
///
/// serve 任务 panic 或提前返回 `Err` ⇒ listener 随 future drop 释放，该端口不再
/// 接受连接而进程仍然存活（用户视角「还活着但连不上」）。改前只有一行 `error!`，
/// 事后无法程序化判定「哪个入站死了 / 死了几个」。此处把死亡事件落成**可观测
/// 状态**：进程级计数 + 有界的 `(tag, 原因)` 快照。
///
/// 不另起周期探针：死亡事件就在此壳里发生，内联检测（零延迟、零额外任务）严格
/// 优于轮询；快照即轮询者要读的那份状态。
static INBOUND_SERVE_FAILURES: AtomicU64 = AtomicU64::new(0);

/// 死亡快照上限：长期运行进程里反复失败的入站不应无界增长（新条目挤掉最旧）。
const DEAD_INBOUND_SERVE_CAP: usize = 64;

static DEAD_INBOUND_SERVES: parking_lot::Mutex<Vec<(String, String)>> =
    parking_lot::Mutex::new(Vec::new());

/// 进程级 inbound serve 失败次数（panic / serve 提前返回错误；正常停机不计）。
pub fn inbound_serve_failures() -> u64 {
    INBOUND_SERVE_FAILURES.load(Ordering::Relaxed)
}

/// 最近死亡的 inbound serve 快照 `(tag, 原因)`，新的在后，最多 64 条。
pub fn dead_inbound_serves() -> Vec<(String, String)> {
    DEAD_INBOUND_SERVES.lock().clone()
}

/// 记一次 serve 死亡：计数 + 有界快照 + `error!` 留痕（fail-visible）。
fn record_inbound_serve_death(tag: &str, reason: &str) {
    let failures = INBOUND_SERVE_FAILURES.fetch_add(1, Ordering::Relaxed) + 1;
    {
        let mut dead = DEAD_INBOUND_SERVES.lock();
        if dead.len() >= DEAD_INBOUND_SERVE_CAP {
            dead.remove(0);
        }
        dead.push((tag.to_string(), reason.to_string()));
    }
    tracing::error!(tag, reason, failures, "inbound serve died — 监听已停止，该端口不再接受连接");
}

/// 关停 per-inbound mux carrier arm scope 并等排空（GH #363）：返回是否排空超时。
/// 不显式关停的话 `ArmScopeRegistry` 条目会被表内强引用钉住，直到 Instance 关闭。
async fn shutdown_mux_ctx(mux_ctx: Option<&Arc<PluginContext>>) -> bool {
    match mux_ctx {
        Some(ctx) => ctx.arm_scope().shutdown_timeout(ARM_SCOPE_DRAIN_TIMEOUT).await.timed_out > 0,
        None => false,
    }
}

/// arm scope 登记表内部键（GH #367）：无 tag 入站用代际号作唯一身份，避免多个
/// untagged 入站共用空字符串 tag 互相 upsert/取消；带 tag 入站中以 NUL 开头的
/// tag 转义到 `\0t:` 命名空间，与 untagged 的 `\0u:` 命名空间不相交。
fn arm_scope_registration_key(tag: &str, generation: Option<u64>) -> String {
    match generation {
        Some(generation) if tag.is_empty() => format!("\u{0}u:{generation}"),
        _ if tag.starts_with('\u{0}') => format!("\u{0}t:{tag}"),
        _ => tag.to_string(),
    }
}

/// spawn 一个 inbound serve task，监听 shutdown_token 实现优雅关闭。
///
/// token cancel 时取消 serve future（drop listener，accept 循环终止）。
/// 对应 Go 有序关闭的"先停 accept"阶段。
///
/// W4 面 6：serve 任务本体托管 arm scope（任务记账 + in_flight + 停机级联，
/// bd 39hko）；panic 监督语义（51d50459）逐字保留——FxScope catch_unwind 把
/// serve future 的 panic 归一 `TaskError::Panicked`，外层壳 join 判别后落死亡
/// 台账（计数 + `(tag, 原因)` 快照 + `error!`，bd lh4az E1），listener 随 panic
/// 的 future drop 释放，等价原 `JoinError::is_panic()` 路径。
///
/// bd a9xgp（停机掉在途连接）：本函数是全部 inbound arm 的**唯一构造漏斗**
/// （arm_builders 各构造函数 + transport/unix 分支均经此 spawn），在此集中完成
/// ①登记（arm scope 句柄入宿主登记表，`Instance::close` 逆序显式 close）与
/// ②停机监视（token cancel → 关 arm scope 父闸广播 → `ConnScope` 级联取消
/// 在途连接 → arm 托管任务有界排空）。
///
/// **准入拒发 = 启动失败（bd ry67f）**：`ArmScope::spawn` 的 typed
/// `AdmissionError`（容量触限 / 无 runtime / 闸已关）不得折成「已 serving」的
/// JoinHandle——serve future 被拒即 drop，listener 随之释放，调用方若仍拿到
/// 句柄就会零监听却报 serving（半启动）。此处 fail-visible 上抛 `io::Error`，
/// 让启动事务拒启并回滚已起 listener（对齐 Go 入站创建失败 → core 启动失败）。
pub(crate) fn spawn_inbound_serve(
    arm: &Arc<PluginContext>,
    tag: String,
    shutdown_token: CancellationToken,
    fut: impl Future<Output = std::io::Result<()>> + Send + 'static,
) -> std::io::Result<JoinHandle<()>> {
    // ①登记（bd a9xgp）：arm scope 句柄入宿主登记表（装配序）；未接线 ctx
    // （独立装配配方/测试 ctx）跳过——停机级联由 token 监视 + Drop 兜底。
    //
    // 登记凭据（GH #363）：入站移除后 arm scope 条目不得永久滞留。凭据 **move 进
    // 内层 serve 任务体** ⇒ 任务结束（含停机/panic 监督壳）即析构 ⇒ 按
    // `(tag, generation)` 精确摘除本条目（旧 arm 的迟到析构摘不掉同 tag 新条目）。
    //
    // 登记表另在 **scope 关停**时强制摘除同一条目（xray-frame `ArmScope` 自持
    // 凭据）⇒ 两条释放路径互为兜底，任一先到都只摘一次（幂等）。
    let registration = arm.arm_registry().and_then(|registry| {
        let start_generation = INBOUND_START_GENERATION.try_with(|g| *g).ok();
        let registry_key = arm_scope_registration_key(&tag, start_generation);
        match start_generation {
            Some(generation) => registry.register_with_generation(
                registry_key,
                generation,
                Arc::clone(arm.arm_scope()),
            ),
            None => registry.register(registry_key, Arc::clone(arm.arm_scope())),
        }
    });
    // 停机监视令牌（先于 inner 克隆：shutdown_token 本体随 inner future move）。
    let watch_token = shutdown_token.clone();
    // GH #597：把 spawn_one_inbound 当时的作用域 listener 上限延续到 serve future
    // 被 spawn 后所在的任务（task-local 附着在 future 本体上，随 poll 生效）。
    let fut: std::pin::Pin<Box<dyn Future<Output = std::io::Result<()>> + Send + 'static>> =
        if let Some((handshake, established)) =
            xray_transport::handshake_gate::current_listener_limits()
        {
            Box::pin(xray_transport::handshake_gate::with_listener_limits(
                handshake,
                established,
                fut,
            ))
        } else {
            Box::pin(fut)
        };
    // 内层：serve + shutdown select —— 托管 arm scope。
    // 返回 serve 的 `io::Result`（而非就地记日志），让外层壳统一判定「死亡 vs
    // 停机」并落死亡台账（bd lh4az E1）；停机臂恒 `Ok(())` = 不计失败。
    let inner = arm
        .spawn({
            let tag_inner = tag.clone();
            async move {
                // 登记凭据随 serve 任务体存活（RAII）：任务结束（含停机/panic
                // 监督壳）⇒ 凭据析构 ⇒ 按 `(tag, generation)` 精确摘除登记表条目。
                let _registration = registration;
                tokio::select! {
                    r = fut => r,
                    _ = shutdown_token.cancelled() => {
                        tracing::info!(tag = %tag_inner, "inbound shutting down (graceful)");
                        Ok(())
                    }
                }
            }
        })
        .map_err(|err| {
            std::io::Error::other(format!("inbound `{tag}` serve task spawn rejected: {err}"))
        })?;
    // 外层壳：JoinHandle 外返契约（InboundRuntime → spawn_inbounds → functions.rs
    // 消费链，改返回类型超出本波文件面）+ panic 监督（51d50459 语义保留）+ 停机
    // 监视（bd a9xgp）。例外登记（W4 面 6）：JoinHandle 外返契约，与 tun 保留同源。
    //
    // **arm scope 生命周期锚（关键）**：serve 任务本体登记在 arm scope 的
    // JoinSet 内，而 JoinSet 随 `FxScope` drop 即 abort 全部在途任务。arm
    // scope 的 `Arc<PluginContext>` 强引用只存在于 arm_builders 构造函数的
    // 形参里 → 构造函数返回即销毁 → scope drop → serve 任务被立刻 abort →
    // listener 随 future drop 释放 → 入站静默失效（端口不再 listen 而进程存活）。
    // 故外层壳持一份 `Arc<PluginContext>` 锚，覆盖 inner 任务存活期
    // （既有同款先例：`let _ctx = task_ctx;` 生命周期锚）。
    //
    // **停机监视臂（bd a9xgp）**：token cancel（实例停机 / per-inbound remove）
    // → `ArmScope::shutdown_timeout` 关父闸 + watch 广播 → `ConnScope` 级联取消
    // 在途连接（SS 泵等）→ arm 托管任务 abort_all + 超时兜底排空。监视与 panic
    // 监督同壳承载，零新增任务。
    // 停止信号（GH #369）：仅 `start_inbound` 派生的启动上下文有（无该 task-local
    // 的直接调用不受影响）。在 spawn 监视壳**之前**记账，确保 remove 等待者不会
    // 把「尚未 spawn」误判成「已排空」。
    let stop_signal = INBOUND_STOP_SIGNAL.try_with(Arc::clone).ok();
    if let Some(signal) = &stop_signal {
        signal.begin();
    }
    let completion = ServeStopCompletion { signal: stop_signal, timed_out: false };
    let arm_anchor = Arc::clone(arm);
    #[allow(
        clippy::disallowed_methods,
        reason = "②豁免（bd kwevg · §3.5.6）：监控壳外层：JoinHandle 外返契约（InboundRuntime→functions.rs 消费链，超出本波文件面）；panic 监督语义（51d50459）+ 停机级联监视（bd a9xgp）同壳承载，serve 任务本体已迁 arm scope；公共契约外返（§3.5.6 ②类第三项限本两站之一）：`JoinHandle` 外返 InboundRuntime→functions.rs 消费链，serve 本体已迁 arm scope，本壳只承载监督"
    )]
    let handle = tokio::spawn(async move {
        let mut completion = completion;
        let arm = arm_anchor;
        tokio::select! {
            _ = watch_token.cancelled() => {
                let pending = arm.arm_scope().in_flight();
                let report = arm.arm_scope().shutdown_timeout(ARM_SCOPE_DRAIN_TIMEOUT).await;
                if report.timed_out > 0 {
                    completion.mark_timed_out();
                }
                drain_report(&tag, pending, report);
            }
            joined = inner.join() => {
                // select! 双臂同就绪随机裁决（serve 与监视令牌同听一个 token，
                // join 可先就绪）——join 臂胜出时停机排空必须兜底，禁把级联
                // 押在裁决随机性上（a9xgp 修复首跑即踩中）。token 已取消 =
                // 停机形态 → 幂等排空、不计失败（任务被关闸结束是预期结局）。
                if watch_token.is_cancelled() {
                    let pending = arm.arm_scope().in_flight();
                    let report = arm.arm_scope().shutdown_timeout(ARM_SCOPE_DRAIN_TIMEOUT).await;
                    if report.timed_out > 0 {
                        completion.mark_timed_out();
                    }
                    drain_report(&tag, pending, report);
                    return;
                }
                // token 未取消而 serve 任务已结束 = 该入站死了（listener 随 future
                // drop 释放，端口不再接受连接而进程存活）——bd lh4az E1：入死亡台账。
                // 三种结局都记：serve 返回 Ok（监听自然终局）、返回 Err、panic/abort。
                let reason = match joined {
                    Ok(Ok(())) => "serve loop ended without error (listener gone)".to_string(),
                    Ok(Err(e)) => format!("serve error: {e}"),
                    Err(skeleton_infra::fx::TaskError::Panicked(payload)) => {
                        format!("panicked: {payload}")
                    },
                    Err(e) => format!("task error: {e}"),
                };
                record_inbound_serve_death(&tag, &reason);
                // 既有「连接任务不随 listener 死亡」的 detach 语义保留：非停机
                // 形态不排空。
            }
        }
    });
    Ok(handle)
}

/// 停机排空留痕（仅日志面）：**成功路径也落一条数值 INFO**（E1/F-7：`in_flight`
/// 前/后与收割数可观测，禁「归零只能由无超时告警反推」）；超时档已到 = 剩余任务
/// 已被 abort 兜底；排空中收割到的任务 panic 逐条上报（udf `51c2428b` 前这条
/// 路径会静默丢弃 join 结果）。
fn drain_report(tag: &str, pending: usize, report: skeleton_infra::fx::ShutdownReport) {
    for msg in &report.panicked {
        tracing::error!(tag = %tag, payload = %msg, "arm scope task panicked during drain");
    }
    if report.timed_out > 0 {
        tracing::warn!(
            tag = %tag,
            unfinished = report.timed_out,
            "arm scope drain timed out; residual tasks aborted"
        );
    }
    tracing::info!(
        tag = %tag,
        in_flight_before = pending,
        completed = report.completed,
        cancelled = report.cancelled,
        failed = report.failed,
        in_flight_after = report.still_running,
        "arm scope drain report"
    );
}

/// 从 inbound streamSettings 构建 TLS acceptor（security=tls 时）。
///
/// 对应 Go inbound listener 的 `tls.ConfigFromStreamSettings` → `tls.NewListener`。
/// serve 函数 accept 后先做 TLS handshake 再处理协议数据。
///
/// 后端选路在 [`xray_tls::inbound_acceptor::build_inbound_acceptor`]：`echServerKeys`
/// 非空 ⇒ btls（BoringSSL）acceptor，否则 rustls；btls 装配失败即配置期硬错
/// （bd mdpl2，禁静默回退——那会让 ECH 配置静默失效）。
pub(crate) fn build_tls_acceptor(
    stream_settings_json: Option<&serde_json::Value>,
) -> std::io::Result<Option<Arc<xray_tls::inbound_acceptor::InboundTlsAcceptor>>> {
    let settings = xray_transport::dialer::StreamSettings::from_json(stream_settings_json);
    if !settings.is_tls() {
        return Ok(None);
    }
    let acceptor = xray_tls::inbound_acceptor::build_inbound_acceptor(
        &settings.security,
        settings.security_json.as_ref(),
    )?;
    if let Some(acc) = &acceptor {
        tracing::debug!(backend = acc.backend(), "inbound TLS acceptor available");
    }
    Ok(acceptor.map(Arc::new))
}

/// REALITY inbound 配置（从 `realitySettings` 解析）。
///
/// maxTimeDiff（时间戳容差秒，**0 = 禁用时间窗校验**）。
/// 来源：Go xtls/reality `tls.go:259` `config.MaxTimeDiff == 0 || time.Since(...).Abs() <=
/// MaxTimeDiff`。
pub(crate) struct RealityInboundConfig {
    server_private_key: [u8; 32],
    /// t38j：SNI 白名单（非空，parse 层硬错保证）；精确匹配，供 server_tls 前置门。
    server_names: Vec<String>,
    short_ids: Vec<[u8; 8]>,
    max_diff: u32,
    pub(crate) fallback_dest: String,
    xver: u8,
    /// fs0o：客户端版本门（字节序字典序比较；空 = 不限）。
    min_client_ver: Vec<u8>,
    max_client_ver: Vec<u8>,
    /// bd frxi：启动期 CCS 探测开关（缺省 Disabled 保持现行为）。
    max_useless_records: xray_reality::MaxUselessRecordsSetting,
    /// bd tce2：TLS acceptor 选择（缺省 Rustls 保持现行为）。
    server_acceptor: xray_reality::ServerAcceptorSetting,
    /// bd b62b5：服务端 `mldsa65Seed`（Go `Mldsa65Key` 派生源，32B）。
    /// 仅 `serverAcceptor="btls"` 可非空（rustls 组合配置期拒启）。
    mldsa65_seed: Option<Vec<u8>>,
}

// Debug 脱敏（bd 99kd）：server_private_key 是 REALITY 服务端长期密钥，
// 禁止经 derive(Debug) 落入 tracing/panic 输出。
impl std::fmt::Debug for RealityInboundConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealityInboundConfig")
            .field("server_private_key", &"[REDACTED]")
            .field("server_names", &self.server_names)
            .field("short_ids", &self.short_ids)
            .field("max_diff", &self.max_diff)
            .field("fallback_dest", &self.fallback_dest)
            .field("xver", &self.xver)
            .field("min_client_ver", &self.min_client_ver)
            .field("max_client_ver", &self.max_client_ver)
            .field("max_useless_records", &self.max_useless_records)
            .field("server_acceptor", &self.server_acceptor)
            // bd 99kd 同族：mldsa65_seed 是服务端长期密钥，Debug 脱敏。
            .field("mldsa65_seed", &self.mldsa65_seed.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// 「Go 也只存不读」的 realitySettings 键（有意图值时返回，供解析点发一次 WARN）。
///
/// `limitFallbackUpload/Download`：Go `infra/conf/transport_security.go:42-43` 解析后，
/// `transport/internet/reality/config.go:45-54` 只把值拷进 `reality.Config`，全仓
/// **无任何读者**（无 `.LimitFallbackUpload`/`.LimitFallbackDownload` 运行时消费点）
/// ⇒ 限速在 Go 侧同样不生效。故本仓接受配置（不拒启），由调用方显式 WARN。
///
/// # Errors
/// 键值不是对象（Go proto 解码即错）⇒ `InvalidInput`。
fn inert_reality_keys(json: &serde_json::Value) -> std::io::Result<Vec<&'static str>> {
    let mut out = Vec::new();
    for lf_key in ["limitFallbackUpload", "limitFallbackDownload"] {
        let Some(v) = json.get(lf_key) else { continue };
        if !v.is_null() && !v.is_object() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "reality: \"{lf_key}\" must be an object \
                     (afterBytes/bytesPerSec/burstBytesPerSec)"
                ),
            ));
        }
        let active = v.as_object().is_some_and(|o| {
            ["afterBytes", "bytesPerSec", "burstBytesPerSec"]
                .iter()
                .any(|k| o.get(*k).and_then(|x| x.as_u64()).unwrap_or(0) > 0)
        });
        if active {
            out.push(lf_key);
        }
    }
    Ok(out)
}

pub(crate) fn parse_reality_config(
    settings: &xray_transport::dialer::StreamSettings,
) -> std::io::Result<RealityInboundConfig> {
    let json = settings
        .security_json
        .as_ref()
        .ok_or_else(|| std::io::Error::other("reality inbound requires realitySettings"))?;
    // t38j：serverNames 非空硬错（Go transport_security.go:94-96 `empty "serverNames"`
    // 拒启）；白名单供 server_tls 做 SNI 前置门（xtls/reality tls.go:211）。
    let mut server_names = Vec::new();
    if let Some(arr) = json.get("serverNames").and_then(|x| x.as_array()) {
        for v in arr {
            let Some(name) = v.as_str() else {
                return Err(std::io::Error::other(
                    "reality: invalid serverNames entry (need string)",
                ));
            };
            server_names.push(name.to_string());
        }
    }
    if server_names.is_empty() {
        return Err(std::io::Error::other("reality: empty \"serverNames\""));
    }
    let key_str = json
        .get("privateKey")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| std::io::Error::other("reality: empty privateKey"))?;
    let key = base64_url_decode(key_str)
        .and_then(|k| <[u8; 32]>::try_from(k).ok())
        .ok_or_else(|| std::io::Error::other("reality: invalid privateKey (need base64 32B)"))?;
    // 257w：shortIds 校验收紧对齐 Go transport_security.go:135-147——空数组拒启、
    // 单项 >16 拒启、奇数长度/非法 hex 拒启（原实现右补零+失败 continue+空数组
    // 默认全零放行，全部放宽于 Go）。合法项左对齐补零到 8 字节（Go hex.Decode
    // 写入 make([]byte,8)；"" 解码为空 → 全零 short_id）。
    let sid_arr = json
        .get("shortIds")
        .and_then(|x| x.as_array())
        .ok_or_else(|| std::io::Error::other("reality: empty \"shortIds\""))?;
    if sid_arr.is_empty() {
        return Err(std::io::Error::other("reality: empty \"shortIds\""));
    }
    let mut short_ids = Vec::with_capacity(sid_arr.len());
    for (i, sid) in sid_arr.iter().enumerate() {
        let Some(hex) = sid.as_str() else {
            return Err(std::io::Error::other(format!(
                "reality: invalid \"shortIds[{i}]\" (need hex string)"
            )));
        };
        if hex.len() > 16 {
            return Err(std::io::Error::other(format!(
                "reality: too long \"shortIds[{i}]\": {hex}"
            )));
        }
        let bytes = hex::decode(hex).map_err(|_| {
            std::io::Error::other(format!("reality: invalid \"shortIds[{i}]\": {hex}"))
        })?;
        let mut id = [0u8; 8];
        id[..bytes.len()].copy_from_slice(&bytes);
        short_ids.push(id);
    }

    // dest/target：int（端口→localhost:port，Go uint16 边界）或字符串 host:port；
    // 缺省 localhost:443（Go conf 层 Dest==nil 跳过整块 target 配置，Rust 无
    // nil 表示——登记差异）。
    let dest_raw =
        json.get("target").or_else(|| json.get("dest")).cloned().unwrap_or(serde_json::Value::Null);
    let fallback_dest = match dest_raw.as_u64() {
        Some(port @ 0..=65_535) => format!("localhost:{port}"),
        Some(_) => {
            return Err(std::io::Error::other(
                "reality: invalid numeric \"target\" (need uint16 port)",
            ));
        },
        None => match dest_raw {
            serde_json::Value::String(s) => s,
            serde_json::Value::Null => "localhost:443".to_string(),
            _ => {
                return Err(std::io::Error::other(format!(
                    "reality: invalid \"target\": {dest_raw}"
                )));
            },
        },
    };

    // xver（Go transport_security.go:84-86）：仅 0/1/2；负数/非整数/越界
    // 一律拒启，不钳制。
    let xver = match json.get("xver") {
        None | Some(serde_json::Value::Null) => 0u8,
        Some(x) => match x.as_u64() {
            Some(n @ 0..=2) => n as u8,
            Some(_) => {
                return Err(std::io::Error::other(
                    "reality: invalid PROXY protocol version, \"xver\" only accepts 0, 1, 2",
                ));
            },
            None => {
                return Err(std::io::Error::other(
                    "reality: invalid \"xver\" (need unsigned integer)",
                ));
            },
        },
    };
    // bd tce2：serverAcceptor 先解析（mldsa65Seed 能力矩阵依赖它，bd b62b5）。
    let server_acceptor =
        xray_reality::ServerAcceptorSetting::from_json(json.get("serverAcceptor"))
            .map_err(std::io::Error::other)?;
    // bd b62b5：`mldsa65Seed` 能力矩阵——btls acceptor = 服务端握手内签发
    // （xray_reality::server::MldsaServerHooks），rustls = 配置期拒启（cert 在
    // SH 之前定，签名输入不可得；静默省略扩展会让配 mldsa65Verify 的客户端
    // fail-closed 拒连）。Go 同款校验（transport_security.go:154-161）：seed
    // 串与 privateKey 串同值硬错 + base64 RawURL 解码 + 32B。
    let mldsa65_seed = match json.get("mldsa65Seed").and_then(|x| x.as_str()) {
        None | Some("") => None,
        Some(seed_str) => {
            if server_acceptor != xray_reality::ServerAcceptorSetting::Btls {
                return Err(std::io::Error::other(xray_reality::config::MLDSA65_SEED_UNSUPPORTED));
            }
            if seed_str == key_str {
                return Err(std::io::Error::other(format!(
                    "reality: \"mldsa65Seed\" and \"privateKey\" can not be the same value: {seed_str}"
                )));
            }
            let seed = base64_url_decode(seed_str)
                .filter(|s| s.len() == xray_reality::MLDSA65_SEED_LEN)
                .ok_or_else(|| {
                    std::io::Error::other(format!("reality: invalid \"mldsa65Seed\": {seed_str}"))
                })?;
            Some(seed)
        },
    };
    // maxTimeDiff：Go 默认 0（禁用），单位毫秒 → 转换为秒传给 verify。
    // 缺省注入 43200（原 Rust 行为）会让 Go 兼容配置（无字段）的客户端被强制±12h 窗。
    let max_diff_ms = json.get("maxTimeDiff").and_then(|x| x.as_u64()).unwrap_or(0);
    // 秒级 floor 除法逐字复现 Go 语义（reality tls.go:259
    // `time.Since(ClientTime).Abs() <= MaxTimeDiff`，ClientTime 为 Unix 秒）：
    // |Δt_秒 + 小数部分| ≤ N 毫秒 ⟺ 允许的整秒差恰为 {0..N/1000}（floor），
    // 进位（ceil）会放行 Go 拒绝的 N+1 秒差（wfx8-7 核对结论：floor 正确）。
    // try_from 防 u64→u32 静默回绕（异常巨值按"放行全部整秒差"的上界钳制）。
    let max_diff = u32::try_from(max_diff_ms / 1000).unwrap_or(u32::MAX);
    let parse_ver =
        |s: &str| -> Vec<u8> { s.split('.').filter_map(|p| p.trim().parse::<u8>().ok()).collect() };
    let min_client_ver =
        json.get("minClientVer").and_then(|x| x.as_str()).map(parse_ver).unwrap_or_default();
    let max_client_ver =
        json.get("maxClientVer").and_then(|x| x.as_str()).map(parse_ver).unwrap_or_default();

    // 票 037f：Go 有 Rust 无的 realitySettings 键——有意图值一律配置层硬错，
    // 不静默丢（对齐 bd 5std 惯例；关闭值/缺省放行，不破 Go 兼容配置）。
    // - show（transport_security.go:29）：REALITY 握手 debug 打印
    //   （transport/internet/reality/reality.go:102-285 fmt.Printf），Rust 无 等价 trace 点。非
    //   bool 类型手误按「已设置」拒（bd zl5t 惯例）。
    if let Some(v) = json.get("show") {
        match v {
            serde_json::Value::Null | serde_json::Value::Bool(false) => {},
            _ => {
                return Err(std::io::Error::other(
                    "reality: \"show\": true is not supported by this build (REALITY handshake \
                     debug tracing is not implemented); remove the key",
                ));
            },
        }
    }
    // - masterKeyLog（:28）：REALITY acceptor 无 NSS keylog 挂点
    //   （xray-reality::open_key_log_writer 无生产 caller）。空串/"none" = Go
    //   KeyLogWriterFromConfig 的关闭语义，放行。
    if let Some(v) = json.get("masterKeyLog") {
        let set = match v {
            serde_json::Value::Null => false,
            serde_json::Value::String(s) => !s.is_empty() && s != "none",
            _ => true,
        };
        if set {
            return Err(std::io::Error::other(
                "reality: \"masterKeyLog\" is not supported by this build (no keylog hook on \
                 the REALITY acceptor); remove the key (tlsSettings.masterKeyLog works for \
                 plain TLS)",
            ));
        }
    }
    // - limitFallbackUpload/Download（:42-43）：Go 只把值拷进 `reality.Config`
    //   （reality/config.go:45-54），**全仓无读者** ⇒ 纯 inert 配置。按 Go 语义接受
    //   （不拒启、不实现限速），但显式告警一次，禁止运营者误以为限速生效。
    for lf_key in inert_reality_keys(json)? {
        tracing::warn!(
            key = lf_key,
            "reality: \"{lf_key}\" has no effect — Go stores it in reality.Config but nothing \
             reads it (reality/config.go:45-54); accepted for config compatibility"
        );
    }
    // - type（:32）与 unix 形态 target/dest（:68-84 '@'/'/' 前缀推导 unix， 含 Linux @@
    //   抽象套接字）：Rust reality fallback 拨号仅支持 host:port。
    if let Some(t) = json.get("type").and_then(|x| x.as_str()) {
        if !t.eq_ignore_ascii_case("tcp") {
            return Err(std::io::Error::other(format!(
                "reality: unsupported \"type\": {t} (only \"tcp\" fallback targets are \
                 implemented; unix targets are Go-only)"
            )));
        }
    }
    if fallback_dest.starts_with('@') || fallback_dest.starts_with('/') {
        return Err(std::io::Error::other(
            "reality: unix socket fallback targets are not implemented in this build \
             (target/dest starting with '@' or '/'); use a host:port target",
        ));
    }

    Ok(RealityInboundConfig {
        server_private_key: key,
        server_names,
        short_ids,
        max_diff,
        fallback_dest,
        xver,
        min_client_ver,
        max_client_ver,
        // bd frxi：realitySettings.maxUselessRecords 三态（缺省/true/数值）。
        max_useless_records: xray_reality::MaxUselessRecordsSetting::from_json(
            json.get("maxUselessRecords"),
        )
        .map_err(std::io::Error::other)?,
        // bd tce2：realitySettings.serverAcceptor（"rustls" 默认 / "btls" opt-in）。
        server_acceptor,
        // bd b62b5：mldsa65Seed（仅 serverAcceptor="btls" 可非空，见上方解析）。
        mldsa65_seed,
    })
}

/// base64 RawURL 解码（无 padding，兼容 std 变体）。
fn base64_url_decode(s: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    let normalized = s.replace('+', "-").replace('/', "_");
    let normalized = normalized.trim_end_matches('=');
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(normalized)
        .ok()
        .or_else(|| base64::engine::general_purpose::STANDARD.decode(s).ok())
}

/// VLESS + REALITY inbound：accept → server_tls 验证。
///
/// - Verified：TLS 流走 VLESS 协议处理
/// - Invalid：原连接 + ClientHello record fallback 到 dest（PROXY protocol xver）
pub(crate) async fn serve_reality_vless(
    listener: InboundTcpListener,
    ohm: Arc<SimpleOhm>,
    validator: Arc<dyn VlessValidator>,
    cfg: RealityInboundConfig,
    options: Option<VlessInboundOptions>,
    // §3.5.6 ①类托管：VLESS 协议层（UDP uplink 拆分等）的 spawn 归本 inbound 的 arm ctx。
    plugin_ctx: Arc<xray_frame::PluginContext>,
) -> std::io::Result<()> {
    use xray_reality::server::{RealityServerOutcome, fallback_to_dest, server_tls};

    let handler = ohm
        .get_default_handler()
        .ok_or_else(|| std::io::Error::other("no default outbound handler registered"))?;
    let local = listener.local_addr()?;
    tracing::info!(addr = %local, "vless+reality inbound listening");

    // bd frxi：配置启用探测时，listener 启动即 spawn CCS tier + dest 记录
    // 长度两路探测写 ProbeTable（Go tcp/hub.go:79
    // `go goreality.DetectPostHandshakeRecordsLens(...)` 等价，Go 无条件跑；
    // Rust 侧 opt-in）。探测在后台进行，不阻塞 accept 循环；握手期经
    // ProbeContext 查表，未就绪/失败的 key 走配置 fallback。
    let probe_ctx = if cfg.max_useless_records.is_enabled() {
        let table = xray_reality::probe::ProbeTable::new();
        xray_reality::probe::detect_max_useless_records(
            table.clone(),
            cfg.fallback_dest.clone(),
            cfg.server_names.clone(),
            "tcp".to_string(),
            cfg.xver,
        );
        xray_reality::probe::detect_post_handshake_record_lens(
            table.clone(),
            cfg.fallback_dest.clone(),
            cfg.server_names.clone(),
            "tcp".to_string(),
            cfg.xver,
        );
        tracing::info!(dest = %cfg.fallback_dest, "reality maxUselessRecords probe started");
        Some(xray_reality::server::ProbeContext {
            table,
            dest: cfg.fallback_dest.clone(),
            fallback: cfg.max_useless_records,
        })
    } else {
        None
    };

    // tcpSettings.header 伪装头（Go hub.go:85-95 authConfig；reality 解包后应用，
    // hub.go:106-120）。无 header → None 零开销直通。
    let header = listener.header_auth().cloned();
    loop {
        // finalmask.tcp 在 accept 后立即套上（wire 最外层，reality 握手在其内）。
        let (stream, peer) = match listener.accept_masked().await {
            Ok(v) => v,
            Err(e) => {
                log_and_backoff_accept("reality inbound accept failed", &e).await;
                continue;
            },
        };
        let handler = Arc::clone(&handler);
        let validator = Arc::clone(&validator);
        let options = options.clone();
        let header = header.clone();
        let key = cfg.server_private_key;
        let names = cfg.server_names.clone();
        let ids = cfg.short_ids.clone();
        let max_diff = cfg.max_diff;
        let dest = cfg.fallback_dest.clone();
        let xver = cfg.xver;
        let min_ver = cfg.min_client_ver.clone();
        let max_ver = cfg.max_client_ver.clone();
        let probe_ctx = probe_ctx.clone();
        // bd tce2：serverAcceptor="btls" 走 BoringSSL 握手（含 26zn 后握手记录
        // 模仿消费）；默认 rustls 路径行为不变。
        let use_btls = matches!(cfg.server_acceptor, xray_reality::ServerAcceptorSetting::Btls);
        let mldsa65_seed = cfg.mldsa65_seed.clone();
        // W4 面 6 步 2 / 面 5：vision 装配任务走受控逃逸口（台账
        // RedlineSite::VisionSpliceSpawn）；spawn 语义逐字等价，红线本体
        //（splice 装配三件套）零改动（坑约束 ⑫）。
        // §3.5.6 ①类托管：每连接任务各持一份 ctx（loop 内 spawn ⇒ 不可移出循环变量）。
        let task_ctx = Arc::clone(&plugin_ctx);
        redline::spawn_unchecked(RedlineSite::VisionSpliceSpawn, async move {
            // bd e0ni/39824：vision splice 装配对齐 serve_vless 三件套——①accept
            // 后 dup 裸 TCP；②握手入口垫 RecordFramer（记录对齐读，「DIRECT 帧 +
            // 其后裸流」合流入站时裸尾留内核缓冲，不被 rustls deframer 拉走）；
            // ③raw 克隆传入 handle_vless_connection。缺任意一环：客户端 DIRECT
            // 帧后切裸 socket 直写（Go proxy.go switchToDirectCopy），服务端无
            // raw 通道 → 从 rustls 安全层读端到端明文 → AEAD open 失败 → fatal
            // bad_record_mac，隧道死。
            // mask 生效时 wire 字节非明文，裸 socket 克隆不可直接 splice → None
            // （splice 关闭，走常规 TLS 读；未配 finalmask 时与原路径逐字节一致）。
            let raw_tcp = stream.plain().and_then(xray_transport::connection::dup_tcp_stream);
            let framer = xray_transport::record_framer::RecordFramer::new(stream);
            let outcome = if use_btls {
                #[cfg(not(target_os = "ios"))]
                {
                    xray_reality::server::server_tls_btls(
                        framer,
                        &key,
                        &ids,
                        max_diff,
                        &min_ver,
                        &max_ver,
                        &names,
                        probe_ctx.as_ref(),
                        mldsa65_seed.as_deref(),
                    )
                    .await
                }
                #[cfg(target_os = "ios")]
                {
                    // iOS 无注入 FFI（配置解析层已拒 serverAcceptor=btls），
                    // 此处运行时防御性回落 rustls（零功能损失）。
                    server_tls(
                        framer,
                        &key,
                        &ids,
                        max_diff,
                        &min_ver,
                        &max_ver,
                        &names,
                        probe_ctx.as_ref(),
                    )
                    .await
                }
            } else {
                server_tls(
                    framer,
                    &key,
                    &ids,
                    max_diff,
                    &min_ver,
                    &max_ver,
                    &names,
                    probe_ctx.as_ref(),
                )
                .await
            };
            match outcome {
                Ok(RealityServerOutcome::Verified { tls, max_useless_records }) => {
                    // bd frxi：探测值随连接交付（Go tls.go:436 写 hs.c.MaxUselessRecords
                    // 由定制 BoringSSL record 循环消费；rustls 无 record 层消费点，
                    // mygg 后握手记录模仿落地前仅可观察）。
                    tracing::debug!(peer = %peer, max_useless_records, "reality verified with probe result");
                    // lwep（Go inbound.go:577-579）：REALITY 验证通过即 rustls TLS1.3，
                    // XRV 的外层 TLS1.3 门恒真。
                    let mut options = options;
                    if let Some(o) = options.as_mut() {
                        o.outer_tls13 = true;
                        // bd lqvkk：REALITY 读批窗口随 TLS 后端（rustls 64K / btls 16K）。
                        o.tls_readbuf_size = tls.readbuf_size();
                    }
                    // Go hub.go:106-120：authConfig.Server 套在 reality 解包之后
                    // （伪装头消费在 TLS 隧道内、协议层之前）。
                    let io =
                        xray_transport::headers::conn::maybe_wrap_server(tls, header.as_deref());
                    if let Err(e) = xray_proxy_vless::handle_vless_connection(
                        io,
                        &handler,
                        &validator,
                        options.clone(),
                        raw_tcp,
                        &task_ctx,
                    )
                    .await
                    {
                        // Go vless inbound.go:522：拒绝 AtInfo + RemoteAddr。
                        tracing::info!(peer = %peer, error = %e, "reality vless connection ended with error");
                    }
                },
                Ok(RealityServerOutcome::Invalid { conn, record, reason }) => {
                    // 非 REALITY 客户端（如浏览器/探测器）→ 透明转发到 fallback dest
                    tracing::debug!(error = ?reason, dest = %dest, "reality verify failed, fallback");
                    let _ = fallback_to_dest(conn, &record, &dest, peer, local, xver).await;
                },
                Err(e) => {
                    tracing::warn!(error = ?e, "reality tls handshake error");
                },
            }
        });
    }
}

/// Trojan + REALITY inbound：accept → server_tls 验证。
///
/// - Verified：REALITY TLS 流走 Trojan 协议处理（`serve_trojan_conn`）
/// - Invalid：原连接 + ClientHello record fallback 到 dest（PROXY protocol xver）
///
/// 对齐 Go：trojan inbound 的 `iConn` 已是 `*reality.Conn`（transport 层包装，
/// server.go:378-382 经 `realityConn.ConnectionState()` 取 SNI/ALPN 供
/// fallback 匹配）。Rust 侧 REALITY 验证在 inbound 层完成（tcp hub 不包装
/// security），`RealityTlsStream` 暂无 SNI/ALPN 查询口，`tls_name`/`tls_alpn`
/// 传空——与 transport 分支 `serve_trojan_conn` 调用点既有行为一致。
///
/// 此前的缺陷（39436 战役）：trojan 分支 `security=reality` 误走
/// `build_tls_acceptor` → 标准 rustls（自签证书）而非 REALITY——客户端
/// REALITY 证书校验必败（"received real certificate"），握手后服务端把
/// TLS record 当裸 trojan header 读，`failed to read user hash: peer closed`。
pub(crate) async fn serve_reality_trojan(
    listener: InboundTcpListener,
    ohm: Arc<SimpleOhm>,
    // bd hl8q6：validator 由装配层构造并共享（用户热更句柄）。
    validator: Arc<xray_proxy_trojan::Validator>,
    fb_policy: Option<Arc<FallbackPolicy>>,
    cfg: RealityInboundConfig,
    handshake_timeout: std::time::Duration,
    // GH #582：policy manager——trojan UDP relay 按认证用户 level 取 ConnectionIdle。
    policy: Option<Arc<dyn xray_features::policy::PolicyManager>>,
) -> std::io::Result<()> {
    use xray_reality::server::{RealityServerOutcome, fallback_to_dest, server_tls};

    let handler = ohm
        .get_default_handler()
        .ok_or_else(|| std::io::Error::other("no default outbound handler registered"))?;
    let local = listener.local_addr()?;
    tracing::info!(addr = %local, users = validator.get_key_count(), "trojan+reality inbound listening");

    // bd frxi：探测上下文（Go tcp/hub.go:79 无条件跑，Rust 侧 opt-in）；
    // 与 serve_reality_vless 同构，probe 结果随连接交付。
    let probe_ctx = if cfg.max_useless_records.is_enabled() {
        let table = xray_reality::probe::ProbeTable::new();
        xray_reality::probe::detect_max_useless_records(
            table.clone(),
            cfg.fallback_dest.clone(),
            cfg.server_names.clone(),
            "tcp".to_string(),
            cfg.xver,
        );
        xray_reality::probe::detect_post_handshake_record_lens(
            table.clone(),
            cfg.fallback_dest.clone(),
            cfg.server_names.clone(),
            "tcp".to_string(),
            cfg.xver,
        );
        tracing::info!(dest = %cfg.fallback_dest, "reality maxUselessRecords probe started");
        Some(xray_reality::server::ProbeContext {
            table,
            dest: cfg.fallback_dest.clone(),
            fallback: cfg.max_useless_records,
        })
    } else {
        None
    };

    // tcpSettings.header 伪装头（Go hub.go:85-95 authConfig；reality 解包后应用，
    // hub.go:106-120）。无 header → None 零开销直通。
    let header = listener.header_auth().cloned();
    loop {
        // finalmask.tcp 在 accept 后立即套上（wire 最外层，reality 握手在其内）。
        let (stream, peer) = match listener.accept_masked().await {
            Ok(v) => v,
            Err(e) => {
                log_and_backoff_accept("trojan+reality inbound accept failed", &e).await;
                continue;
            },
        };
        let handler = Arc::clone(&handler);
        let validator = Arc::clone(&validator);
        let fb_policy = fb_policy.clone();
        let header = header.clone();
        // GH #582：policy 每连接克隆（async move 块消费）。
        let policy = policy.clone();
        let key = cfg.server_private_key;
        let names = cfg.server_names.clone();
        let ids = cfg.short_ids.clone();
        let max_diff = cfg.max_diff;
        let dest = cfg.fallback_dest.clone();
        let xver = cfg.xver;
        let min_ver = cfg.min_client_ver.clone();
        let max_ver = cfg.max_client_ver.clone();
        let probe_ctx = probe_ctx.clone();
        let use_btls = matches!(cfg.server_acceptor, xray_reality::ServerAcceptorSetting::Btls);
        let mldsa65_seed = cfg.mldsa65_seed.clone();
        // W4 面 6 步 2 / 面 5：vision 装配任务走受控逃逸口（台账
        // RedlineSite::VisionSpliceSpawn）；spawn 语义逐字等价，红线本体零改动。
        redline::spawn_unchecked(RedlineSite::VisionSpliceSpawn, async move {
            let outcome = if use_btls {
                #[cfg(not(target_os = "ios"))]
                {
                    xray_reality::server::server_tls_btls(
                        stream,
                        &key,
                        &ids,
                        max_diff,
                        &min_ver,
                        &max_ver,
                        &names,
                        probe_ctx.as_ref(),
                        mldsa65_seed.as_deref(),
                    )
                    .await
                }
                #[cfg(target_os = "ios")]
                {
                    // iOS 无注入 FFI（配置解析层已拒 serverAcceptor=btls），
                    // 此处运行时防御性回落 rustls（零功能损失）。
                    server_tls(
                        stream,
                        &key,
                        &ids,
                        max_diff,
                        &min_ver,
                        &max_ver,
                        &names,
                        probe_ctx.as_ref(),
                    )
                    .await
                }
            } else {
                server_tls(
                    stream,
                    &key,
                    &ids,
                    max_diff,
                    &min_ver,
                    &max_ver,
                    &names,
                    probe_ctx.as_ref(),
                )
                .await
            };
            match outcome {
                Ok(RealityServerOutcome::Verified { tls, .. }) => {
                    // bd 7prg4 / bd 2bw8f 对齐：trojan+reality 的 TLS 层在此终结
                    // （非 transport hub）⇒ 读批窗口随 TLS 后端上报（rustls 64K /
                    // btls 16K）；此前硬编码 0 = 池化 8KiB，每个 16K record 劈两批。
                    let readbuf = tls.readbuf_size();
                    // Go hub.go:106-120：authConfig.Server 套在 reality 解包之后
                    // （伪装头消费在 TLS 隧道内、协议层之前）。
                    let io =
                        xray_transport::headers::conn::maybe_wrap_server(tls, header.as_deref());
                    xray_proxy_trojan::serve_trojan_conn(
                        io,
                        validator,
                        handler,
                        fb_policy,
                        peer,
                        local,
                        String::new(),
                        String::new(),
                        handshake_timeout,
                        policy,
                        readbuf,
                    )
                    .await;
                },
                Ok(RealityServerOutcome::Invalid { conn, record, reason }) => {
                    // 非 REALITY 客户端（浏览器/探测器）→ 透明转发到 fallback dest
                    tracing::debug!(error = ?reason, dest = %dest, "trojan+reality verify failed, fallback");
                    let _ = fallback_to_dest(conn, &record, &dest, peer, local, xver).await;
                },
                Err(e) => {
                    tracing::warn!(error = ?e, "trojan+reality tls handshake error");
                },
            }
        });
    }
}

/// settings.protocol 是否由 transport listener 承载（非裸 TCP）。
///
/// 对应 Go `tcp_hub.go::ListenTCP` 按 protocolName 查注册表；`tcp`/`raw`
/// 走既有 serve_* 直连路径（TLS accept + fallback SNI/ALPN 提取在该层完成）。
/// 别名表与 `xray_transport::dialer::protocol_settings_key` 一致。
pub(crate) fn is_transport_listener_protocol(protocol: &str) -> bool {
    matches!(
        protocol,
        "ws" | "websocket"
            | "grpc"
            | "h2"
            | "http"
            | "kcp"
            | "mkcp"
            | "quic"
            | "httpupgrade"
            | "splithttp"
            | "xhttp"
            | "xdrive"
            | "masque"
    )
}

/// 裸 TCP 入站的 `finalmask.tcp` 伪装链（Go `tcp/hub.go` WrapListener）。
///
/// 未配置 / `tcp` 空数组 → `None`：listener 不注入 mask，accept 路径零包装。
///
/// # Errors
/// mask 配置非法（未知类型 / xmc 派生失败等）时返回 `io::Error`——启动即失败，
/// 与 Go 配置构建期报错一致（不做静默降级）。
pub(crate) fn inbound_tcpmask(
    settings: &xray_transport::dialer::StreamSettings,
) -> std::io::Result<Option<Arc<xray_transport::finalmask::TcpmaskManager>>> {
    let mgr = xray_transport::finalmask::build_tcpmask_manager_from_json(
        settings.finalmask_json.as_ref(),
    )?;
    Ok((!mgr.tcpmasks.is_empty()).then(|| Arc::new(mgr)))
}

/// UDP relay 入站的 `finalmask.udp` 伪装链（bd 05js，Go udp/hub.go:61-62
/// `FinalMask.ListenPacket`：UdpHub/裸 socket 在 recv/send 两侧逐包包装）。
///
/// 未配置 / `udp` 空数组 → `None`：零包装，行为不变。
///
/// # Errors
/// mask 配置非法时返回 `io::Error`——启动即失败，与 Go 一致（不静默降级）。
pub(crate) fn inbound_udpmask(
    settings: &xray_transport::dialer::StreamSettings,
) -> std::io::Result<Option<xray_transport::finalmask::UdpmaskManager>> {
    let mgr = xray_transport::finalmask::build_udpmask_manager_from_json(
        settings.finalmask_json.as_ref(),
    )?;
    Ok((!mgr.udpmasks.is_empty()).then_some(mgr))
}

/// 经 listener_registry 启动 transport inbound（ws/grpc/kcp/httpupgrade/splithttp）。
///
/// 对应 Go `proxyman` worker 对 `internet.ListenTCP` 的调用：TLS/security
/// 由 transport hub 内部完成（grpc/ws hub 自带 accept_tls），上层 ConnHandler
/// 收到的已是协议解包后的明文 conn。listener 移入 pending future 保活，
/// shutdown abort 时随 task drop。
#[allow(
    clippy::too_many_arguments,
    reason = "参数为既有装配上下文原样下传（arm/tag/bind/settings/token/on_conn/api）"
)]
pub(crate) async fn spawn_transport_listener_inbound(
    arm: &Arc<PluginContext>,
    tag: &str,
    bind_addr: SocketAddr,
    settings: xray_transport::dialer::StreamSettings,
    shutdown_token: CancellationToken,
    on_conn: xray_transport::listener_registry::ConnHandler,
    api: Option<&InboundRuntime>,
) -> std::io::Result<Option<JoinHandle<()>>> {
    let sockopt = xray_transport::sockopt::SocketOptions::default();
    // GH #730：masque transport listener 注入本 Instance 的认证登记表（masque proxy
    // 入站同表登记 users 闸）；通用路径 `listen_tcp` 无 Instance 上下文 = 显式未认证。
    let listener = if settings.protocol == xray_transport_masque::register::MASQUE_PROTOCOL {
        xray_transport_masque::register::listen_with_auth(
            bind_addr,
            settings,
            sockopt,
            on_conn,
            api.map(|a| Arc::clone(a.masque_auth())),
        )
        .await?
    } else {
        xray_transport::listener_registry::listen_tcp(bind_addr, settings, sockopt, on_conn).await?
    };
    tracing::info!(tag = %tag, addr = %bind_addr, "transport inbound listening");
    Ok(Some(spawn_inbound_serve(arm, tag.to_string(), shutdown_token, async move {
        let _listener = listener;
        std::future::pending::<()>().await;
        Ok(())
    })?))
}

/// `Box<dyn Connection>` 的 peer/local 地址（transport 解包层丢失时用 bind 地址兜底）。
pub(crate) fn transport_conn_addrs(
    conn: &dyn xray_transport::connection::Connection,
    bind_addr: SocketAddr,
) -> (SocketAddr, SocketAddr) {
    let peer = conn.remote_addr().ok().flatten().unwrap_or(bind_addr);
    let local = conn.local_addr().ok().flatten().unwrap_or(bind_addr);
    (peer, local)
}

/// 无 policy manager 时的 inbound 握手/首包读超时兜底。Go `SessionDefault()`
/// `Timeouts.Handshake = 60s`（features/policy/policy.go:125-133，注释：对齐
/// nginx client_header_timeout 以免暴露服务端身份）；ss/dokodemo 路径同样取值。
const DEFAULT_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// 按 userLevel 查 policy 的握手超时；无 policy manager 时回退
/// [`DEFAULT_HANDSHAKE_TIMEOUT`]（Go DefaultPolicyFeature 兜底语义）。
pub(crate) fn handshake_timeout_for(
    policy: &Option<std::sync::Arc<dyn xray_features::policy::PolicyManager>>,
    level: u32,
) -> std::time::Duration {
    policy
        .as_ref()
        .map(|pm| pm.policy_for_level(level).timeout.handshake)
        .unwrap_or(DEFAULT_HANDSHAKE_TIMEOUT)
}

/// 把 ss inbound 的 validator 登记进 gRPC 用户管理面。
///
/// 覆盖 legacy AEAD（validator）与 ss2022 **多用户**（用户表）；ss2022 单用户/
/// 中继模式没有用户表，仍按 `NotUserManager` 明确拒绝（Go 同：只有
/// `inbound_multi.go` 实现 UserManager）。
pub(crate) fn register_ss_user_manager(
    api: Option<&InboundRuntime>,
    tag: &str,
    mode: &SsInboundMode,
) {
    let Some(api) = api else { return };
    match mode {
        SsInboundMode::Legacy(ss) => {
            api.register_user_manager(tag, Arc::new(SsUserManager(Arc::clone(ss))));
        },
        SsInboundMode::Ss2022Multi(multi) => {
            api.register_user_manager(tag, Arc::new(Ss2022UserManager(Arc::clone(multi))));
        },
        SsInboundMode::Ss2022(_) | SsInboundMode::Ss2022Relay(_) => {},
    }
}

/// vless 用户热更登记（bd hl8q6）：validator 与 serve loop 共享同一 `Arc`。
pub(crate) fn register_vless_user_manager(
    api: Option<&InboundRuntime>,
    tag: &str,
    validator: &Arc<dyn VlessValidator>,
) {
    let Some(api) = api else { return };
    api.register_user_manager(tag, Arc::new(VlessUserManager(Arc::clone(validator))));
}

/// vmess 用户热更登记（bd hl8q6）。`settings` 用于种入列表面（validator 无枚举面）。
pub(crate) fn register_vmess_user_manager(
    api: Option<&InboundRuntime>,
    tag: &str,
    validator: &Arc<VmessTimedUserValidator>,
    settings: &[u8],
) {
    let Some(api) = api else { return };
    api.register_user_manager(
        tag,
        Arc::new(VmessUserManager::new(Arc::clone(validator), settings)),
    );
}

/// trojan 用户热更登记（bd hl8q6）：validator 与 serve loop 共享同一 `Arc`。
pub(crate) fn register_trojan_user_manager(
    api: Option<&InboundRuntime>,
    tag: &str,
    validator: &Arc<xray_proxy_trojan::Validator>,
) {
    let Some(api) = api else { return };
    api.register_user_manager(tag, Arc::new(TrojanUserManager(Arc::clone(validator))));
}

/// wireguard 用户热更登记（bd hl8q6）：委托 handler 内与 accept loop 共享的注册表。
pub(crate) fn register_wg_user_manager(
    api: Option<&InboundRuntime>,
    tag: &str,
    handler: &Arc<xray_proxy_wireguard::WireguardInboundHandler>,
) {
    let Some(api) = api else { return };
    api.register_user_manager(tag, Arc::new(WgUserManager(Arc::clone(handler))));
}

/// hysteria 用户热更登记（bd ctiwx）：仅 `users[]` 多用户形态有用户面（validator
/// 与 hub serve loop 共享同一 `Arc`）；单 `auth` 形态无用户表，不登记——`api
/// adu/rmu` 按 `NotUserManager` 明确拒绝（ss2022 单用户同款口径）。
pub(crate) fn register_hysteria_user_manager(
    api: Option<&InboundRuntime>,
    tag: &str,
    validator: &Arc<xray_proxy_hysteria::MultiUserValidator>,
) {
    let Some(api) = api else { return };
    api.register_user_manager(tag, Arc::new(HysteriaUserManager(Arc::clone(validator))));
}

/// 按协议种类启动单个 inbound listener。
///
/// `api` 非 None 时把协议侧用户管理器登记进 [`InboundRuntime`]（gRPC
/// AlterInbound/GetInboundUsers 才有的动态用户面）。
pub(crate) async fn spawn_one_inbound(
    ib: &BuiltInbound,
    ohm: Arc<SimpleOhm>,
    policy: Option<Arc<dyn xray_features::policy::PolicyManager>>,
    shutdown_token: CancellationToken,
    api: Option<&InboundRuntime>,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    // T4.2 phase 4 / W1-1a：构造走 xray-frame PluginRegistry（唯一路径，旧 match
    // 已删）。表条目转发 phase 1 同一构造函数；未命中 = 未支持协议 → **拒启**
    // （bd vdl95：Go infra/conf/xray.go「unknown protocol」硬错；旧行为 warn+skip
    // 会让节点静默消失、端口无监听而管理员无感）。
    let Some(ctor) = crate::arm_registry::lookup_inbound_builder(ib.entry.kind.as_str()) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("unknown inbound protocol: {}", ib.entry.kind),
        ));
    };
    // tun：自管监听面（设备 + netstack），不消费 listen/port —— 跳过 sockopt 校验
    // 与地址解析直接分派（平台门控在表值 `tun_entry` 内）。
    if !ctor.needs_listen_addr {
        let settings = xray_transport::dialer::StreamSettings::from_json(None);
        let plugin_ctx = inbound_plugin_ctx(ib, api);
        return Ok(build_inbound(
            ctor.stream,
            ib,
            ohm,
            policy,
            shutdown_token,
            "",
            &settings,
            api,
            plugin_ctx,
        )
        .await?
        .into_iter()
        .collect());
    }
    // sockopt 数值/类型启动期硬错（Go 解码期语义；tcp/unix 监听分支共用）。参数须是
    // `streamSettings.sockopt` 子对象——传整个 streamSettings 会让本门恒空转（键全在
    // `sockopt` 下，bd fop51 顺带修）。
    xray_transport::dialer::StreamSettings::validate_sockopt_json(
        ib.stream_settings_json.as_ref().and_then(|v| v.get("sockopt")),
    )?;

    let listen = ib.listen.as_deref().unwrap_or("0.0.0.0");
    // vodx：unix 路径监听（Go system_listener.go:118 UnixAddr 分支）走 UDS
    // listener；端口语义不适用，须在 port 解析前分派。判别与 xray-conf
    // Address::is_unix_path 一致（'/' 绝对路径 / '@' abstract）。UDS 形态同样查
    // 同一张表（`uds_stream` / `uds_transport` 槽）。
    if is_unix_listen_path(listen) {
        return Ok(spawn_unix_inbound(ib, ohm, policy, shutdown_token, listen, api, ctor)
            .await?
            .into_iter()
            .collect());
    }
    if ib.ports.is_empty() {
        tracing::warn!(
            tag = %ib.tag,
            protocol = %ib.entry.kind,
            "inbound has no port, skipping"
        );
        return Ok(Vec::new());
    }
    // e7le/finalmask.tcp：入站 sockopt 与 tcpmask 装配随臂构造逻辑迁入
    // arm_builders::inbound（各 builder 内 settings.socket_options() 同值）。
    let settings =
        xray_transport::dialer::StreamSettings::from_json(ib.stream_settings_json.as_ref());
    // 全部端口共享一份 L2 ctx：一条逻辑入站 = 一个 arm scope。若每端口各建一个
    // ctx，同 tag 的 arm 登记会互相顶掉（旧 scope 被 cancel ⇒ 先前端口静默失效）。
    let plugin_ctx = inbound_plugin_ctx(ib, api);
    // 本次启动的监听取消令牌（父 token 取消 ⇒ 全端口下线）。部分端口 bind 失败
    // 时只取消本逻辑入站的这一支，等已绑 listener 收净（端口释放）再报错——
    // 对齐 Go handler.Close 的原子回滚。
    let listeners_token = shutdown_token.child_token();
    let mut handles = Vec::with_capacity(ib.ports.len());
    // shortcut: 每端口各自构造协议 handler（静态配置等价；Go 共享一个 proxy 实例）。
    // 已知差异 = 动态用户热更（gRPC adu/rmu）只命中最后注册的用户管理器；升级时机 =
    // 需要多端口共享 handler/用户表时改为一 handler 多 listener。
    for &port in &ib.ports {
        let addr = match parse_listen_addr(listen, port) {
            Ok(addr) => addr.to_string(),
            Err(e) => {
                rollback_listeners(&listeners_token, handles).await;
                return Err(e);
            },
        };
        let built = build_inbound(
            ctor.stream,
            ib,
            Arc::clone(&ohm),
            policy.clone(),
            listeners_token.clone(),
            &addr,
            &settings,
            api,
            Arc::clone(&plugin_ctx),
        )
        .await;
        match built {
            Ok(Some(handle)) => handles.push(handle),
            Ok(None) => {},
            Err(e) => {
                rollback_listeners(&listeners_token, handles).await;
                return Err(e);
            },
        }
    }
    Ok(handles)
}

/// 无副作用入站预检（GH #574）：在 `xray run -test` 中复用正常启动的前置换算
/// 与各协议配置解析，但绝不 bind listener、spawn 任务或启动 Feature。
///
/// 与 [`spawn_one_inbound`] 同序：协议表命中 → sockopt / listen / port 解析 →
/// 协议 settings 校验（transport/TLS/reality/依赖均取正常构造同一批解析函数），
/// 因此畸形协议配置在预检与真实启动给出同一错误。
pub(crate) fn preflight_inbounds(
    built: &BuiltConfig,
    ohm: &Arc<SimpleOhm>,
    policy: Option<Arc<dyn xray_features::policy::PolicyManager>>,
) -> std::io::Result<()> {
    let mut seen_tags = std::collections::HashSet::new();
    for ib in &built.inbounds {
        if !seen_tags.insert(ib.tag.as_str()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("existing tag found: {}", ib.tag),
            ));
        }
        // per_inbound_ohm 在每次真实入站启动前先解析 sniffing；同源校验。
        crate::wiring::try_sniffing_request_from_json(ib.sniffing_json.as_ref())?;
        let Some(ctor) = crate::arm_registry::lookup_inbound_builder(ib.entry.kind.as_str()) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("unknown inbound protocol: {}", ib.entry.kind),
            ));
        };
        if !ctor.needs_listen_addr {
            let settings = xray_transport::dialer::StreamSettings::from_json(None);
            preflight_inbound_arm(ib, "", &settings, ohm, policy.as_ref())?;
            continue;
        }
        xray_transport::dialer::StreamSettings::validate_sockopt_json(
            ib.stream_settings_json.as_ref().and_then(|v| v.get("sockopt")),
        )?;
        let listen = ib.listen.as_deref().unwrap_or("0.0.0.0");
        if is_unix_listen_path(listen) {
            #[cfg(not(unix))]
            {
                let _ = listen;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    format!("unix socket inbound '{}' is only supported on unix platforms", ib.tag),
                ));
            }
            #[cfg(unix)]
            {
                let settings = xray_transport::dialer::StreamSettings::from_json(
                    ib.stream_settings_json.as_ref(),
                );
                if is_transport_listener_protocol(&settings.protocol) {
                    if ctor.uds_transport.is_none() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::Unsupported,
                            format!(
                                "uds inbound '{}': transport protocol '{}' not supported for inbound kind '{}' over unix socket",
                                ib.tag, settings.protocol, ib.entry.kind
                            ),
                        ));
                    }
                } else {
                    if !settings.security.is_empty() && settings.security != "none" {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::Unsupported,
                            format!(
                                "uds inbound '{}': security='{}' not supported over unix socket",
                                ib.tag, settings.security
                            ),
                        ));
                    }
                    if ctor.uds_stream.is_none() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::Unsupported,
                            format!(
                                "uds inbound '{}': protocol '{}' not supported over unix socket",
                                ib.tag, ib.entry.kind
                            ),
                        ));
                    }
                }
                preflight_inbound_arm(ib, "127.0.0.1:0", &settings, ohm, policy.as_ref())?;
                continue;
            }
        }
        if ib.ports.is_empty() {
            tracing::warn!(
                tag = %ib.tag,
                protocol = %ib.entry.kind,
                "inbound has no port, skipping"
            );
            continue;
        }
        let settings =
            xray_transport::dialer::StreamSettings::from_json(ib.stream_settings_json.as_ref());
        let mut first_addr = None;
        for &port in &ib.ports {
            let addr = parse_listen_addr(listen, port)?;
            if first_addr.is_none() {
                first_addr = Some(addr.to_string());
            }
        }
        preflight_inbound_arm(
            ib,
            first_addr.as_deref().unwrap_or_default(),
            &settings,
            ohm,
            policy.as_ref(),
        )?;
    }
    Ok(())
}

/// 单入站协议配置解析预检（只调用各协议构造路径共用的解析/校验函数）。
fn preflight_inbound_arm(
    ib: &BuiltInbound,
    addr: &str,
    settings: &xray_transport::dialer::StreamSettings,
    ohm: &Arc<SimpleOhm>,
    policy: Option<&Arc<dyn xray_features::policy::PolicyManager>>,
) -> std::io::Result<()> {
    match ib.entry.kind.as_str() {
        "socks" => {
            let _ = parse_socks_http_configs(&ib.entry.data)?;
        },
        "mixed" => {
            let _ = parse_socks_server_config(&ib.entry.data)?;
            let _ = parse_http_config(&ib.entry.data)?;
        },
        "http" => {
            let _ = parse_http_config(&ib.entry.data)?;
        },
        "vless" => {
            let _ = build_vless_validator(&ib.entry.data)?;
            let _ = build_vless_decryption(
                &ib.entry.data,
                Arc::new(PluginContext::for_plugin("vless")),
            )?;
            let _ = build_vless_fallbacks(&ib.entry.data)?;
            for tag in crate::reverse::vless_inbound_reverse_tags(&ib.entry.data) {
                if ohm.get_handler(&tag).is_none() {
                    return Err(std::io::Error::other(format!(
                        "vless reverse tag `{tag}`: portal outbound handler not registered \
                         (reverse assembly missing)"
                    )));
                }
            }
            if !is_transport_listener_protocol(&settings.protocol) {
                if settings.security == "reality" {
                    let _ = parse_reality_config(settings)?;
                } else {
                    let _ = build_tls_acceptor(ib.stream_settings_json.as_ref())?;
                }
            }
        },
        "trojan" => {
            let users = build_trojan_users(&ib.entry.data)?;
            let _ = build_trojan_validator_shared(&users).map_err(std::io::Error::other)?;
            let _ = build_trojan_fallbacks(&ib.entry.data)?;
            if !is_transport_listener_protocol(&settings.protocol) {
                if settings.security == "reality" {
                    let _ = parse_reality_config(settings)?;
                } else {
                    let _ = build_tls_acceptor(ib.stream_settings_json.as_ref())?;
                }
            }
        },
        "vmess" => {
            let _ = build_vmess_validator(&ib.entry.data)?;
            if !is_transport_listener_protocol(&settings.protocol) {
                let _ = build_tls_acceptor(ib.stream_settings_json.as_ref())?;
            }
        },
        "dokodemo-door" | "dokodemo" | "tunnel" => {
            let cfg = parse_dokodemo_settings(&ib.entry.data)?;
            if !cfg.allow_tcp && !cfg.allow_udp {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "dokodemo: no valid network specified (need tcp and/or udp)",
                ));
            }
            let _ = build_tls_acceptor(ib.stream_settings_json.as_ref())?;
        },
        "shadowsocks" => {
            let inbound = parse_ss_inbound_config(&ib.entry.data)?;
            let ss2022_face = matches!(
                inbound,
                SsInboundMode::Ss2022(_)
                    | SsInboundMode::Ss2022Multi(_)
                    | SsInboundMode::Ss2022Relay(_)
            );
            let _ = ss_udp_listen_allowed(&ib.entry.data, ss2022_face)?;
        },
        "hysteria" | "hysteria2" => {
            let bind_addr: std::net::SocketAddr = addr.parse().map_err(|e| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, format!("parse addr: {e}"))
            })?;
            let stream =
                xray_transport::dialer::StreamSettings::from_json(ib.stream_settings_json.as_ref());
            let (_, _, users) = parse_hysteria_inbound_config(
                &ib.entry.data,
                bind_addr,
                stream.finalmask_json.as_ref(),
            )?;
            if !users.is_empty() {
                let _ = xray_proxy_hysteria::MultiUserValidator::from_users(&users)
                    .map_err(|e| std::io::Error::other(format!("hysteria inbound users: {e}")))?;
            }
            if ohm.get_default_handler().is_none() {
                return Err(std::io::Error::other(
                    "hysteria inbound requires a default outbound handler",
                ));
            }
        },
        "anytls" => {
            let _ = parse_anytls_tls_acceptor(&ib.entry.data, ib.stream_settings_json.as_ref())?;
            if ohm.get_default_handler().is_none() {
                return Err(std::io::Error::other(
                    "anytls inbound requires a default outbound handler",
                ));
            }
        },
        "tuic" => {
            let _ = parse_tuic_inbound_settings(&ib.entry.data, addr)?;
            if ohm.get_default_handler().is_none() {
                return Err(std::io::Error::other(
                    "tuic inbound requires a default outbound handler",
                ));
            }
        },
        "naive" => {
            let _ = parse_naive_inbound_settings(&ib.entry.data, ib.stream_settings_json.as_ref())?;
            if ohm.get_default_handler().is_none() {
                return Err(std::io::Error::other(
                    "naive inbound requires a default outbound handler",
                ));
            }
        },
        "masque" => {
            let raw: serde_json::Value = serde_json::from_slice(&ib.entry.data)
                .map_err(|e| std::io::Error::other(format!("masque inbound settings: {e}")))?;
            let _ = xray_proxy_masque::server::parse_server_settings(&raw)
                .map_err(std::io::Error::other)?;
            if settings.protocol != "masque" {
                return Err(std::io::Error::other("not masque transport"));
            }
            if settings.security != "tls" {
                return Err(std::io::Error::other("masque inbound requires \"security\": \"tls\""));
            }
            if ohm.get_default_handler().is_none() {
                return Err(std::io::Error::other(
                    "masque inbound requires a default outbound handler",
                ));
            }
        },
        "wireguard" => {
            let _ = parse_wireguard_inbound_config(&ib.entry.data)?;
            if ohm.get_default_handler().is_none() {
                return Err(std::io::Error::other(
                    "wireguard inbound requires a default outbound handler",
                ));
            }
        },
        "dns" => {
            let idle = policy
                .map(|p| p.policy_for_level(0).timeout.connection_idle)
                .unwrap_or(xray_features::policy::TimeoutPolicy::default().connection_idle);
            let _ = parse_dns_inbound_config(&ib.entry.data, &ib.tag, idle)?;
        },
        "loopback" => {
            crate::outbound::parse_loopback_config(&ib.entry.data)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        },
        "blackhole" => {
            let _ = parse_blackhole_inbound_response(&ib.entry.data)?;
        },
        "freedom" => {
            let _ = parse_freedom_inbound_dest(&ib.entry.data)?;
        },
        "tun" => {
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "freebsd",
                target_os = "windows"
            ))]
            {
                let _ = parse_tun_inbound_config(&ib.entry.data)?;
            }
            #[cfg(not(any(
                target_os = "linux",
                target_os = "android",
                target_os = "freebsd",
                target_os = "windows"
            )))]
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "TUN inbound is only supported on Linux/Android/FreeBSD/Windows",
                ));
            }
        },
        _ => {},
    }
    Ok(())
}

/// 回滚本次启动：取消监听令牌并等已起 listener 收净（listener 随 serve future
/// drop 释放端口；对齐 Go `AlwaysOnInboundHandler.Close` 的原子回滚）。
async fn rollback_listeners(token: &CancellationToken, handles: Vec<JoinHandle<()>>) {
    token.cancel();
    for handle in handles {
        let _ = handle.await;
    }
}

/// 逻辑入站的 L2 能力句柄（全部端口共享一份；`api` 接线宿主 arm 登记表）。
fn inbound_plugin_ctx(
    ib: &BuiltInbound,
    api: Option<&InboundRuntime>,
) -> Arc<xray_frame::PluginContext> {
    let mut ctx = crate::arm_builders::arm_plugin_ctx(ib.entry.kind.as_str());
    if let Some(api) = api {
        ctx = ctx.with_arm_registry(Arc::clone(api.arm_scopes()));
    }
    Arc::new(ctx)
}

/// 表值调用的唯一入口：转发 ctor（L2 能力句柄由 [`spawn_one_inbound`] 逐逻辑
/// 入站构造一次、多端口共享）。
#[allow(
    clippy::too_many_arguments,
    reason = "9 参 = 入口前置换算产物直译（ctor/ib/ohm/policy/token/addr/settings/api/plugin_ctx），打包聚合体属内部 API 变更"
)]
async fn build_inbound(
    ctor: crate::arm_builders::InboundBuilder,
    ib: &BuiltInbound,
    ohm: Arc<SimpleOhm>,
    policy: Option<Arc<dyn xray_features::policy::PolicyManager>>,
    shutdown_token: CancellationToken,
    addr: &str,
    settings: &xray_transport::dialer::StreamSettings,
    api: Option<&InboundRuntime>,
    plugin_ctx: Arc<xray_frame::PluginContext>,
) -> std::io::Result<Option<JoinHandle<()>>> {
    ctor(crate::arm_builders::InboundCtx {
        ib,
        ohm,
        policy,
        shutdown_token,
        addr,
        settings,
        api,
        plugin_ctx,
    })
    .await
}

/// listen 地址是否为 unix domain socket 路径。
///
/// 判别与 `xray_conf` `Address::is_unix_path` 一致：`/` 开头为文件系统路径，
/// `@` 开头为 Linux abstract socket。
fn is_unix_listen_path(listen: &str) -> bool {
    listen.starts_with('/') || listen.starts_with('@')
}

/// 入站 listen 地址归一化为 [`SocketAddr`]（Go 语义对齐：infra/conf xray.go:144
/// anyip 分支 + port 恒取 inbound.port 字段）。
///
/// - `""` / `"::"` → `[::]:port`（IPv6 any，Linux 默认双栈）
/// - `"0.0.0.0"` → `0.0.0.0:port`（IPv4 any）
/// - 已是合法 SocketAddr（含端口）→ 直用
/// - 其余先按裸 IP 补端口（IPv6 加方括号），再按 `{addr}:{port}` 字面兜底；
///   全失败报错（错误信息保留原文）。
fn parse_listen_addr(addr: &str, port: u16) -> std::io::Result<SocketAddr> {
    let addr = addr.trim();
    if addr.is_empty() || addr == "::" {
        return Ok(SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), port));
    }
    if addr == "0.0.0.0" {
        return Ok(SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), port));
    }
    if let Ok(sa) = addr.parse::<SocketAddr>() {
        return Ok(sa);
    }
    // 裸 IPv6 须加方括号：字面拼接 "::1:18923" 会被解析器当作整体 IPv6 拒绝。
    let candidate = if addr.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{addr}]:{port}")
    } else {
        format!("{addr}:{port}")
    };
    candidate.parse().map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("parse listen addr {addr:?}: {e}"),
        )
    })
}

/// UDS accept 循环：每连接调用 `on_conn`（与 transport hub ConnHandler 同形）。
///
/// 单次 accept 失败仅 log 不终止 listener（与各 TCP serve 循环同语义）。
/// listener 取 `dyn SystemListener`（UDS 实现经其 `accept` 交出
/// `Box<dyn Connection>`）：UDS 臂因此在非 unix 平台同样可编，只是永不调用
/// （`spawn_unix_inbound` 的非 unix 拒绝臂）。
pub(crate) async fn serve_unix_listener(
    listener: Box<dyn xray_transport::system_listener::SystemListener>,
    on_conn: xray_transport::listener_registry::ConnHandler,
) -> std::io::Result<()> {
    loop {
        match listener.accept().await {
            Ok(conn) => on_conn(conn),
            Err(e) => {
                log_and_backoff_accept("unix inbound accept failed", &e).await;
            },
        }
    }
}

/// unix 路径 inbound：UDS listener + UnixConnection accept（bd vodx）。
///
/// 对应 Go `DefaultListener.Listen` 的 `*net.UnixAddr` 分支
/// （transport/internet/system_listener.go:118）。Go 侧 TCP 类代理经
/// `net.Conn` 抽象天然支持 UDS。
///
/// transport 协议（ws/grpc/kcp/…）经 [`spawn_unix_transport_inbound`] 分派到
/// listener_registry unix 注册表，security 同 TCP 路径一样由 hub 内部完成。
/// 裸 TCP 协议的 serve 层为 TcpStream 特化，仅接线已有泛型/`Connection` 入口的
/// 协议——覆盖矩阵 = 表条目的 `uds_stream` 槽（socks/vless/vmess/trojan/ss），
/// 无槽者显式报错；该 serve 栈无 TLS accept 层，security=tls/reality 在此形态
/// 不可行——只对该形态显式报错（Go unix listen 可包 TLS 的语义由 hub 路径提供）。
#[cfg(unix)]
async fn spawn_unix_inbound(
    ib: &BuiltInbound,
    ohm: Arc<SimpleOhm>,
    policy: Option<Arc<dyn xray_features::policy::PolicyManager>>,
    shutdown_token: CancellationToken,
    listen: &str,
    api: Option<&InboundRuntime>,
    ctor: crate::arm_builders::InboundCtor,
) -> std::io::Result<Option<JoinHandle<()>>> {
    use xray_transport::system_listener::listen_unix_system;

    let settings =
        xray_transport::dialer::StreamSettings::from_json(ib.stream_settings_json.as_ref());
    if is_transport_listener_protocol(&settings.protocol) {
        return spawn_unix_transport_inbound(
            ib,
            ohm,
            policy,
            shutdown_token,
            listen,
            settings,
            api,
            ctor,
        )
        .await;
    }
    match settings.security.as_str() {
        "" | "none" => {},
        // dokodemo 的 UDS 臂自行完成 TLS accept（Go tcp hub 在 unix conn 上包
        // `tls.Server`）；其余裸流协议无 TLS 包装层，沿用显式拒绝。
        "tls" if matches!(ib.entry.kind.as_str(), "dokodemo-door" | "dokodemo" | "tunnel") => {},
        other => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                format!(
                    "uds inbound '{}': security='{other}' not supported over unix socket",
                    ib.tag
                ),
            ));
        },
    }
    // 协议支持矩阵 = 表条目的 `uds_stream` 槽：无槽即该协议不支持 UDS 裸流，在
    // bind 前显式报错（fail-fast，对齐 Go inbound 创建失败即启动失败的语义）。
    let Some(build_serve) = ctor.uds_stream else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!(
                "uds inbound '{}': protocol '{}' not supported over unix socket",
                ib.tag, ib.entry.kind
            ),
        ));
    };
    // L2 能力句柄：UDS 分支与 transport 分支同源（arm_plugin_ctx 派发点构造）。
    // bd a9xgp：宿主登记表接线（api 缺省 = 独立构造不接线）。
    let mut ctx_builder = crate::arm_builders::arm_plugin_ctx(ib.entry.kind.as_str());
    if let Some(api) = api {
        ctx_builder = ctx_builder.with_arm_registry(Arc::clone(api.arm_scopes()));
    }
    // bind 前协议级校验（dokodemo UDP-only 在 Go 不创建 unix worker）：必须早于
    // `listen_unix_system`，失败不得留下 socket 文件。
    crate::arm_builders::inbound::preflight_unix_stream(ib)?;
    let plugin_ctx = Arc::new(ctx_builder);
    let listener = listen_unix_system(listen, settings.socket_options()).await?;
    let handler = ohm
        .get_default_handler()
        .ok_or_else(|| std::io::Error::other("no default outbound handler registered"))?;
    let serve = build_serve(crate::arm_builders::UnixInboundCtx {
        ib,
        policy: &policy,
        settings: &settings,
        listen,
        listener: Box::new(listener),
        handler,
        plugin_ctx: Arc::clone(&plugin_ctx),
        xudp_manager: api.map(crate::inbound::InboundRuntime::xudp_manager),
    })?;

    Ok(Some(spawn_inbound_serve(&plugin_ctx, ib.tag.clone(), shutdown_token, serve)?))
}

/// transport 协议 + unix 路径 inbound（bd lfrg 收尾）。
///
/// 对应 Go `tcp_hub.go::ListenUnix`（:31-50）：unix listen 后 security 仍由
/// transport hub 内部完成（`build_tls_config`/accept 循环与 TCP 监听共用同一
/// 份代码，TLS 同样可包，以 Go 为准不设「security != none 即拒」门）；on_conn
/// 复用 [`crate::arm_builders::inbound`] 各协议 transport 分支的唯一构造。
/// listener 移入 pending future 保活（与 [`spawn_transport_listener_inbound`]
/// 同骨架），shutdown abort 时随 task drop。
///
/// 协议覆盖 = 表条目的 `uds_transport` 槽（vless/trojan/vmess/shadowsocks）；
/// 其余 kind 显式 Unsupported。未注册 unix 监听的 transport 协议（如 kcp）由
/// listener_registry 报 Go 对齐的 NotFound。
#[cfg(unix)]
#[allow(
    clippy::too_many_arguments,
    reason = "8 参 = TCP/UDS 双路径直译签名（ctor/ib/ohm/policy/token/listen/settings/api），打包聚合体属内部 API 变更"
)]
async fn spawn_unix_transport_inbound(
    ib: &BuiltInbound,
    ohm: Arc<SimpleOhm>,
    policy: Option<Arc<dyn xray_features::policy::PolicyManager>>,
    shutdown_token: CancellationToken,
    listen: &str,
    settings: xray_transport::dialer::StreamSettings,
    api: Option<&InboundRuntime>,
    ctor: crate::arm_builders::InboundCtor,
) -> std::io::Result<Option<JoinHandle<()>>> {
    let Some(build_on_conn) = ctor.uds_transport else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!(
                "uds inbound '{}': transport protocol '{}' not supported for inbound kind '{}' over unix socket",
                ib.tag, settings.protocol, ib.entry.kind
            ),
        ));
    };
    // L2 能力句柄先于 on_conn 构造：per-conn 连接任务与监听保活任务共用同一
    // scope（§3.5.6 ①类；ctx 经 `UnixTransportCtx` 穿进各臂）。
    // bd a9xgp：宿主登记表接线（api 缺省 = 独立构造不接线）。
    let mut ctx_builder = crate::arm_builders::arm_plugin_ctx(ib.entry.kind.as_str());
    if let Some(api) = api {
        ctx_builder = ctx_builder.with_arm_registry(Arc::clone(api.arm_scopes()));
    }
    let arm_ctx = Arc::new(ctx_builder);
    let on_conn = build_on_conn(crate::arm_builders::UnixTransportCtx {
        ib,
        ohm: &ohm,
        policy: &policy,
        settings: &settings,
        api,
        ident: listen,
        plugin_ctx: Arc::clone(&arm_ctx),
    })?;
    // sockopt 先取（trustedXForwardedFor 等，Go socketSettings 对 unix 分支
    // 同样生效）；settings 随后移入 registry。
    let sockopt = settings.socket_options();
    let listener =
        xray_transport::listener_registry::listen_unix(listen, settings, sockopt, on_conn).await?;
    tracing::info!(tag = %ib.tag, path = %listen, "transport inbound listening (unix)");
    Ok(Some(spawn_inbound_serve(&arm_ctx, ib.tag.clone(), shutdown_token, async move {
        let _listener = listener;
        std::future::pending::<()>().await;
        Ok(())
    })?))
}

/// 非 unix 平台：unix 路径监听显式 Unsupported（vodx 验收：Windows 断言），
/// 不静默回落 TCP bind。
#[cfg(not(unix))]
async fn spawn_unix_inbound(
    ib: &BuiltInbound,
    ohm: Arc<SimpleOhm>,
    policy: Option<Arc<dyn xray_features::policy::PolicyManager>>,
    shutdown_token: CancellationToken,
    listen: &str,
    api: Option<&InboundRuntime>,
    ctor: crate::arm_builders::InboundCtor,
) -> std::io::Result<Option<JoinHandle<()>>> {
    let _ = (ib, ohm, policy, shutdown_token, listen, api, ctor);
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        format!("unix socket inbound '{}' is only supported on unix platforms", ib.tag),
    ))
}

/// socks 入站端口的 (socks, http) 双配置构造——TCP 与 UDS 两条路径共用。
///
/// Go `proxy/socks/server.go:38-43`：socks 端口的 Server **无条件**构造一个
/// httpServer，首字节 ∉ {0x05,0x04} 即转 `httpServer.ProcessWithFirstbyte`
/// （`:87-90`）——socks 端口同时服务 SOCKS5 与 HTTP 代理；该 httpServer 与传输
/// 层无关，故 UDS 上的 socks 入站同款。HTTP 侧只在 socks 配了 password 认证时
/// 继承 accounts（`:47-49`），userLevel 与 socks 同源（同一段 settings JSON）。
pub(crate) fn parse_socks_http_configs(
    data: &[u8],
) -> std::io::Result<(ServerConfig, HttpServerConfig)> {
    let socks_cfg = parse_socks_server_config(data)?;
    let mut http_cfg = if data.is_empty() {
        // 空 settings = `{}`（Go 零值配置）；`parse_http_config` 不接受空切片。
        parse_http_config(b"{}")?
    } else {
        parse_http_config(data)?
    };
    if socks_cfg.auth_type != xray_proxy_socks::config::AuthType::Password {
        http_cfg.accounts.clear();
    }
    Ok((socks_cfg, http_cfg))
}

/// 从 inbound entry.data（JSON）解析 SOCKS 服务端配置。
///
/// 字段对齐 Go `infra/conf/socks.go::SocksServerConfig`：
/// `{"auth":"password","users":[{"user":"u","pass":"p"}],"udp":true,"userLevel":0}`。
/// `users`/`accounts` 同义（Go 两个字段都收）；`ip`（Go `Host`，UDP relay 绑定
/// 地址，`xray-proxy-socks` UDP ASSOCIATE 消费）解析为 proto `IPOrDomain`。
/// `pub(crate)`：P3-2 对拍测试（tests_config_parity）跨模块消费，语义零变化。
pub(crate) fn parse_socks_server_config(data: &[u8]) -> std::io::Result<ServerConfig> {
    if data.is_empty() {
        return Ok(ServerConfig::default());
    }
    let v: serde_json::Value = serde_json::from_slice(data)
        .map_err(|e| std::io::Error::other(format!("socks inbound settings JSON: {e}")))?;

    let mut cfg = ServerConfig::default();
    if v.get("auth").and_then(|x| x.as_str()) == Some("password") {
        cfg.auth_type = xray_proxy_socks::config::AuthType::Password;
    }
    // accounts 在场则覆盖 users（Go socks.go:54-56 `if v.Accounts != nil`——
    // 与 Go 相反的旧优先级 users→accounts 已修正）。
    if let Some(users) = v.get("accounts").or_else(|| v.get("users")).and_then(|x| x.as_array()) {
        for u in users {
            let user = u.get("user").and_then(|x| x.as_str()).unwrap_or("");
            let pass = u.get("pass").and_then(|x| x.as_str()).unwrap_or("");
            cfg.accounts.insert(user.to_string(), pass.to_string());
        }
    }
    cfg.udp_enabled = v.get("udp").and_then(|x| x.as_bool()).unwrap_or(false);
    cfg.user_level = v.get("userLevel").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
    // `ip`（Go socks.go:35 `Host *Address json:"ip"`）：UDP relay 绑定 IP；
    // 未配置时 config.address 保持 None，socks 侧回退 127.0.0.1（既有默认行为）。
    if let Some(ip_str) = v.get("ip").and_then(|x| x.as_str()) {
        cfg.address = Some(match parse_address_str(ip_str) {
            Address::IPv4(ip) => xray_proto::xray::common::net::IpOrDomain {
                address: Some(xray_proto::xray::common::net::ip_or_domain::Address::Ip(
                    ip.octets().to_vec(),
                )),
            },
            Address::IPv6(ip) => xray_proto::xray::common::net::IpOrDomain {
                address: Some(xray_proto::xray::common::net::ip_or_domain::Address::Ip(
                    ip.octets().to_vec(),
                )),
            },
            Address::Domain(d) => xray_proto::xray::common::net::IpOrDomain {
                address: Some(xray_proto::xray::common::net::ip_or_domain::Address::Domain(d)),
            },
        });
    }
    Ok(cfg)
}

/// JSON 格式：`{"clients":[{"id":"uuid","flow":"","email":""}],"decryption":"none"}`。
/// 对每个 client 构造最小 `ProtoAccount`（id+flow+encryption=none）→
/// `MemoryAccount::from_proto_account`。
pub(crate) fn build_vless_validator(
    data: &[u8],
) -> std::io::Result<std::sync::Arc<dyn VlessValidator>> {
    let v: serde_json::Value = serde_json::from_slice(data)
        .map_err(|e| std::io::Error::other(format!("vless inbound settings JSON: {e}")))?;
    let validator = VlessMemoryValidator::new();
    // settings 级 flow 校验（Go infra/conf/vless.go:57-73 XRV）：仅空 /
    // xtls-rprx-vision 合法，非法值整 inbound 拒启；空值作为 client 缺省继承。
    let settings_flow = v.get("flow").and_then(|x| x.as_str()).unwrap_or("");
    if !settings_flow.is_empty() && settings_flow != xray_proxy_vless::FLOW_XRV {
        return Err(std::io::Error::other(format!(
            "VLESS \"settings.flow\" doesn't support \"{settings_flow}\" in this version"
        )));
    }
    // settings 级 testseed（Go VLessInboundConfig.Testseed，json `testseed`）。
    let cfg_testseed: Vec<u32> = v
        .get("testseed")
        .and_then(|s| s.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_u64().map(|n| n as u32)).collect::<Vec<u32>>())
        .unwrap_or_default();
    fn user_testseed(c: &serde_json::Value) -> Vec<u32> {
        c.get("testseed")
            .and_then(|s| s.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_u64().map(|n| n as u32)).collect::<Vec<u32>>())
            .unwrap_or_default()
    }
    // users/clients 双读（FieldAudit P1：Go vless.go:46-48 `if c.Clients != nil
    // { c.Users = c.Clients }`——clients 键在场（非 null，含空数组）完全覆盖
    // users，否则 users 为合法别名。生产 xr.json 全部 users 形态，只读 clients
    // → 0 用户全拒）。
    let client_list = v
        .get("clients")
        .filter(|c| !c.is_null())
        .or_else(|| v.get("users"))
        .and_then(|c| c.as_array());
    if let Some(clients) = client_list {
        for c in clients {
            let id = c.get("id").and_then(|x| x.as_str()).unwrap_or("");
            let email = c.get("email").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let level = c.get("level").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
            // client 级 flow（Go vless.go:71-78）：空则继承 settings.flow，
            // 非空非法拒启（vision 静默降级根除）。
            let flow = match c.get("flow").and_then(|x| x.as_str()).unwrap_or("") {
                "" => settings_flow.to_string(),
                f if f == xray_proxy_vless::FLOW_XRV => f.to_string(),
                f => {
                    return Err(std::io::Error::other(format!(
                        "VLESS users: \"flow\" doesn't support \"{f}\" in this version"
                    )));
                },
            };
            // user 级 testseed 不足 4 个 → settings 级覆盖（Go vless.go:80-82）。
            let mut testseed = user_testseed(c);
            if testseed.len() < 4 {
                testseed = cfg_testseed.clone();
            }
            // Go `infra/conf/vless.go:84-86`：入站 user 带 `encryption` = 配置硬错
            // （入站加密是 settings.decryption 的事，per-user encryption 会让用户
            // 以为启用了加密）。此前硬写 "none" 静默忽略（k873k G-12）。
            if c.get("encryption").and_then(|x| x.as_str()).is_some_and(|e| !e.is_empty()) {
                return Err(std::io::Error::other(
                    r#"VLESS users: "encryption" should not be in inbound settings"#,
                ));
            }
            // bd nip4p：`reverse` 此前整块丢弃 → vless 入站永远看不到
            // user.reverse，portal 侧 100% 失效。Go `infra/conf/vless.go:88-94`：
            // 配了 reverse 但 tag 空 = 配置硬错（对齐 conf 层拒启）；入站 reverse
            // 带 `sniffing` 亦硬错（入站侧无嗅探语义，k873k G-12）。
            let reverse = match c.get("reverse") {
                None | Some(serde_json::Value::Null) => None,
                Some(r) => {
                    let tag = r.get("tag").and_then(|t| t.as_str()).unwrap_or("");
                    if tag.is_empty() {
                        return Err(std::io::Error::other(
                            r#"VLESS users: "tag" can't be empty for "reverse""#,
                        ));
                    }
                    if r.get("sniffing").is_some_and(|s| !s.is_null()) {
                        return Err(std::io::Error::other(
                            r#"VLESS users: inbound's "reverse" can't have "sniffing""#,
                        ));
                    }
                    Some(xray_proto::xray::proxy::vless::Reverse {
                        tag: tag.to_string(),
                        sniffing: None,
                    })
                },
            };
            let proto = VlessProtoAccount {
                id: id.to_string(),
                flow,
                encryption: "none".to_string(),
                reverse,
                testseed,
                ..Default::default()
            };
            let account = VlessMemoryAccount::from_proto_account(&proto)
                .map_err(|e| std::io::Error::other(format!("vless account parse: {e}")))?;
            let user = VlessMemoryUser::new(email, level, account);
            if let Err(e) = validator.add(user) {
                tracing::warn!(error = %e, "skip duplicate vless user during validator build");
            }
        }
    }

    Ok(std::sync::Arc::new(validator))
}

/// trojan 用户表 → 与 serve 循环共享的 `Arc<Validator>`（bd hl8q6）。
///
/// 语义与 serve 内部原实现逐字一致：按 `users` 表迭代 add，重复 email 只 warn
/// 不中断（Go `Validator.Add` 失败同样只记日志）。放 builder 侧构造，gRPC
/// `AddUser/RemoveUser` 才能拿到同一句柄。
///
/// # Errors
/// 当前不会失败（保留 Result 供将来 add 硬门）。
pub(crate) fn build_trojan_validator_shared(
    users: &HashMap<String, TrojanMemoryUser>,
) -> Result<Arc<xray_proxy_trojan::Validator>, String> {
    let validator = Arc::new(xray_proxy_trojan::Validator::new());
    for user in users.values() {
        if let Err(e) = validator.add(user.clone()) {
            tracing::warn!(error = %e, "skip duplicate user during trojan inbound init");
        }
    }
    Ok(validator)
}

/// 解析 settings.decryption → handler 级共享 ENC 解密实例（Go inbound.go:104-114）。
///
/// `"none"` → `None`（无 ENC 层）；`"mlkem768x25519plus.<mode>.<seconds>s.<keys>"` →
/// 初始化 [`xray_proxy_vless::encryption::ServerInstance`]（私钥 32B=X25519 /
/// 64B=ML-KEM-768 seed）。缺省/空串/非法非 none 值拒启，文案走 Go
/// `parseVLESSEncryption` 同文（5d3b40fc）；ENC 启用时 fallbacks 在场互斥拒启。
pub(crate) fn build_vless_decryption(
    data: &[u8],
    plugin_ctx: std::sync::Arc<xray_frame::PluginContext>,
) -> std::io::Result<Option<std::sync::Arc<xray_proxy_vless::encryption::ServerInstance>>> {
    use xray_proxy_vless::encryption::{
        ServerInstance as EncServerInstance, parse_server_decryption,
    };
    let v: serde_json::Value = serde_json::from_slice(data)
        .map_err(|e| std::io::Error::other(format!("vless inbound settings JSON: {e}")))?;
    let raw = v.get("decryption").and_then(|d| d.as_str()).unwrap_or("");
    // Go parseVLESSEncryption(.., false)：decryption 缺省/空串拒启（必须显式 "none"），
    // 畸形串按 mode/seconds/key 段报 Go 同文错误（5d3b40fc）。
    let Some(p) = parse_server_decryption(raw).map_err(std::io::Error::other)? else {
        return Ok(None);
    };
    // Go vless.go:161-163：ENC 解密启用时 fallbacks 互斥（字段在场即拒，
    // 对齐 Go c.Fallbacks != nil）。
    if v.get("fallbacks").is_some() {
        return Err(std::io::Error::other(
            "VLESS settings: \"fallbacks\" can not be used together with \"decryption\"",
        ));
    }
    let mut inst = EncServerInstance::new();
    let key_count = p.keys.len();
    inst.init(p.keys, p.xor_mode, p.seconds_from, p.seconds_to, &p.padding, plugin_ctx)
        .map_err(|e| std::io::Error::other(format!("vless decryption init: {e}")))?;
    tracing::info!(
        seconds_from = p.seconds_from,
        seconds_to = p.seconds_to,
        keys = key_count,
        "vless enc decryption enabled"
    );
    Ok(Some(std::sync::Arc::new(inst)))
}

/// Linux abstract namespace padding（Go infra/conf/trojan.go:182-186）。
///
/// `dest` 以 `@@` 开头时（仅 unix 平台），把 `dest[1..]` 拷贝到 108 字节 NUL-padded
/// buffer（首字节隐式 `'\0'`），返回该 buffer 的字符串表示。haproxy 等下游需要
/// 固定长度的 `syscall.RawSockaddrUnix` 结构。
///
/// 非 unix 平台或 dest 不以 `@@` 开头时直接返回原值（保持 Windows 下无变换）。
fn apply_unix_abstract_padding(dest: &str) -> String {
    #[cfg(unix)]
    {
        // Linux `syscall.RawSockaddrUnix{}.Path` 字节数。
        // ponytail: hardcoded 108 对齐 syscall.RawSockaddrUnix.Path；改需联动内核常量。
        const UNIX_PATH_MAX: usize = 108;
        if dest.starts_with("@@") {
            let mut buf = [0u8; UNIX_PATH_MAX];
            let src = &dest.as_bytes()[1..]; // Go trojan.go:196 Dest[1:]: 跳过首个 @，保留第二个
            let copy_len = src.len().min(UNIX_PATH_MAX - 1);
            buf[1..1 + copy_len].copy_from_slice(&src[..copy_len]);
            // NUL 字节在 Rust String 中合法（`\0` 是 valid char），Linux 拨号时按
            // 首个 NUL 截断 abstract namespace path。
            return String::from_utf8_lossy(&buf).into_owned();
        }
    }
    dest.to_string()
}
/// 从 inbound entry.data（JSON）解析 trojan clients → HashMap<key_hash, MemoryUser>。
///
/// JSON 格式：`{"clients":[{"password":"...","email":""}]}` 或 `{"users":[...]}`。
/// 对每个 client：`MemoryAccount::new(password)`（内部计算 hex(sha224)）→ MemoryUser → key_hash
/// 入表。
/// `pub(crate)`：P3-2 对拍测试（tests_config_parity）跨模块消费，语义零变化。
pub(crate) fn build_trojan_users(
    data: &[u8],
) -> std::io::Result<HashMap<String, TrojanMemoryUser>> {
    let v: serde_json::Value = serde_json::from_slice(data)
        .map_err(|e| std::io::Error::other(format!("trojan inbound settings JSON: {e}")))?;
    let mut users = HashMap::new();
    let field_err = |idx: usize, field: &str| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("trojan inbound settings: users[{idx}].{field} is invalid"),
        )
    };
    // Go infra/conf/trojan.go:115-126：`clients`/`users` 是 `[]*TrojanUserConfig`，
    // 类型错误必须报错（不能当空表）；`clients` 非 null 在场覆盖 `users`。
    let client_list = match v.get("clients") {
        None | Some(serde_json::Value::Null) => match v.get("users") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::Array(list)) => Some(list),
            Some(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "trojan inbound settings: \"users\" must be an array",
                ));
            },
        },
        Some(serde_json::Value::Array(list)) => Some(list),
        Some(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "trojan inbound settings: \"clients\" must be an array",
            ));
        },
    };
    if let Some(clients) = client_list {
        for (idx, c) in clients.iter().enumerate() {
            if !c.is_object() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("trojan inbound settings: users[{idx}] must be an object"),
                ));
            }
            let field_str = |key: &str| -> std::io::Result<String> {
                match c.get(key) {
                    None | Some(serde_json::Value::Null) => Ok(String::new()),
                    Some(serde_json::Value::String(s)) => Ok(s.clone()),
                    Some(_) => Err(field_err(idx, key)),
                }
            };
            let password = field_str("password")?;
            let email = field_str("email")?;
            let flow = field_str("flow")?;
            // Go infra/conf/trojan.go:134-136：服务端逐用户 flow 非空 →
            // `PrintRemovedFeatureError` ⇒ 整配置加载失败。三路（入站/出站/插件）
            // 统一拒启，勿再本地降级成 warn+忽略（同 feature 两种处理 = 静默复活）。
            if !flow.is_empty() {
                return Err(std::io::Error::other(xray_common::errors::removed_feature_message(
                    "Flow for Trojan",
                    "",
                )));
            }
            // Go `TrojanUserConfig.Level` 为 `byte`：负/小数/字符串/越界均解码失败。
            let level = match c.get("level") {
                None | Some(serde_json::Value::Null) => 0u32,
                Some(value) => match value.as_u64() {
                    Some(n) if n <= u64::from(u8::MAX) => n as u32,
                    _ => return Err(field_err(idx, "level")),
                },
            };
            let account = TrojanMemoryAccount::new(&password);
            let user = TrojanMemoryUser::new(email, level, account);
            users.insert(user.key_hash(), user);
        }
    }
    Ok(users)
}

/// 从 inbound entry.data（JSON）解析 trojan `fallbacks` 数组 → FallbackPolicy。
///
/// dest 形态对齐 Go `infra/conf/trojan.go:151-198`：
/// - json 数字 N（或纯数字字符串）→ `"localhost:N"`（:154-155 + :188-190）；
/// - `type` 缺省时按 dest 形态推导（:177-194）：`@`/`/` 前缀 → unix （`@@` 抽象套接字做 108 字节
///   NUL padding），`host:port` → tcp；
/// - dest 缺失/null 且 `type` 也缺省 → 报错（:196-198；不再回退 127.0.0.1:80）， 与 Go
///   一致：fallbacks 配置错误 = inbound 启动失败。
///
/// `pub(crate)`：P3-2 对拍测试（tests_config_parity）跨模块消费，语义零变化。
pub(crate) fn build_trojan_fallbacks(
    data: &[u8],
) -> std::io::Result<Option<std::sync::Arc<FallbackPolicy>>> {
    // 坏 JSON 一律报错（同 `build_vless_fallbacks`）：旧实现静默返回 None
    // ⇒ fallback 整表消失（非本协议 TLS 流量不再回落 dest，直接断链）而启动「成功」
    // （bd 16uis）。
    let v: serde_json::Value = serde_json::from_slice(data)
        .map_err(|e| std::io::Error::other(format!("trojan inbound settings JSON: {e}")))?;
    let Some(fbs) = v.get("fallbacks").and_then(|f| f.as_array()) else {
        return Ok(None);
    };
    let mut list = Vec::with_capacity(fbs.len());
    for (i, fb) in fbs.iter().enumerate() {
        let name = fb.get("name").and_then(|x| x.as_str()).unwrap_or("").into();
        let alpn = fb.get("alpn").and_then(|x| x.as_str()).unwrap_or("").into();
        let path = match fb.get("path") {
            None | Some(serde_json::Value::Null) => String::new(),
            Some(serde_json::Value::String(s)) => s.clone(),
            Some(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(r#"Trojan fallbacks[{i}]: invalid "path" (need string)"#),
                ));
            },
        };
        validate_fallback_path(&path)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        let xver_raw = match fb.get("xver") {
            None | Some(serde_json::Value::Null) => 0u64,
            Some(x) => x.as_u64().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(r#"Trojan fallbacks[{i}]: invalid "xver" (need unsigned integer)"#),
                )
            })?,
        };
        let mut dest = match fb.get("dest") {
            Some(serde_json::Value::Number(n)) => n.to_string(),
            Some(serde_json::Value::String(s)) => s.clone(),
            _ => String::new(),
        };
        let mut fb_type = fb.get("type").and_then(|x| x.as_str()).unwrap_or("").to_string();
        if fb_type.is_empty() && !dest.is_empty() {
            if dest == "serve-ws-none" {
                // Go trojan.go:178-179：内建 ws 服务标记，透传给 serve 侧。
            } else if dest.starts_with('/') || dest.starts_with('@') {
                fb_type = "unix".into();
                dest = apply_unix_abstract_padding(&dest);
            } else {
                if dest.parse::<i64>().is_ok() {
                    dest = format!("localhost:{dest}");
                }
                if looks_like_host_port(&dest) {
                    fb_type = "tcp".into();
                }
            }
        }
        if fb_type.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                r#"Trojan fallbacks: please fill in a valid value for every "dest""#,
            ));
        }
        let xver = validate_fallback_xver(xver_raw)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        list.push(Fallback { name, alpn, path, r#type: fb_type, dest, xver });
    }
    if list.is_empty() { Ok(None) } else { Ok(Some(FallbackPolicy::from_list(&list))) }
}

/// `host:port` 形态判定（Go `net.SplitHostPort` 的轻量版，仅用于 fallback
/// type=tcp 推导）：host 非空、port 全数字非空；host 含裸冒号视为非法
/// （方括号 IPv6 例外，`]` 结尾即合法）。
fn looks_like_host_port(s: &str) -> bool {
    match s.rsplit_once(':') {
        Some((h, p)) => {
            !h.is_empty()
                && !p.is_empty()
                && p.bytes().all(|b| b.is_ascii_digit())
                && (!h.contains(':') || h.ends_with(']'))
        },
        None => false,
    }
}

/// 从 inbound entry.data（JSON）解析 VLESS `fallbacks` 数组 → FallbackPolicy。
///
/// 对齐 Go `infra/conf/vless.go:170-211`（VLessInboundFallback 消费段）：
/// - `dest` 数字（uint16 范围）→ `"localhost:N"`；字符串原样；
/// - `path` 必须为空或以 `/` 开头；
/// - type 推导（serve-ws-none → serve；`/`/`@` 前缀 → unix；纯数字 → localhost:N；host:port →
///   tcp）失败（含 dest 缺失）→ 拒启；
/// - `xver` 仅 0/1/2，负数/非整数/越界一律拒启，不钳制；
/// - unix / serve 目标本构建运行面未实现（恒 TcpStream 拨号）→ 显式拒启。
///
/// 空数组或字段缺失返回 `Ok(None)`（维持无 fallback 的直连路径）。
pub(crate) fn build_vless_fallbacks(
    data: &[u8],
) -> std::io::Result<Option<std::sync::Arc<xray_proxy_vless::FallbackPolicy>>> {
    let v: serde_json::Value = serde_json::from_slice(data)
        .map_err(|e| std::io::Error::other(format!("vless inbound settings JSON: {e}")))?;
    let Some(fbs) = v.get("fallbacks").and_then(|f| f.as_array()) else {
        return Ok(None);
    };
    let mut policy = xray_proxy_vless::FallbackPolicy::new();
    for (i, fb) in fbs.iter().enumerate() {
        let name = fb.get("name").and_then(|x| x.as_str()).unwrap_or("");
        let alpn = fb.get("alpn").and_then(|x| x.as_str()).unwrap_or("");
        let path = fb.get("path").and_then(|x| x.as_str()).unwrap_or("");
        if !path.is_empty() && !path.starts_with('/') {
            return Err(std::io::Error::other(
                "VLESS fallbacks: \"path\" must be empty or start with \"/\"",
            ));
        }
        // xver（Go vless.go:209-211 + uint64 解码期硬错）。
        let xver = match fb.get("xver") {
            None | Some(serde_json::Value::Null) => 0u8,
            Some(x) => match x.as_u64() {
                Some(n @ 0..=2) => n as u8,
                Some(_) => {
                    return Err(std::io::Error::other(
                        "VLESS fallbacks: invalid PROXY protocol version, \"xver\" only accepts 0, 1, 2",
                    ));
                },
                None => {
                    return Err(std::io::Error::other(format!(
                        "VLESS fallbacks[{i}]: invalid \"xver\" (need unsigned integer)"
                    )));
                },
            },
        };
        // dest（Go vless.go:170-183 json.RawMessage 数字优先）。
        let mut dest = match fb.get("dest") {
            Some(serde_json::Value::Number(n)) => match n.as_u64() {
                Some(port @ 0..=65_535) => format!("localhost:{port}"),
                _ => {
                    return Err(std::io::Error::other(format!(
                        "VLESS fallbacks[{i}]: invalid numeric \"dest\" (need uint16 port)"
                    )));
                },
            },
            Some(serde_json::Value::String(s)) => s.clone(),
            None | Some(serde_json::Value::Null) => String::new(),
            Some(other) => {
                return Err(std::io::Error::other(format!(
                    "VLESS fallbacks[{i}]: invalid \"dest\": {other}"
                )));
            },
        };
        // type 推导（Go vless.go:186-202）；Rust 运行面仅支持 tcp。
        let mut fb_type = fb.get("type").and_then(|x| x.as_str()).unwrap_or("").to_string();
        if fb_type.is_empty() && !dest.is_empty() {
            if dest == "serve-ws-none" {
                fb_type = "serve".into();
            } else if dest.starts_with('/') || dest.starts_with('@') {
                fb_type = "unix".into();
            } else {
                if dest.parse::<i64>().is_ok() {
                    dest = format!("localhost:{dest}");
                }
                if looks_like_host_port(&dest) {
                    fb_type = "tcp".into();
                }
            }
        }
        if fb_type.is_empty() || dest.is_empty() {
            return Err(std::io::Error::other(
                "VLESS fallbacks: please fill in a valid value for every \"dest\"",
            ));
        }
        if fb_type != "tcp" {
            // bd p9gyj：`unix` 与 `serve` 都是显式拒启（禁静默降级到 tcp）。
            // - `unix`：Go 能 `net.Dial("unix", peer)`，本仓 fallback 桥只建 TCP
            //   连接（[`xray_transport::fallback`] 的拨号面），需新增 UnixStream 桥接
            //   才可支持——本票未做（留能力缺口登记）。
            // - `serve`（`"dest":"serve-ws-none"`）：**Go 运行期同样不可用**——Go 把它 原样交给
            //   `net.Dial(fb.Type, fb.Dest)`（`proxy/vless/inbound/inbound.go:420`）， `"serve"`
            //   不是合法 network ⇒ 每条 fallback 连接都在拨号期失败。本仓在 装配期就拒启 = 比 Go
            //   的"每连接运行期报错"更早 fail-visible，语义不劣。
            return Err(std::io::Error::other(format!(
                "VLESS fallbacks[{i}]: fallback type \"{fb_type}\" is not supported by this \
                 build (only \"tcp\"; \"unix\" needs a UnixStream bridge, \"serve\"/\
                 \"serve-ws-none\" is unusable upstream too — Go dials network \"serve\")"
            )));
        }
        policy.add(name, alpn, path, xray_proxy_vless::FallbackDest::new(dest, xver));
    }
    if policy.is_empty() { Ok(None) } else { Ok(Some(std::sync::Arc::new(policy))) }
}
/// 从 inbound entry.data（JSON）解析 http inbound 配置 → HttpServerConfig。
///
/// JSON 格式：`{"users":[{"user":"u","pass":"p"}],"allowTransparent":true,"userLevel":3}`。
/// `users`/`accounts` 同义（Go http.go:26-27 两个字段都收），users 优先。
/// 字段名/零值默认对齐 Go
/// infra/conf/http.go:25-30（Transparent→AllowTransparent、UserLevel→UserLevel）。
/// `pub(crate)`：P3-2 对拍测试（tests_config_parity）跨模块消费，语义零变化。
pub(crate) fn parse_http_config(data: &[u8]) -> std::io::Result<HttpServerConfig> {
    let v: serde_json::Value = serde_json::from_slice(data)
        .map_err(|e| std::io::Error::other(format!("http inbound settings JSON: {e}")))?;
    let mut config = HttpServerConfig::default();
    if let Some(accounts) = v.get("users").or_else(|| v.get("accounts")).and_then(|c| c.as_array())
    {
        for a in accounts {
            let user = a.get("user").and_then(|x| x.as_str()).unwrap_or("");
            let pass = a.get("pass").and_then(|x| x.as_str()).unwrap_or("");
            if !user.is_empty() {
                config.accounts.insert(user.to_string(), pass.to_string());
            }
        }
    }
    config.allow_transparent = v.get("allowTransparent").and_then(|c| c.as_bool()).unwrap_or(false);
    config.user_level = v.get("userLevel").and_then(|c| c.as_u64()).unwrap_or(0) as u32;
    Ok(config)
}

/// 解析后的完整 dokodemo 设置。
/// `pub(crate)`：P3-2 对拍测试（tests_config_parity）跨模块消费，语义零变化。
#[derive(Debug)]
pub(crate) struct DokodemoInboundSettings {
    /// 预定义目标（TCP 和 UDP 各一份，网络类型不同）。address/port 均可缺省
    /// （Go `RewriteAddress`/`RewritePort` 独立可选）；仅 address 给出时 port=0，
    /// 由 serve 侧回填本地端口（Go dokodemo.go:86-100）。
    pub(crate) dest: Option<Destination>,
    /// 是否允许 TCP。
    pub(crate) allow_tcp: bool,
    /// 是否允许 UDP。
    pub(crate) allow_udp: bool,
    /// 是否显式允许 `unix` 网络（Go `network: "unix"`：`Process` 映射为 TCP 流）。
    pub(crate) allow_unix: bool,
    /// 是否跟随 iptables REDIRECT 原始目标（透明代理）。
    pub(crate) follow_redirect: bool,
    /// 端口映射：监听端口字符串 → "host:port"。
    pub(crate) port_map: HashMap<String, String>,
    /// 用户级别（Go `DokodemoDoor.Process`：`inbound.User.Level = config.UserLevel`
    /// → dispatcher `ForLevel(level)` 取会话策略）。0 = 默认档。
    pub(crate) user_level: u32,
}

/// JSON 数值 → 端口（`0..=65535`）。越界**报错**，不用 `as u16` 静默回绕
/// （`65537 as u16 == 1`、`70000 as u16 == 4464`，bd 16uis）。
fn json_port(v: Option<&serde_json::Value>, field: &str) -> std::io::Result<Option<u16>> {
    let Some(n) = v.and_then(serde_json::Value::as_u64) else {
        return Ok(None);
    };
    u16::try_from(n).map(Some).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{field}: {n} is not a valid port (0..=65535)"),
        )
    })
}

/// `network` / `allowedNetwork` 值 → 网络名列表。
/// 值语法对齐 Go `NetworkList.UnmarshalJSON`（infra/conf/common.go:91-109）：
/// 字符串数组或逗号分隔串两种形态，其余形态 → 空列表（Go 报 "unknown format"）。
fn parse_network_list(v: &serde_json::Value) -> Vec<String> {
    let norm = |s: &str| s.trim().to_ascii_lowercase();
    if let Some(s) = v.as_str() {
        return s.split(',').map(norm).filter(|x| !x.is_empty()).collect();
    }
    v.as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str()).map(norm).collect())
        .unwrap_or_default()
}

/// SS 入站是否应监听 UDP（两类缺省不同）：
/// - legacy `Server.Network()`（`proxy/shadowsocks/server.go:81-87`）：空列表兜底 `[TCP]`；
/// - SS-2022 全部形态（`NewServer`/`NewMultiServer`/`NewRelayServer`，各 40-45 行）： 空列表兜底
///   `[TCP, UDP]`（GH #525）。
///
/// 口径（`ss2022_default_udp` = 是否 SS-2022 面）：
/// - `network` **显式在场且不含 `udp`** → `false`（配置说只开 TCP 就不再收 UDP： 此前无条件 bind
///   UDP，`"network":"tcp"` 的配置在本仓仍开 UDP 口 = 半开放面，k873k G-7）；
/// - `network` **缺省（含空串/空数组）** → SS-2022 面 `true`（Go 默认 TCP+UDP，GH #525）、 legacy
///   面 `false`（Go 缺省兜底 `[TCP]`，bd p9gyj——旧实现"缺省双栈 bind"是
///   **独有偏差**；关掉后受影响配置需显式写 `"network":"tcp,udp"` （装配期 INFO 行会提示 `network
///   excludes udp`）；
/// - 非法 JSON → `Err`（装配期拒启）。
pub(crate) fn ss_udp_listen_allowed(
    data: &[u8],
    ss2022_default_udp: bool,
) -> std::io::Result<bool> {
    if data.is_empty() {
        return Ok(false);
    }
    let v: serde_json::Value = serde_json::from_slice(data)
        .map_err(|e| std::io::Error::other(format!("ss inbound settings JSON: {e}")))?;
    let Some(net) = v.get("network") else {
        return Ok(ss2022_default_udp);
    };
    // Go `NetworkList.Build()` + `len(networks)==0` 口径：空数组 = 未配置 → 走缺省
    // 网络面（显式空串在本仓按同一"空列表"语义收口）。
    let networks = parse_network_list(net);
    if networks.is_empty() {
        return Ok(ss2022_default_udp);
    }
    Ok(networks.iter().any(|n| n == "udp"))
}

/// 从 inbound entry.data（JSON）解析完整 dokodemo 设置。
/// JSON 格式：`{"address":"1.2.3.4","port":80,"network":"tcp,udp","followRedirect":true}`。
/// `userLevel` 可选（Go `UserLevel uint32`，缺省 0）。
/// `network` / `allowedNetwork` 可选（两者皆缺默认 `"tcp"`；`network` 优先，
/// 值支持逗号串与字符串数组）；`followRedirect` 可选（默认 `false`）；
/// `address`/`port` 可选（Go dokodemo.go:26-31：address→RewriteAddress、
/// port→RewritePort 独立生效；followRedirect 透明代理时目标取 SO_ORIGINAL_DST）。
/// `pub(crate)`：P3-2 对拍测试（tests_config_parity）跨模块消费，语义零变化。
pub(crate) fn parse_dokodemo_settings(data: &[u8]) -> std::io::Result<DokodemoInboundSettings> {
    let v: serde_json::Value = serde_json::from_slice(data)
        .map_err(|e| std::io::Error::other(format!("dokodemo inbound settings JSON: {e}")))?;
    let address = v.get("address").and_then(|x| x.as_str()).map(parse_address_str);
    let port = json_port(v.get("port"), "dokodemo inbound port")?;
    // 两键语义按 Go `infra/conf/dokodemo.go:23-25`：`network` 在场即**覆盖**
    // `allowedNetwork`（`if v.Network != nil { v.AllowedNetwork = v.Network }`，
    // 不是并集）；两者皆缺 → Go `NetworkList.Build()` 兜底 TCP。此前只读 `network`，
    // 写 `allowedNetwork:"udp"` 的配置静默退化成 TCP-only（服务端真断点）。
    let networks = v
        .get("network")
        .filter(|x| !x.is_null())
        .or_else(|| v.get("allowedNetwork").filter(|x| !x.is_null()))
        .map(parse_network_list)
        .unwrap_or_else(|| vec!["tcp".to_string()]);
    let allow_tcp = networks.iter().any(|n| n == "tcp");
    let allow_udp = networks.iter().any(|n| n == "udp");
    let allow_unix = networks.iter().any(|n| n == "unix");
    let follow_redirect = v.get("followRedirect").and_then(|x| x.as_bool()).unwrap_or(false);

    // portMap：监听端口 → "host:port"（Go infra/conf/dokodemo.go:17，值校验 L39-43
    // SplitHostPort——host 可空、port 可空但必须有冒号且 port 为数字）。
    let mut port_map = HashMap::new();
    if let Some(map) = v.get("portMap").and_then(|x| x.as_object()) {
        for (key, val) in map {
            let val_str = val.as_str().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "dokodemo: portMap value must be a string",
                )
            })?;
            let (_, port_str) = val_str.rsplit_once(':').ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("dokodemo: invalid portMap: {val_str} (missing port)"),
                )
            })?;
            if !port_str.is_empty() && port_str.parse::<u16>().is_err() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("dokodemo: invalid portMap: {val_str} (bad port)"),
                ));
            }
            port_map.insert(key.clone(), val_str.to_string());
        }
    }

    // userLevel（Go `infra/conf/dokodemo.go` `UserLevel uint32`）：非负整数，
    // 越界 = conf 错（Go JSON 解 uint32 超范围同样报错）。
    let user_level = match v.get("userLevel").filter(|x| !x.is_null()) {
        None => 0,
        Some(x) => {
            let raw = x.as_u64().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "dokodemo inbound userLevel must be a non-negative integer",
                )
            })?;
            u32::try_from(raw).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("dokodemo inbound userLevel {raw} exceeds u32"),
                )
            })?
        },
    };

    // address/port 独立可选：仅 address 时 port=0（serve 侧回填本地端口）。
    let dest = address.map(|address| {
        let port = port.unwrap_or(0);
        if allow_udp && !allow_tcp {
            Destination::new(address, Port::new(port), Network::UDP)
        } else {
            Destination::new(address, Port::new(port), Network::TCP)
        }
    });
    Ok(DokodemoInboundSettings {
        dest,
        allow_tcp,
        allow_udp,
        allow_unix,
        follow_redirect,
        port_map,
        user_level,
    })
}

/// 从 inbound entry.data（JSON）解析 vmess clients → TimedUserValidator。
///
/// 语义全部委托 [`xray_proxy_vmess::plugin::parse_inbound_validator`]（插件与
/// 生产主路唯一实现，严格类型检查 + `clients` 覆盖 `users` + `default.level`；
/// GH #551）。`pub(crate)`：P3-2 对拍测试（tests_config_parity）跨模块消费。
pub(crate) fn build_vmess_validator(
    data: &[u8],
) -> std::io::Result<std::sync::Arc<VmessTimedUserValidator>> {
    let v: serde_json::Value = serde_json::from_slice(data)
        .map_err(|e| std::io::Error::other(format!("vmess inbound settings JSON: {e}")))?;
    xray_proxy_vmess::plugin::parse_inbound_validator(&v).map_err(std::io::Error::other)
}
/// 从 inbound entry.data（JSON）解析 SS 客户端 → SsInbound。
///
/// JSON 格式：`{"method":"aes-128-gcm","password":"..."}`（单用户）或
/// `{"users":[{"method":"aes-128-gcm","password":"...","email":""}]}`。
/// `users`/`clients` 同义（Go shadowsocks.go:46-47 两个字段都收），users 优先。
pub(crate) fn parse_ss_inbound_config(data: &[u8]) -> std::io::Result<SsInboundMode> {
    let v: serde_json::Value = serde_json::from_slice(data)
        .map_err(|e| std::io::Error::other(format!("ss inbound settings JSON: {e}")))?;

    // SS-2022 检测：method 以 "2022-blake3-" 开头（大小写不敏感，同 Go 26.10.17
    // `GetCipherMethod` 的 ToLower 口径——否则大写 method 在此门就被拒，
    // 到不了运行期 `CipherKind2022::from_name` 的大小写不敏感闸）。
    let method = v.get("method").and_then(|x| x.as_str()).unwrap_or("aes-128-gcm");
    if method.get(..12).is_some_and(|p| p.eq_ignore_ascii_case("2022-blake3-")) {
        return parse_ss2022_inbound_config(method, &v);
    }

    // Legacy SS AEAD
    use xray_proto::xray::proxy::shadowsocks::Account as ProtoAccount;
    if let Some(clients) = v.get("users").or_else(|| v.get("clients")).and_then(|c| c.as_array()) {
        let mut users = Vec::new();
        for c in clients {
            let password = c.get("password").and_then(|x| x.as_str()).unwrap_or("");
            let email = c.get("email").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let c_method = c.get("method").and_then(|x| x.as_str()).unwrap_or("aes-128-gcm");
            // Go shadowsocks.go:57 `Level: uint32(user.Level)`——会话建立后经
            // dispatcher `ForLevel(level)` 取 policy（server.go:235）。
            let level = c.get("level").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
            let cipher = ss_cipher_from_str(c_method).ok_or_else(|| {
                std::io::Error::other(format!("unsupported ss cipher: {c_method}"))
            })?;
            let proto = ProtoAccount {
                password: password.to_string(),
                cipher_type: cipher.as_i32(),
                iv_check: false,
            };
            let account = SsConfigMemoryAccount::from_proto(&proto)
                .map_err(|e| std::io::Error::other(format!("ss account parse: {e}")))?;
            users.push(xray_proxy_ss::validator::MemoryUser::new(email, account).with_level(level));
        }
        if users.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "ss inbound: no users",
            ));
        }
        return Ok(SsInboundMode::Legacy(Arc::new(SsInbound::with_users(users))));
    }

    // Legacy 单用户
    let password = v.get("password").and_then(|x| x.as_str()).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "ss inbound: missing password")
    })?;
    let cipher = ss_cipher_from_str(method)
        .ok_or_else(|| std::io::Error::other(format!("unsupported ss cipher: {method}")))?;
    let proto = ProtoAccount {
        password: password.to_string(),
        cipher_type: cipher.as_i32(),
        iv_check: false,
    };
    let account = SsConfigMemoryAccount::from_proto(&proto)
        .map_err(|e| std::io::Error::other(format!("ss account parse: {e}")))?;
    // 单用户形态的顶层 `level`（Go shadowsocks.go:99 `Level: uint32(v.Level)`）与
    // 顶层 `email`（`Email: v.Email`，缺省空串，不再造合成名——GH #524）。
    let level = v.get("level").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
    let email = v.get("email").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let user = xray_proxy_ss::validator::MemoryUser::new(email, account).with_level(level);
    Ok(SsInboundMode::Legacy(Arc::new(SsInbound::with_users(vec![user]))))
}

/// SS-2022 入站配置解析。
///
/// 形态判定对齐 Go `buildShadowsocks2022`（infra/conf/shadowsocks.go:113-177）：
/// `destinations[]`（Rust 旧形）或 `users[]`/`clients[]` 首元素带 `address`
/// （Go 形 relay，:130）→ 中继；数组无 `address` → 多用户；无数组 → 单用户。
/// `users` 主键，`clients` 旧名回退（:46-47,54-56）。
fn parse_ss2022_inbound_config(
    method: &str,
    v: &serde_json::Value,
) -> std::io::Result<SsInboundMode> {
    use xray_proxy_ss::ss2022::{
        MultiUserInbound, RelayDestination, RelayInbound, Ss2022Inbound, Ss2022User,
        key::psk_from_base64,
    };

    let server_psk = v.get("password").and_then(|x| x.as_str()).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "ss2022 inbound: missing server PSK")
    })?;

    // 中继模式：destinations 数组
    if let Some(dests) = v.get("destinations").and_then(|d| d.as_array()) {
        let mut destinations = Vec::new();
        for d in dests {
            let key_b64 = d.get("password").and_then(|x| x.as_str()).unwrap_or("");
            let email = d.get("email").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let level = d.get("level").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
            let addr_str = d.get("server").and_then(|x| x.as_str()).unwrap_or("127.0.0.1");
            let port = json_port(d.get("server_port"), "ss2022 relay server_port")?.unwrap_or(0);
            let psk = psk_from_base64(key_b64)
                .map_err(|e| std::io::Error::other(format!("ss2022 relay PSK: {e}")))?;
            destinations.push(RelayDestination {
                key: psk,
                // Go 真值：conf 层 `net.ParseAddress` 对 IP 字面量产 `IPAddress`
                // （infra/conf/shadowsocks.go:176 + common/net/address.go:91-94）。
                address: parse_address_str(addr_str),
                port,
                email,
                level,
            });
        }
        if destinations.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "ss2022 relay: no destinations",
            ));
        }
        let relay = RelayInbound::new(method, server_psk, destinations)
            .map_err(|e| std::io::Error::other(format!("ss2022 relay: {e}")))?;
        return Ok(SsInboundMode::Ss2022Relay(Arc::new(relay)));
    }

    // users/clients 双读（Go shadowsocks.go:46-47,54-56）
    let users_arr = v.get("users").or_else(|| v.get("clients")).and_then(|c| c.as_array());

    // 中继模式（Go 形）：首元素带 address → 按 relay destination 解析
    // （Go shadowsocks.go:130 判定 + :162-175 构建；address/port 主键，
    // server/server_port 为 Rust 旧名回退，不作为判定依据）。
    if let Some(user_list) = users_arr {
        let go_relay =
            user_list.first().is_some_and(|u| u.get("address").and_then(|x| x.as_str()).is_some());
        if go_relay {
            let mut destinations = Vec::new();
            for u in user_list {
                let key_b64 = u.get("password").and_then(|x| x.as_str()).unwrap_or("");
                let email = u.get("email").and_then(|x| x.as_str()).unwrap_or("").to_string();
                let level = u.get("level").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
                let addr_str = u
                    .get("address")
                    .or_else(|| u.get("server"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("127.0.0.1");
                let port =
                    json_port(u.get("port").or_else(|| u.get("server_port")), "ss2022 relay port")?
                        .unwrap_or(0);
                let psk = psk_from_base64(key_b64)
                    .map_err(|e| std::io::Error::other(format!("ss2022 relay PSK: {e}")))?;
                destinations.push(RelayDestination {
                    key: psk,
                    address: parse_address_str(addr_str),
                    port,
                    email,
                    level,
                });
            }
            if destinations.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "ss2022 relay: no destinations",
                ));
            }
            let relay = RelayInbound::new(method, server_psk, destinations)
                .map_err(|e| std::io::Error::other(format!("ss2022 relay: {e}")))?;
            return Ok(SsInboundMode::Ss2022Relay(Arc::new(relay)));
        }

        // 多用户模式：数组无 address（Go shadowsocks.go:130 → MultiUserServerConfig）
        let mut users = Vec::new();
        for c in user_list {
            let psk_b64 = c.get("password").and_then(|x| x.as_str()).unwrap_or("");
            let email = c.get("email").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let level = c.get("level").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
            let psk = psk_from_base64(psk_b64)
                .map_err(|e| std::io::Error::other(format!("ss2022 user PSK: {e}")))?;
            users.push(Ss2022User { email, level, psk });
        }
        if users.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "ss2022 multi: no users",
            ));
        }
        let multi = MultiUserInbound::new(method, server_psk, users)
            .map_err(|e| std::io::Error::other(format!("ss2022 multi: {e}")))?;
        return Ok(SsInboundMode::Ss2022Multi(Arc::new(multi)));
    }

    // 单用户模式（顶层 `level` → 会话 policy，Go buildShadowsocks2022
    // `config.Level = int32(v.Level)` + inbound.go:145 ForLevel(user.Level)；
    // 顶层 `email` → `config.Email`，缺省空串——GH #524）。
    let level = v.get("level").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
    let email = v.get("email").and_then(|x| x.as_str()).unwrap_or("");
    let single = Ss2022Inbound::new(method, server_psk, email)
        .map_err(|e| std::io::Error::other(format!("ss2022 single: {e}")))?
        .with_level(level);
    Ok(SsInboundMode::Ss2022(Arc::new(single)))
}

/// SS cipher 字符串 → CipherType。
fn ss_cipher_from_str(s: &str) -> Option<SsCipherType> {
    SsCipherType::from_name(s)
}

/// 从 inbound entry.data（JSON）解析 hysteria inbound 配置。
///
/// 返回 (HysteriaConfig, HysteriaListenerFactory)。
/// JSON 格式：`{"version":2,"auth":"...","server_name":"..."}`。
///
/// `version` 字段对齐 Go `infra/conf/hysteria.go:39-48`：`version != 2` 直接报错
/// （Go 端 `errors.New("version != 2")`）——Rust 端静默忽略会接受 v1 配置但走 v2
/// 实现（连接握手/UDP 帧结构差异），互操作必坏。读取时强制 v2。
pub(crate) fn parse_hysteria_inbound_config(
    data: &[u8],
    bind_addr: std::net::SocketAddr,
    finalmask_json: Option<&serde_json::Value>,
) -> std::io::Result<(
    xray_proxy_hysteria::HysteriaConfig,
    Arc<dyn xray_transport_hysteria::hub::HysteriaListenerFactory>,
    Vec<xray_proxy_hysteria::HysteriaUser>,
)> {
    let v: serde_json::Value = serde_json::from_slice(data)
        .map_err(|e| std::io::Error::other(format!("hysteria inbound settings JSON: {e}")))?;
    // 强制 version == 2（Go 端 hysteria.go:46-48 行为镜像；缺省 = 2）
    if let Some(ver) = v.get("version").and_then(|x| x.as_i64()) {
        if ver != 2 {
            return Err(std::io::Error::other(format!(
                "hysteria version {ver} not supported (only version 2)"
            )));
        }
    }
    let auth = v.get("auth").and_then(|x| x.as_str()).unwrap_or("").to_string();
    // users[]（Go infra/conf/hysteria.go:33-43 HysteriaUserConfig{auth,level,email}；
    // `clients` 在 JSON 出现（含空数组）时整体覆盖 users——Go :52-54，与本仓 CLI
    // `extract_users_from_inbound` 同口径）。
    let users_src = match v.get("clients").and_then(|x| x.as_array()) {
        Some(_) => v.get("clients"),
        None => v.get("users"),
    };
    let mut users = Vec::new();
    if let Some(arr) = users_src.and_then(|x| x.as_array()) {
        for u in arr {
            let auth =
                u.get("auth").and_then(|x| x.as_str()).filter(|s| !s.is_empty()).ok_or_else(
                    || std::io::Error::other("hysteria users[] entry requires non-empty `auth`"),
                )?;
            users.push(xray_proxy_hysteria::HysteriaUser {
                email: u.get("email").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                auth: auth.to_string(),
                level: u.get("level").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
            });
        }
    }
    // bd ctiwx：单 auth（本仓既有扩展形态）与 users[]（Go 26.10.17 唯一形态）
    // **互斥**——两者同时出现属配置歧义，硬错不静默选一。
    if !auth.is_empty() && !users.is_empty() {
        return Err(std::io::Error::other(
            "hysteria: `auth` and `users[]` are mutually exclusive (Go hysteria2 server config \
             uses users[]; drop `auth` or use users[])",
        ));
    }
    let server_name =
        v.get("server_name").and_then(|x| x.as_str()).unwrap_or("hysteria").to_string();
    // 真实 quinn server adapter：自签证书（或配置 cert/key PEM），ALPN h3 由 listen() 设置
    xray_common::ensure_default_crypto_provider();
    let server_config = build_hysteria_tls_server_config(&v)?;
    // streamSettings.finalmask.quicParams → HysteriaConfig（brutal/CC/windows/keepAlive）
    let quic_params = xray_transport_hysteria::quic_params::parse_quic_params(finalmask_json)?
        .unwrap_or_else(xray_transport_hysteria::quic_params::default_hysteria_quic_params);
    // 构造 inbound HysteriaConfig：server_addr = bind_addr（监听点）；
    // server_name 在 v 缺省时用 hysteria 默认（= server_addr 的 host 段）。
    let mut config = xray_proxy_hysteria::HysteriaConfig::new(bind_addr.to_string(), auth);
    if !server_name.is_empty() && server_name != "hysteria" {
        config = config.with_server_name(server_name);
    }
    let config = config.with_quic_params(quic_params);
    // masquerade 嵌套对象（Go infra/conf transport_internet.go:498-549）：展开到
    // proto 扁平字段再 MasqType::from_config（Go hub.go:210-254 同构）
    let config = if v.get("masquerade").is_some() {
        let mut proto = xray_transport_hysteria::proto_config::Config::default();
        xray_transport_hysteria::proto_config::apply_masquerade_json(
            &mut proto,
            v.get("masquerade").unwrap_or(&serde_json::Value::Null),
        )?;
        config.with_masq(
            xray_transport_hysteria::hub::MasqType::from_config(&proto)
                .map_err(|e| std::io::Error::other(format!("hysteria masquerade: {e}")))?,
        )
    } else {
        config
    };
    // UDP 混淆 salamander/gecko：streamSettings.finalmask.udp[]（对应 Go UdpmaskManager，
    // settings.packetSize 切 Gecko 分片模式）
    let obfs = xray_transport_hysteria::salamander_socket::parse_udp_obfs(finalmask_json)?;
    let factory: Arc<dyn xray_transport_hysteria::hub::HysteriaListenerFactory> =
        Arc::new(QuinnListenerFactory::new(Arc::new(server_config)).with_obfs(obfs));
    Ok((config, factory, users))
}

/// 构造 hysteria QUIC server 用的 rustls `ServerConfig`。
///
/// JSON 可选 `cert`/`key`（PEM）；缺省时用自签证书（测试场景）。ALPN h3 由
/// [`QuinnListenerFactory::listen`] 设置，这里不重复。
fn build_hysteria_tls_server_config(
    v: &serde_json::Value,
) -> std::io::Result<rustls::ServerConfig> {
    use rustls::pki_types::PrivateKeyDer;
    let (cert_der, key_der) = if let (Some(cert_str), Some(key_str)) =
        (v.get("cert").and_then(|x| x.as_str()), v.get("key").and_then(|x| x.as_str()))
    {
        let mut cert_reader = std::io::BufReader::new(cert_str.as_bytes());
        #[allow(clippy::useless_conversion)] // 存量清零批次
        let cert_pem = rustls_pemfile::certs(&mut cert_reader)
            .into_iter()
            .next()
            .ok_or_else(|| std::io::Error::other("no cert in PEM"))?
            .map_err(|e| std::io::Error::other(format!("parse cert PEM: {e}")))?;
        let mut key_reader = std::io::BufReader::new(key_str.as_bytes());
        let key_pem = rustls_pemfile::private_key(&mut key_reader)
            .map_err(|e| std::io::Error::other(format!("parse key PEM: {e}")))?
            .ok_or_else(|| std::io::Error::other("no key in PEM"))?;
        (cert_pem, key_pem)
    } else {
        // ponytail: 无证书配置时用自签证书（仅测试场景，client 用 NoVerifier）
        let key_pair = rcgen::KeyPair::generate()
            .map_err(|e| std::io::Error::other(format!("rcgen keypair: {e}")))?;
        let params = rcgen::CertificateParams::new(vec!["localhost".into()])
            .map_err(|e| std::io::Error::other(format!("rcgen params: {e}")))?;
        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| std::io::Error::other(format!("rcgen self_signed: {e}")))?;
        (
            cert.der().clone(),
            PrivateKeyDer::try_from(key_pair.serialize_der())
                .map_err(|e| std::io::Error::other(format!("rcgen key der: {e}")))?,
        )
    };
    rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| std::io::Error::other(format!("rustls server config: {e}")))
}

/// 从 inbound entry.data（JSON）解析 anytls TLS acceptor + 认证密码。
///
/// JSON 格式：`{"cert":"...","key":"...","password":"..."}`（cert/key 为 PEM）。
/// password 缺省时不校验客户端认证帧。
///
/// 证书来源见 [`anytls_tls_settings`]：统一形态
/// `streamSettings.tlsSettings.certificates[]` 优先，anytls 历史形态
/// `settings.cert`/`settings.key` 为回退，两者皆无 ⇒ 自签（测试场景，启动期 WARN）。
/// 装配统一走 [`xray_tls::inbound_acceptor::build_inbound_acceptor`]——`echServerKeys`
/// 非空时它选 btls 后端（bd ozgh9），否则 rustls。
pub(crate) fn parse_anytls_tls_acceptor(
    data: &[u8],
    stream_settings_json: Option<&serde_json::Value>,
) -> std::io::Result<(Arc<xray_tls::inbound_acceptor::InboundTlsAcceptor>, Option<String>)> {
    let v: serde_json::Value = serde_json::from_slice(data)
        .map_err(|e| std::io::Error::other(format!("anytls inbound settings JSON: {e}")))?;
    let password =
        v.get("password").and_then(|x| x.as_str()).filter(|s| !s.is_empty()).map(String::from);
    let tls = anytls_tls_settings(&v, stream_settings_json)?;
    // rustls 0.23 无服务端 ECH（bd mdpl2）：ECH 只能落 btls，而选路层对 `security: none`
    // 返回 `Ok(None)`——不在这里拦就等于静默丢弃 ECH 配置。
    let ech_configured =
        tls.get("echServerKeys").and_then(|x| x.as_str()).is_some_and(|s| !s.is_empty());
    if ech_configured {
        let security = stream_settings_json
            .and_then(|s| s.get("security"))
            .and_then(|x| x.as_str())
            .unwrap_or_default();
        if !security.eq_ignore_ascii_case("tls") {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "anytls inbound: tlsSettings.echServerKeys requires streamSettings.security \
                     \"tls\", got {security:?}: only the btls TLS backend can register an ECH \
                     keyset, and serving rustls would leave ECH clients without a decrypted \
                     inner SNI"
                ),
            ));
        }
    }
    let acceptor = xray_tls::inbound_acceptor::build_inbound_acceptor("tls", Some(&tls))?
        .ok_or_else(|| {
            std::io::Error::other("anytls inbound: build_inbound_acceptor returned no acceptor")
        })?;
    Ok((Arc::new(acceptor), password))
}

/// 判定并归一化 anytls 的证书来源，产出交给统一装配入口的 `tlsSettings`。
///
/// 优先级（统一形态在前：同仓 vless/trojan/vmess 都从 `tlsSettings` 取证书，anytls 曾是
/// 唯一例外 ⇒ 用户按统一写法配置时证书被静默丢弃、起自签、客户端校验必失败）：
///
/// 1. `streamSettings.tlsSettings.certificates[]` 非空（内联 PEM 或 `certificateFile`）
/// 2. `streamSettings.tlsSettings` 自身的顶层 `cert`+`key`
/// 3. anytls 历史形态 `settings.cert`+`settings.key`（桥接为 tlsSettings 顶层 `cert`/`key`）
/// 4. 都没有 ⇒ 现生成自签证书（测试场景）
///
/// 1/2 与 3 同时配 ⇒ 统一形态生效、历史形态被忽略，按 WARN 点名（禁静默）；3 只配一侧 ⇒
/// 硬错（只写 cert 忘写 key 时若回退自签，客户端会永远验不过且无迹可循）。
///
/// 其余 `tlsSettings` 键（`alpn`/`minVersion`/`certificates[]` 多张 SNI/热重载）随后端原样生效。
fn anytls_tls_settings(
    settings: &serde_json::Value,
    stream_settings_json: Option<&serde_json::Value>,
) -> std::io::Result<serde_json::Value> {
    let mut tls = stream_settings_json
        .and_then(|s| s.get("tlsSettings"))
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let unified_has_cert =
        tls.get("certificates").and_then(|v| v.as_array()).is_some_and(|a| !a.is_empty())
            || tls.get("cert").is_some_and(|v| !v.is_null())
            || tls.get("key").is_some_and(|v| !v.is_null());
    let legacy_cert = settings.get("cert").and_then(|v| v.as_str()).filter(|s| !s.is_empty());
    let legacy_key = settings.get("key").and_then(|v| v.as_str()).filter(|s| !s.is_empty());
    if unified_has_cert {
        if legacy_cert.is_some() || legacy_key.is_some() {
            tracing::warn!(
                "anytls inbound: settings.cert / settings.key ignored — \
                 streamSettings.tlsSettings already supplies the certificate"
            );
        }
        return Ok(tls);
    }
    match (legacy_cert, legacy_key) {
        (Some(cert), Some(key)) => {
            tls["cert"] = cert.into();
            tls["key"] = key.into();
        },
        (Some(_), None) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "anytls inbound: settings.cert without settings.key (the legacy settings form \
                 needs both; alternatively configure streamSettings.tlsSettings.certificates[])",
            ));
        },
        (None, Some(_)) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "anytls inbound: settings.key without settings.cert (the legacy settings form \
                 needs both; alternatively configure streamSettings.tlsSettings.certificates[])",
            ));
        },
        (None, None) => {
            // ponytail: 无证书配置时自签（仅测试场景）；真实部署请配 tlsSettings.certificates[]
            let key_pair = rcgen::KeyPair::generate()
                .map_err(|e| std::io::Error::other(format!("rcgen keypair: {e}")))?;
            let params = rcgen::CertificateParams::new(vec!["localhost".into()])
                .map_err(|e| std::io::Error::other(format!("rcgen params: {e}")))?;
            let cert = params
                .self_signed(&key_pair)
                .map_err(|e| std::io::Error::other(format!("rcgen self_signed: {e}")))?;
            tracing::warn!(
                "anytls inbound: no certificate configured (settings.cert/key or \
                 streamSettings.tlsSettings.certificates[]) — serving a generated self-signed \
                 certificate; TLS clients will not verify it"
            );
            tls["cert"] = cert.pem().into();
            tls["key"] = key_pair.serialize_pem().into();
        },
    }
    Ok(tls)
}

/// 从 inbound entry.data + streamSettings 解析 naive 入站配置。
///
/// settings：`{"users":[{"name":"...","pass":"..."}]}`（sing-box naive 惯例，
/// interop_ci.py 同款）；TLS 必配（naive 本义是 HTTPS 前置代理）——证书缺失
/// 回退自签，ALPN 默认含 h2。
pub(crate) fn parse_naive_inbound_settings(
    data: &[u8],
    stream_json: Option<&serde_json::Value>,
) -> std::io::Result<(xray_transport_naive::NaiveInboundConfig, std::sync::Arc<rustls::ServerConfig>)>
{
    let auth = xray_transport_naive::NaiveInboundConfig::from_settings_json(data)?;
    let settings = xray_transport::dialer::StreamSettings::from_json(stream_json);
    let tls_config = xray_tls::server_config::build_server_config(
        &settings.security,
        settings.security_json.as_ref(),
    )?
    .ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("naive inbound requires tls security, got: {}", settings.security),
        )
    })?;
    Ok((auth, tls_config))
}

/// 从 inbound entry.data（JSON）解析 wireguard inbound 配置。
///
/// 复用 outbound 侧 [`parse_wireguard_config`] 的归一化（Go
/// infra/conf/wireguard.go inbound/outbound 共用 Build：base64/hex 密钥、
/// allowedIPs 缺省全路由、address 缺省 bogon 双栈、PSK/keepAlive/level/email，
/// bd ttni）；inbound 额外读 `port`（UDP 监听端口，缺省 51820）。
/// `pub(crate)`：P3-2 对拍测试（tests_config_parity）跨模块消费，语义零变化。
pub(crate) fn parse_wireguard_inbound_config(data: &[u8]) -> std::io::Result<(DeviceConfig, u16)> {
    let config = crate::outbound::parse_wireguard_config(data)
        .map_err(|e| std::io::Error::other(format!("wireguard inbound settings: {e}")))?;
    let v: serde_json::Value = serde_json::from_slice(data)
        .map_err(|e| std::io::Error::other(format!("wireguard inbound settings JSON: {e}")))?;
    let port = v.get("port").and_then(|x| x.as_u64()).unwrap_or(51820);
    let port = u16::try_from(port).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "wireguard inbound port out of u16 range",
        )
    })?;
    Ok((config, port))
}

/// 从 inbound entry.data（JSON）解析 dns inbound 配置。
///
/// JSON 格式：`{"servers":["8.8.8.8:53"]}` 或空对象。
/// 返回 (Handler, DnsOutbound)。`idle_timeout` 由装配层从 policy 注入（G14）。
pub(crate) fn parse_dns_inbound_config(
    data: &[u8],
    tag: &str,
    idle_timeout: std::time::Duration,
) -> std::io::Result<(DnsHandler, DnsOutbound)> {
    let v: serde_json::Value = serde_json::from_slice(data)
        .map_err(|e| std::io::Error::other(format!("dns inbound settings JSON: {e}")))?;
    let handler = DnsHandler::init(&DnsConfig::default(), idle_timeout);
    // 解析上游 DNS 服务器列表。单条失败必须 warn + 计数、全失败必须硬错拒启：
    // 静默丢弃会让用户配置的上游无声消失，全丢后回落 `new_system` 更是把查询切到
    // 明文系统解析（泄露 + 绕过用户配置的 DoH/DoT 意图）。空列表（未配置）仍按 Go
    // 语义走系统解析器。
    let mut servers: Vec<(std::net::IpAddr, u16)> = Vec::new();
    let mut dropped = 0usize;
    for entry in v.get("servers").and_then(|x| x.as_array()).into_iter().flatten() {
        match entry.as_str().and_then(parse_dns_upstream) {
            Some(addr) => servers.push(addr),
            None => {
                dropped += 1;
                tracing::warn!(
                    tag = %tag,
                    server = ?entry,
                    "dns inbound: invalid upstream server, skipped (expected \"ip:port\" or \"[ipv6]:port\")"
                );
            },
        }
    }
    if servers.is_empty() && dropped > 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "dns inbound {tag}: none of the {dropped} upstream server(s) is valid \
                 (expected \"ip:port\" or \"[ipv6]:port\")"
            ),
        ));
    }
    let outbound = if servers.is_empty() {
        DnsOutbound::new_system(tag)
            .map_err(|e| std::io::Error::other(format!("dns outbound init: {e}")))?
    } else {
        DnsOutbound::new_with_servers(tag, &servers)
            .map_err(|e| std::io::Error::other(format!("dns outbound init: {e}")))?
    };
    Ok((handler, outbound))
}

/// `"ip:port"` / `"[ipv6]:port"` → (IP, port)。
///
/// 按 Go `net.SplitHostPort` 的括号规则解析：旧的 `rsplit_once(':')` 会把
/// `[2001:db8::1]:53` 切成 `("[2001:db8:", "1]:53")` ⇒ **所有 IPv6 上游被丢弃**。
fn parse_dns_upstream(addr: &str) -> Option<(std::net::IpAddr, u16)> {
    let sa: std::net::SocketAddr = addr.parse().ok()?;
    Some((sa.ip(), sa.port()))
}

/// 从 inbound entry.data（JSON）解析 tuic inbound 配置。
///
/// JSON 格式：`{"uuid":"...","password":"...","serverName":"...",
/// "certificate":"<PEM>","certificateKey":"<PEM>",
/// "congestion_control":"cubic","brutal_up_bps":10485760}`（票 ieik⑥：证书键接线，
/// 缺省 rcgen 自签；票 7ykg：CC 配置面，对称 s8ti outbound）。
pub(crate) fn parse_tuic_inbound_config(
    data: &[u8],
    addr: &str,
    stream_settings_json: Option<&serde_json::Value>,
) -> std::io::Result<xray_proxy_tuic::TuicInboundHandler> {
    let s = parse_tuic_inbound_settings(data, addr)?;
    // QUIC 端点缓冲：streamSettings.sockopt 的 receiveBufferSize/sendBufferSize
    // （缺省 = QUIC 系端点默认 8MB 下限语义，bind_udp_endpoint）。
    let sockopt =
        xray_transport::dialer::StreamSettings::from_json(stream_settings_json).socket_options();
    let config = xray_proxy_tuic::TuicInboundConfig {
        listen: s.bind_addr,
        server_name: s.server_name,
        uuid: s.uuid,
        password: s.password,
        cert_der: s.cert_der,
        key_der: s.key_der,
        congestion_control: s.congestion_control,
        brutal_up_bps: s.brutal_up_bps,
        sockopt,
    };
    xray_proxy_tuic::TuicInboundHandler::new("", config)
        .map_err(|e| std::io::Error::other(format!("tuic inbound: {e}")))
}

/// tuic inbound 解析结果（对称 outbound `TuicOutboundSettings`，测试可断言）。
/// `pub(crate)`：P3-2 对拍测试（tests_config_parity）跨模块消费，语义零变化。
pub(crate) struct TuicInboundSettings {
    pub(crate) bind_addr: std::net::SocketAddr,
    pub(crate) server_name: String,
    pub(crate) uuid: uuid::Uuid,
    pub(crate) password: String,
    pub(crate) cert_der: Option<Vec<u8>>,
    pub(crate) key_der: Option<Vec<u8>>,
    /// None = 未配置（crate 层不预装，quinn 默认 CUBIC，零行为变化）。
    pub(crate) congestion_control: Option<xray_proxy_tuic::CongestionControl>,
    pub(crate) brutal_up_bps: u64,
}

/// `pub(crate)`：P3-2 对拍测试（tests_config_parity）跨模块消费，语义零变化。
pub(crate) fn parse_tuic_inbound_settings(
    data: &[u8],
    addr: &str,
) -> std::io::Result<TuicInboundSettings> {
    let v: serde_json::Value = serde_json::from_slice(data)
        .map_err(|e| std::io::Error::other(format!("tuic inbound settings JSON: {e}")))?;
    let uuid_str = v.get("uuid").and_then(|x| x.as_str()).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "tuic: missing uuid")
    })?;
    let uuid = uuid::Uuid::parse_str(uuid_str)
        .map_err(|e| std::io::Error::other(format!("tuic invalid uuid: {e}")))?;
    let password = v.get("password").and_then(|x| x.as_str()).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "tuic: missing password")
    })?;
    let server_name = v.get("serverName").and_then(|x| x.as_str()).unwrap_or("tuic").to_string();
    let bind_addr: std::net::SocketAddr = addr.parse().map_err(|e| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, format!("tuic parse addr: {e}"))
    })?;
    // 票 ieik⑥：certificate/certificateKey（PEM 内容）→ 真实证书；缺省 rcgen 自签
    let cert_der = match v.get("certificate").and_then(|x| x.as_str()) {
        Some(pem) => Some(tuic_pem_first_cert_der(pem)?),
        None => None,
    };
    let key_der = match v.get("certificateKey").and_then(|x| x.as_str()) {
        Some(pem) => Some(tuic_pem_key_der(pem)?),
        None => None,
    };
    // 票 7ykg：服务端 CC（对称 s8ti outbound 解析）。官方 tuic-server 缺省 "cubic"，
    // 白名单与带宽校验同 outbound。
    let congestion_name = v.get("congestion_control").and_then(|x| x.as_str()).unwrap_or("cubic");
    let congestion_control = xray_proxy_tuic::CongestionControl::from_name(congestion_name)
        .map(Some)
        .ok_or_else(|| std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "invalid tuic inbound congestion_control: {congestion_name} (valid: bbr, cubic, new_reno, hysteria_bbr, hysteria_brutal)"
            ),
        ))?;
    let brutal_up_bps = v.get("brutal_up_bps").and_then(|x| x.as_u64()).unwrap_or(0);
    if congestion_control == Some(xray_proxy_tuic::CongestionControl::HysteriaBrutal)
        && brutal_up_bps == 0
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "tuic inbound congestion_control=hysteria_brutal requires brutal_up_bps (> 0)",
        ));
    }
    Ok(TuicInboundSettings {
        bind_addr,
        server_name,
        uuid,
        password: password.to_string(),
        cert_der,
        key_der,
        congestion_control,
        brutal_up_bps,
    })
}

/// PEM 文本 → 首张证书 DER（tuic inbound certificate 键）。
fn tuic_pem_first_cert_der(pem: &str) -> std::io::Result<Vec<u8>> {
    let mut rd = std::io::BufReader::new(pem.as_bytes());
    let cert = rustls_pemfile::certs(&mut rd)
        .next()
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "tuic certificate: no cert in PEM")
        })?
        .map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("tuic certificate PEM: {e}"),
            )
        })?;
    Ok(cert.to_vec())
}

/// PEM 文本 → 私钥 DER（tuic inbound certificateKey 键；PKCS8/SEC1/RSA 皆可）。
fn tuic_pem_key_der(pem: &str) -> std::io::Result<Vec<u8>> {
    let mut rd = std::io::BufReader::new(pem.as_bytes());
    rustls_pemfile::private_key(&mut rd)
        .map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("tuic certificateKey PEM: {e}"),
            )
        })?
        .map(|k| k.secret_der().to_vec())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "tuic certificateKey: no key in PEM",
            )
        })
}

/// TUN 配置占位设备——满足 StackOptions.tun 存在性校验。
///
/// TunInboundHandler::new 校验 options.tun.is_some()，但 start() 内部
/// 直接 TunDevice::create 硬编码参数，不使用 options.tun 的设备。
/// 因此配置解析阶段只需提供占位。
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "windows"
))]
struct TunPlaceholder;

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "windows"
))]
impl Tun for TunPlaceholder {
    fn start(&self) -> xray_proxy_tun::Result<()> {
        Ok(())
    }

    fn close(&self) -> xray_proxy_tun::Result<()> {
        Ok(())
    }

    fn name(&self) -> xray_proxy_tun::Result<String> {
        Ok("placeholder".into())
    }

    fn index(&self) -> xray_proxy_tun::Result<i32> {
        Ok(0)
    }
}

/// 从 inbound entry.data（JSON）解析 TUN inbound 配置 → StackOptions。
///
/// JSON 字段与默认值对齐 Go `infra/conf/tun.go::TunConfig.Build`
/// （name/desc/guid/mtu/gateway/dns/userLevel/autoSystemRoutingTable/
/// autoOutboundsInterface + Rust 扩展 idleTimeout）；解析实现在
/// `xray_proxy_tun::config`（全平台可测）。
///
/// `pub(crate)`：P3-2 对拍测试（tests_config_parity）跨模块消费，语义零变化。
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "windows"
))]
pub(crate) fn parse_tun_inbound_config(data: &[u8]) -> std::io::Result<StackOptions> {
    let mut opts = StackOptions::parse_json(data)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{e}")))?;
    opts.tun = Some(Box::new(TunPlaceholder));
    Ok(opts)
}

/// 从 inbound entry.data（JSON）解析 blackhole inbound 响应配置。
///
/// JSON 格式：`{"response":{"type":"none"}}` / `{"response":{"type":"http"}}` /
/// `{"response":{"type":"custom","customResponseData":"<base64>"}}`。
/// 缺省时默认 None。
///
/// 与出站面同一份实现（[`xray_proxy_blackhole::response::response_config_from_json`]）：
/// 入站此前只有 `"http"` 一支且不做大小写归一 ⇒ `custom` 静默无回包、`"HTTP"`
/// 静默无回包（k873k G-5）。
///
/// # Errors
/// 坏 JSON / 未知 `response.type`（Go `infra/conf/blackhole.go:36-37` 拒启）→ `Err`
/// （旧实现 `unwrap_or_default()` 把写坏的配置静默降级成 `response.type = none`，
/// 用户以为配了 HTTP 403 回包，bd 16uis / k873k G-4）。
pub(crate) fn parse_blackhole_inbound_response(
    data: &[u8],
) -> std::io::Result<BlackholeResponseConfig> {
    if data.is_empty() {
        return Ok(BlackholeResponseConfig::None);
    }
    let v: serde_json::Value = serde_json::from_slice(data)
        .map_err(|e| std::io::Error::other(format!("blackhole inbound settings JSON: {e}")))?;
    xray_proxy_blackhole::response::response_config_from_json(v.get("response"))
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// 从 inbound entry.data（JSON）解析 freedom inbound 预定义目标地址。
///
/// JSON 格式：`{"address":"1.2.3.4","port":80}`（address+port 必填）。
/// 类似 dokodemo 的配置格式。
pub(crate) fn parse_freedom_inbound_dest(data: &[u8]) -> std::io::Result<Destination> {
    let v: serde_json::Value = serde_json::from_slice(data)
        .map_err(|e| std::io::Error::other(format!("freedom inbound settings JSON: {e}")))?;
    let address_str = v.get("address").and_then(|x| x.as_str()).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "freedom inbound: missing address")
    })?;
    let port = json_port(v.get("port"), "freedom inbound port")?.ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "freedom inbound: missing port")
    })?;
    let address = if let Ok(v4) = address_str.parse::<std::net::Ipv4Addr>() {
        Address::IPv4(v4)
    } else if let Ok(v6) = address_str.parse::<std::net::Ipv6Addr>() {
        Address::IPv6(v6)
    } else {
        Address::Domain(address_str.to_string())
    };
    Ok(Destination::new(address, Port::new(port), Network::TCP))
}
#[cfg(test)]
mod tests {
    // 测试面 L3 静态闸存量登记（bd a5r4j/lzzja）：本模块 52 处 tokio::spawn
    // （并发夹具 / 端到端 pump）+ 4 处 std Instant + 2 处 tokio Instant（测试
    // 计时与 deadline 夹具）——测试计时与并发编排不得改语义；tokio::test 自有
    // runtime，FxScope 化无生命周期收益 → 模块级 inner allow 登记（生产面
    // 已逐点收口，见文件头台账注释）。
    #![allow(
        clippy::disallowed_methods,
        reason = "测试面存量 52 处 tokio::spawn + 4 处 std Instant + 2 处 tokio Instant：测试计时/并发夹具不得改语义，tokio::test 自有 runtime 无 FxScope 生命周期收益"
    )]
    use std::net::Ipv4Addr;

    /// 测试范式 ctx（生产注入来自装配根；仅测试面可直接构造）。
    fn test_plugin_ctx(kind: &'static str) -> std::sync::Arc<xray_frame::PluginContext> {
        std::sync::Arc::new(xray_frame::PluginContext::for_plugin(kind))
    }

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use super::*;

    /// bd xahsj：建派发会话失败留痕限频口径——首条 + 每 1024 条；计数器挂在
    /// serve 循环侧、跨按包重建的 relay 共享（每 relay 自持计数器 = 每个都是「首条」）。
    #[test]
    fn udp_establish_failure_warns_throttle_to_first_and_every_1024th() {
        let failures = AtomicU64::new(0);
        let mut logged = Vec::new();
        for _ in 0..2048 {
            if udp_establish_failure_logged(&failures) {
                logged.push(failures.load(Ordering::Relaxed));
            }
        }
        assert_eq!(logged, vec![1, 1024, 2048]);
    }

    /// bd m1oa：inbound dispatch 失败必须留痕。`DispatchHandler::dispatch`
    /// 返回 `()`（错误不走返回通道），可观测面在
    /// [`crate::wiring::InboundDispatchHandler`] 的 `dispatch_link` Err 分支
    /// ——warn 一行带 inbound tag 与丢弃原因（Go 对照 worker.go:123-125
    /// `LogInfoInner(ctx, err, "connection ends")`：错误留痕、连接照常关闭）。
    /// 锁定该行为：dispatcher 无 ohm 的同步失败必产生含 tag 的 warn。
    #[test]
    fn dispatch_link_failure_warns_with_tag_and_reason() {
        // WarnCapture 模式取自 outbound.rs（原始来源 xray-tls）。
        #[derive(Clone, Default)]
        struct WarnCapture(Arc<parking_lot::Mutex<Vec<String>>>);
        impl tracing::Subscriber for WarnCapture {
            fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
                meta.level() <= &tracing::Level::WARN
            }

            fn new_span(&self, _attrs: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }

            fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

            fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {
            }

            fn event(&self, event: &tracing::Event<'_>) {
                struct Fmt(String);
                impl tracing::field::Visit for Fmt {
                    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                        self.0.push_str(&format!("{}={value} ", field.name()));
                    }

                    fn record_debug(
                        &mut self,
                        field: &tracing::field::Field,
                        value: &dyn std::fmt::Debug,
                    ) {
                        self.0.push_str(&format!("{}={value:?} ", field.name()));
                    }
                }
                let mut v = Fmt(String::new());
                event.record(&mut v);
                self.0.lock().push(v.0);
            }

            fn enter(&self, _span: &tracing::span::Id) {}

            fn exit(&self, _span: &tracing::span::Id) {}
        }

        let handler = Arc::new(crate::wiring::InboundDispatchHandler::new(
            Arc::new(xray_app_dispatcher::default::DefaultDispatcher::new()),
            xray_app_dispatcher::default::SniffingRequest::default(),
            "ss-in",
        ));
        let capture = WarnCapture::default();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        tracing::subscriber::with_default(capture.clone(), || {
            rt.block_on(async {
                let dest = Destination::new(
                    Address::Domain("example.com".into()),
                    Port::new(443),
                    Network::TCP,
                );
                let (up_r, up_w) = xray_buf::pipe::new();
                let link = Link::new(Box::new(up_r), Box::new(up_w));
                handler.dispatch(&dest, link).await;
            });
        });
        let warns = capture.0.lock();
        assert!(
            warns.iter().any(|w| w.contains("dispatch_link failed") && w.contains("ss-in")),
            "dispatch failure must warn with inbound tag + reason, got: {warns:?}"
        );
    }

    /// bd g3dat：SS legacy 用户 `level` 必须进会话 access（Go
    /// `sessionPolicy = ForLevel(request.User.Level)`，server.go:235），
    /// dispatcher 据此取 per-level policy（buffer 上限 + connIdle）。
    /// 变异 = `ss_dispatch` 回退到无 access 的 `dispatch`（level 恒 0）→ 断言失败。
    #[tokio::test]
    async fn ss_legacy_pipeline_passes_user_level_to_dispatch() {
        #[derive(Debug)]
        struct AccessCapture(Arc<parking_lot::Mutex<Vec<xray_app_dispatcher::AccessContext>>>);
        impl DispatchHandler for AccessCapture {
            fn tag(&self) -> &str {
                "ss-level-probe"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                _link: Link,
            ) -> xray_app_dispatcher::default::PinFuture<()> {
                Box::pin(async move {})
            }

            fn dispatch_with_access(
                &self,
                _dest: &Destination,
                _link: Link,
                access: xray_app_dispatcher::AccessContext,
            ) -> xray_app_dispatcher::default::PinFuture<()> {
                self.0.lock().push(access);
                Box::pin(async move {})
            }
        }

        let account =
            SsConfigMemoryAccount::from_proto(&xray_proto::xray::proxy::shadowsocks::Account {
                password: "ss-level-pw".to_string(),
                cipher_type: SsCipherType::Aes128Gcm.as_i32(),
                iv_check: false,
            })
            .expect("ss account");

        let ib = Arc::new(SsInbound::with_users(vec![
            xray_proxy_ss::validator::MemoryUser::new("lv@ss.test", account.clone()).with_level(6),
        ]));
        let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let handler: Arc<dyn DispatchHandler> = Arc::new(AccessCapture(Arc::clone(&seen)));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        xray_common::testing::spawn("ss-level-pipeline", async move {
            let (conn, _) = listener.accept().await.unwrap();
            ss_legacy_pipeline(ib, handler, conn, xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT)
                .await;
        });

        let client =
            xray_proxy_ss::client::Client::new(account, "127.0.0.1".to_string(), addr.port());
        let _stream = client
            .dial_target_for_proxy(&Address::Domain("level.test".into()), 443)
            .await
            .expect("ss client handshake");

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            {
                // 内层块：MutexGuard 不得跨 await（clippy await_holding_lock）
                let snapshot = seen.lock();
                if !snapshot.is_empty() || std::time::Instant::now() > deadline {
                    assert_eq!(snapshot.len(), 1, "dispatch 必须恰好投递一次 access");
                    assert_eq!(snapshot[0].level, 6, "用户 level 必须进会话 policy 层级");
                    assert_eq!(snapshot[0].email, "lv@ss.test");
                    assert!(
                        snapshot[0].user_cancel.as_ref().is_some_and(|t| !t.is_cancelled()),
                        "认证用户 access 必须携带在途取消令牌"
                    );
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    /// bd 6eirh：ss 入站读腿按 SsStreamConn 报告的 chunk 读窗建读器——一个
    /// 16KiB chunk 一批交付；缺省 8KiB 会把同一 chunk 劈两批。
    /// 负向对照：`ss_dispatch` 改回 `new_reader(r)` → 第一条断言必红（8192）。
    #[tokio::test]
    async fn ss_dispatch_reads_first_batch_with_chunk_window() {
        #[derive(Debug)]
        struct FirstBatch(tokio::sync::mpsc::UnboundedSender<usize>);
        impl DispatchHandler for FirstBatch {
            fn tag(&self) -> &str {
                "ss-first-batch"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                mut link: Link,
            ) -> xray_app_dispatcher::default::PinFuture<()> {
                let tx = self.0.clone();
                Box::pin(async move {
                    let mb = link.reader.read_multi_buffer().await.expect("读首批");
                    let _ = tx.send(mb.len());
                })
            }
        }

        let account =
            SsConfigMemoryAccount::from_proto(&xray_proto::xray::proxy::shadowsocks::Account {
                password: "ss-readwin-pw".to_string(),
                cipher_type: SsCipherType::Aes128Gcm.as_i32(),
                iv_check: false,
            })
            .expect("ss account");
        let ib = Arc::new(SsInbound::with_users(vec![xray_proxy_ss::validator::MemoryUser::new(
            "rw@ss.test",
            account.clone(),
        )]));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let handler: Arc<dyn DispatchHandler> = Arc::new(FirstBatch(tx));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        xray_common::testing::spawn("ss-readwin-pipeline", async move {
            let (conn, _) = listener.accept().await.unwrap();
            ss_legacy_pipeline(ib, handler, conn, xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT)
                .await;
        });

        let client =
            xray_proxy_ss::client::Client::new(account, "127.0.0.1".to_string(), addr.port());
        let mut stream = client
            .dial_target_for_proxy(&Address::Domain("readwin.test".into()), 443)
            .await
            .expect("ss client handshake");
        stream.write_chunk(&vec![0x5Au8; 16 * 1024]).await.expect("write chunk");
        stream.flush().await.expect("flush");

        let first = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
            .await
            .expect("ss dispatch must read first batch")
            .expect("handler must report first batch");
        assert_eq!(
            first,
            16 * 1024,
            "64KiB 读窗下一个 16KiB SS chunk 必须一批交付（缺接线则 8KiB 劈批）"
        );
    }

    /// GH #524：SS legacy UDP relay 会话 identity = 首包认证用户的 email/level
    /// （Go `inbound.User = request.User`，server.go handleUDPPayload；
    /// `EnsureLink` 里 `ForLevel(User.Level)` + AccessMessage.Email）。
    /// 变异 = 会话 AccessContext 回退到只有 from/inbound_name → 断言失败。
    #[tokio::test]
    async fn ss_udp_relay_passes_user_identity_to_dispatch() {
        #[derive(Debug)]
        struct AccessCapture(Arc<parking_lot::Mutex<Vec<xray_app_dispatcher::AccessContext>>>);
        impl DispatchHandler for AccessCapture {
            fn tag(&self) -> &str {
                "ss-udp-identity-probe"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                _link: Link,
            ) -> xray_app_dispatcher::default::PinFuture<()> {
                Box::pin(async move {})
            }

            fn dispatch_with_access(
                &self,
                _dest: &Destination,
                _link: Link,
                access: xray_app_dispatcher::AccessContext,
            ) -> xray_app_dispatcher::default::PinFuture<()> {
                self.0.lock().push(access);
                Box::pin(async move {})
            }
        }

        let account =
            SsConfigMemoryAccount::from_proto(&xray_proto::xray::proxy::shadowsocks::Account {
                password: "udp-identity-pw".to_string(),
                cipher_type: SsCipherType::Aes128Gcm.as_i32(),
                iv_check: false,
            })
            .expect("ss account");
        let ib = Arc::new(SsInbound::with_users(vec![
            xray_proxy_ss::validator::MemoryUser::new("udp@ss.test", account.clone()).with_level(4),
        ]));

        let server_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let handler: Arc<dyn DispatchHandler> = Arc::new(AccessCapture(Arc::clone(&seen)));
        tokio::spawn(serve_ss_udp(
            Arc::new(server_sock),
            ib,
            handler,
            test_plugin_ctx("shadowsocks"),
        ));

        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(server_addr).await.unwrap();
        let frame = xray_proxy_ss::protocol::encode_udp_packet(
            &account,
            &Address::Domain("udp-echo.test".into()),
            53,
            b"udp-identity-payload",
        )
        .expect("encode udp packet");
        client.send(&frame).await.unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            {
                // 内层块：MutexGuard 不得跨 await（clippy await_holding_lock）
                let snapshot = seen.lock();
                if !snapshot.is_empty() || std::time::Instant::now() > deadline {
                    assert_eq!(snapshot.len(), 1, "dispatch 必须恰好投递一次 access");
                    assert_eq!(snapshot[0].email, "udp@ss.test", "UDP 会话 identity.email");
                    assert_eq!(snapshot[0].level, 4, "UDP 会话 identity.level");
                    assert_eq!(snapshot[0].inbound_name, "shadowsocks");
                    assert!(
                        snapshot[0].user_cancel.as_ref().is_some_and(|t| !t.is_cancelled()),
                        "UDP 会话 access 必须携带在途取消令牌"
                    );
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    /// GH #524：SS-2022 多用户 UDP 会话 identity = EIH 命中用户的 email/level
    /// （Go MultiService `sessionItem.User = user`）。变异 = identity 回退
    /// single/默认 → 断言失败。
    #[tokio::test]
    async fn ss2022_udp_relay_passes_matched_user_identity() {
        use xray_proxy_ss::ss2022::{
            key::{CipherKind2022, psk_identity},
            packet::ClientUdpSession2022,
        };

        #[derive(Debug)]
        struct AccessCapture(Arc<parking_lot::Mutex<Vec<xray_app_dispatcher::AccessContext>>>);
        impl DispatchHandler for AccessCapture {
            fn tag(&self) -> &str {
                "ss2022-udp-identity-probe"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                _link: Link,
            ) -> xray_app_dispatcher::default::PinFuture<()> {
                Box::pin(async move {})
            }

            fn dispatch_with_access(
                &self,
                _dest: &Destination,
                _link: Link,
                access: xray_app_dispatcher::AccessContext,
            ) -> xray_app_dispatcher::default::PinFuture<()> {
                self.0.lock().push(access);
                Box::pin(async move {})
            }
        }

        let ipsk: Vec<u8> = (0..32u8).collect();
        let upsk: Vec<u8> = (32..64u8).collect();
        let cancel = xray_frame::CancelHandle::new();
        let users =
            vec![(psk_identity(&upsk), upsk.clone(), String::from("hit@ss"), 3u32, cancel.token())];

        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = sock.local_addr().unwrap();
        let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let handler: Arc<dyn DispatchHandler> = Arc::new(AccessCapture(Arc::clone(&seen)));
        tokio::spawn(serve_ss2022_udp(
            Arc::new(sock),
            CipherKind2022::Aes256Gcm,
            ipsk.clone(),
            users,
            (String::from("not-this"), 0),
            handler,
            test_plugin_ctx("shadowsocks"),
        ));

        let client_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_sock.connect(server_addr).await.unwrap();
        let client =
            ClientUdpSession2022::new(CipherKind2022::Aes256Gcm, vec![ipsk, upsk]).unwrap();
        let frame = client
            .encode(&Address::Domain("e.test".into()), 443, b"hit-payload")
            .expect("client encode");
        client_sock.send(&frame).await.unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            {
                let snapshot = seen.lock();
                if !snapshot.is_empty() || std::time::Instant::now() > deadline {
                    assert_eq!(snapshot.len(), 1, "dispatch 必须恰好投递一次 access");
                    assert_eq!(snapshot[0].email, "hit@ss", "命中用户的 email 必须进会话 identity");
                    assert_eq!(snapshot[0].level, 3, "命中用户的 level 必须进会话 identity");
                    assert!(
                        snapshot[0].user_cancel.as_ref().is_some_and(|t| !t.is_cancelled()),
                        "SS-2022 UDP 会话 access 必须携带命中用户的取消令牌"
                    );
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    /// GH #525/#524：SS-2022 中继 UDP 会话 identity = 命中 destination 的
    /// email/level（Go `sessionItem.User = {Email, Level}`，inbound_relay.go:249-252）。
    #[tokio::test]
    async fn ss2022_relay_udp_passes_destination_identity_to_dispatch() {
        use base64::Engine as _;
        use xray_proxy_ss::ss2022::{
            RelayDestination, RelayInbound, key::CipherKind2022, packet::ClientUdpSession2022,
        };

        #[derive(Debug)]
        struct AccessCapture(Arc<parking_lot::Mutex<Vec<xray_app_dispatcher::AccessContext>>>);
        impl DispatchHandler for AccessCapture {
            fn tag(&self) -> &str {
                "relay-udp-identity-probe"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                _link: Link,
            ) -> xray_app_dispatcher::default::PinFuture<()> {
                Box::pin(async move {})
            }

            fn dispatch_with_access(
                &self,
                _dest: &Destination,
                _link: Link,
                access: xray_app_dispatcher::AccessContext,
            ) -> xray_app_dispatcher::default::PinFuture<()> {
                self.0.lock().push(access);
                Box::pin(async move {})
            }
        }

        let kind = CipherKind2022::Aes128Gcm;
        let relay_psk = [0x11u8; 16];
        let dest_psk = [0x22u8; 16];
        let b64 = |p: &[u8]| base64::engine::general_purpose::STANDARD.encode(p);
        let relay = RelayInbound::new(
            "2022-blake3-aes-128-gcm",
            &b64(&relay_psk),
            vec![RelayDestination {
                key: dest_psk.to_vec(),
                address: Address::IPv4(std::net::Ipv4Addr::LOCALHOST),
                port: 8388,
                email: "dest@relay".into(),
                level: 7,
            }],
        )
        .expect("relay inbound");

        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = sock.local_addr().unwrap();
        let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let handler: Arc<dyn DispatchHandler> = Arc::new(AccessCapture(Arc::clone(&seen)));
        tokio::spawn(serve_ss2022_relay_udp(
            Arc::new(sock),
            Arc::new(relay),
            handler,
            test_plugin_ctx("shadowsocks"),
        ));

        let client_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_sock.connect(server_addr).await.unwrap();
        let client =
            ClientUdpSession2022::new(kind, vec![relay_psk.to_vec(), dest_psk.to_vec()]).unwrap();
        let frame = client
            .encode(&Address::Domain("e.test".into()), 443, b"relay-identity")
            .expect("client encode");
        client_sock.send(&frame).await.unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            {
                let snapshot = seen.lock();
                if !snapshot.is_empty() || std::time::Instant::now() > deadline {
                    assert_eq!(snapshot.len(), 1, "dispatch 必须恰好投递一次 access");
                    assert_eq!(
                        snapshot[0].email, "dest@relay",
                        "命中 destination 的 email 必须进会话 identity"
                    );
                    assert_eq!(
                        snapshot[0].level, 7,
                        "命中 destination 的 level 必须进会话 identity"
                    );
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    /// bd b8i 对称面：不支持平台（Windows/macOS 等）tun inbound →
    /// `spawn_one_inbound` 返回 Unsupported 硬错误（对齐 Go 不支持平台
    /// NewTun 失败 → inbound 创建失败的 fail-fast 语义）。
    /// 支持平台分支见 outbound.rs `register_tun_outbound`（Linux 侧对称）。
    // Windows 已支持（bd cv3w）：仅 macOS/iOS/其它平台走 Unsupported fail-fast。
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "windows"
    )))]
    #[tokio::test]
    async fn tun_inbound_rejected_on_unsupported_platform() {
        let ib = BuiltInbound {
            entry: xray_conf::BuiltEntry { kind: "tun".to_string(), data: b"{}".to_vec() },
            tag: "tun-in".to_string(),
            ports: Vec::new(),
            listen: None,
            stream_settings_json: None,
            sniffing_json: None,
        };
        let err = spawn_one_inbound(
            &ib,
            Arc::new(SimpleOhm::new()),
            None,
            CancellationToken::new(),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported, "got: {err}");
    }

    /// bd vodx（Windows 断言面）：unix 路径 listen → `spawn_one_inbound`
    /// 显式 Unsupported，不静默走 TCP bind（行为对齐 Go 端 UDS inbound 为
    /// unix 平台能力；此平台不支持须 fail-fast）。
    /// unix 平台分支见下方 `unix_socket_socks_inbound_e2e`。
    #[cfg(windows)]
    #[tokio::test]
    async fn unix_listen_path_rejected_on_windows() {
        let ib = BuiltInbound {
            entry: xray_conf::BuiltEntry { kind: "socks".to_string(), data: b"{}".to_vec() },
            tag: "uds-win".to_string(),
            ports: Vec::new(),
            listen: Some("/tmp/xray-uds-win.sock".to_string()),
            stream_settings_json: None,
            sniffing_json: None,
        };
        let err = spawn_one_inbound(
            &ib,
            Arc::new(SimpleOhm::new()),
            None,
            CancellationToken::new(),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported, "got: {err}");
    }

    /// bd vodx（unix 端到端）：socks inbound 经 `spawn_one_inbound` 的 unix
    /// 路径分派 → `listen_unix_system` UDS listener → [`serve_mixed_conn`]
    /// 复合栈（bd q2crg 起，与 TCP 面同源）→ freedom → TCP echo。证明 UDS
    /// 接线被主分派入口真实调用。
    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_socks_inbound_e2e() {
        // 1. echo server（TCP 目标）
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        // 2. dispatcher：freedom outbound → SimpleOhm default
        let ohm = Arc::new(SimpleOhm::new());
        let bridge = Arc::new(xray_app_dispatcher::default::DialBridge::new(
            "freedom",
            make_freedom_dial_fn(),
        )) as Arc<dyn xray_app_dispatcher::DispatchHandler>;
        ohm.set_default(bridge);

        // 3. UDS inbound（走 spawn_one_inbound 的 unix 路径分派）
        let sock_path =
            std::env::temp_dir().join(format!("xray-uds-e2e-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);
        let ib = BuiltInbound {
            entry: xray_conf::BuiltEntry { kind: "socks".to_string(), data: b"{}".to_vec() },
            tag: "uds-e2e".to_string(),
            ports: Vec::new(),
            listen: Some(sock_path.to_string_lossy().into_owned()),
            stream_settings_json: None,
            sniffing_json: None,
        };
        let mut handles =
            spawn_one_inbound(&ib, Arc::clone(&ohm), None, CancellationToken::new(), None)
                .await
                .expect("uds socks inbound should spawn");
        assert_eq!(handles.len(), 1, "uds socks inbound should spawn exactly one serve task");
        let handle = handles.remove(0);

        // 4. UDS client：握手 → CONNECT echo → 回读
        let mut client = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00], "server should select no-auth");

        let ipv4_bytes = match echo_addr.ip() {
            std::net::IpAddr::V4(v4) => v4.octets(),
            _ => unreachable!(),
        };
        let mut req = vec![0x05, 0x01, 0x00, ATYP_IPV4];
        req.extend_from_slice(&ipv4_bytes);
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();

        let mut connect_resp = [0u8; 10];
        client.read_exact(&mut connect_resp).await.unwrap();
        assert_eq!(connect_resp[1], 0x00, "CONNECT should succeed");

        let payload = b"hello uds socks!";
        client.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, payload, "should receive echo through uds proxy");

        handle.abort();
        let _ = std::fs::remove_file(&sock_path);
    }

    /// GH #586：dokodemo 的 Unix 流连接必须按 Go `Process` 语义映射为 TCP 分发，
    /// 并携带与 TCP 路径同源的 AccessContext（userLevel / inbound_name / from）。
    #[cfg(unix)]
    #[derive(Debug)]
    struct DokodemoUdsCapture {
        dest: parking_lot::Mutex<Option<Destination>>,
        access: parking_lot::Mutex<Option<xray_app_dispatcher::AccessContext>>,
    }

    #[cfg(unix)]
    impl xray_app_dispatcher::DispatchHandler for DokodemoUdsCapture {
        fn tag(&self) -> &str {
            "dokodemo-uds-capture"
        }

        fn dispatch(
            &self,
            _dest: &Destination,
            _link: Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            Box::pin(std::future::ready(()))
        }

        fn dispatch_with_access(
            &self,
            dest: &Destination,
            link: Link,
            access: xray_app_dispatcher::AccessContext,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            *self.dest.lock() = Some(dest.clone());
            *self.access.lock() = Some(access);
            Box::pin(async move {
                let Link { mut writer, mut reader } = link;
                let mut mb = xray_buf::multi::MultiBuffer::new();
                mb.merge_bytes(b"ok");
                let _ = writer.write_multi_buffer(mb).await;
                // bd lqvkk：link.writer 可能是入站响应写端 AggWriter（socks/
                // mixed/dokodemo into_link_io wrap，32KiB 攒批）——"ok" 进积压
                // 不推，bench read_exact 挂死（dokodemo_tcp_* 实锤）。推净。
                let _ = writer.flush_pending().await;
                // drain 入站：socket 带未读数据关闭会触发 RST
                loop {
                    match reader.read_multi_buffer().await {
                        Ok(mb) if mb.is_empty() => break,
                        Ok(_) => continue,
                        Err(_) => break,
                    }
                }
            })
        }
    }

    #[cfg(unix)]
    async fn dokodemo_uds_roundtrip(case: &str, settings: serde_json::Value) {
        let ohm = Arc::new(SimpleOhm::new());
        let capture = Arc::new(DokodemoUdsCapture {
            dest: parking_lot::Mutex::new(None),
            access: parking_lot::Mutex::new(None),
        });
        ohm.set_default(Arc::clone(&capture) as Arc<dyn DispatchHandler>);
        let sock_path = std::env::temp_dir()
            .join(format!("xray-uds-dokodemo-{case}-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);
        let ib = BuiltInbound {
            entry: xray_conf::BuiltEntry {
                kind: "dokodemo-door".to_string(),
                data: serde_json::to_vec(&settings).unwrap(),
            },
            tag: "uds-dokodemo".to_string(),
            ports: Vec::new(),
            listen: Some(sock_path.to_string_lossy().into_owned()),
            stream_settings_json: None,
            sniffing_json: None,
        };
        let mut handles = spawn_one_inbound(&ib, ohm, None, CancellationToken::new(), None)
            .await
            .expect("uds dokodemo inbound should spawn");
        assert_eq!(handles.len(), 1, "uds dokodemo must spawn one serve task");
        let handle = handles.remove(0);

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut client = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
            client.write_all(b"ping").await.unwrap();
            let mut buf = [0u8; 2];
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ok");
        })
        .await
        .expect("uds dokodemo roundtrip timed out");

        let dest = capture.dest.lock().clone().expect("dest captured");
        assert_eq!(dest.port().value(), 8443);
        assert!(dest.is_tcp(), "Unix 流必须映射为 TCP 分发（Go Network_UNIX→TCP）");
        assert_eq!(dest.address(), &Address::IPv4(Ipv4Addr::new(10, 0, 0, 5)));
        let access = capture.access.lock().clone().expect("access captured");
        assert_eq!(access.inbound_name, "dokodemo-door");
        assert_eq!(access.level, 3, "userLevel 必须随 access 下传");
        assert_eq!(access.from, "0.0.0.0:0", "UDS 源地址对齐 Go UnixConnWrapper");

        handle.abort();
        let _ = std::fs::remove_file(&sock_path);
    }

    /// GH #586 回归 1：TCP 放行的 dokodemo 在 unix listen 路径接受 Unix 流并 TCP 分发。
    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_dokodemo_tcp_network_dispatches_as_tcp() {
        dokodemo_uds_roundtrip(
            "tcp",
            serde_json::json!({
                "address": "10.0.0.5", "port": 8443, "network": "tcp", "userLevel": 3
            }),
        )
        .await;
    }

    /// GH #586：显式 `network: "unix"` 同义（Go `Process` 将 UNIX 映射为 TCP）。
    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_dokodemo_unix_network_dispatches_as_tcp() {
        dokodemo_uds_roundtrip(
            "unix",
            serde_json::json!({
                "address": "10.0.0.5", "port": 8443, "network": "unix", "userLevel": 3
            }),
        )
        .await;
    }

    /// GH #586 回归 3：UDP-only dokodemo 不创建 Unix listener（bind 前显式失败，
    /// 不留 socket 文件）。
    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_dokodemo_udp_only_is_rejected_without_socket() {
        let sock_path =
            std::env::temp_dir().join(format!("xray-uds-dokodemo-udp-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);
        let ib = BuiltInbound {
            entry: xray_conf::BuiltEntry {
                kind: "dokodemo-door".to_string(),
                data: serde_json::to_vec(&serde_json::json!({
                    "address": "1.2.3.4", "port": 53, "network": "udp"
                }))
                .unwrap(),
            },
            tag: "uds-dokodemo-udp".to_string(),
            ports: Vec::new(),
            listen: Some(sock_path.to_string_lossy().into_owned()),
            stream_settings_json: None,
            sniffing_json: None,
        };
        let err = spawn_one_inbound(&ib, freedom_ohm(), None, CancellationToken::new(), None)
            .await
            .expect_err("UDP-only dokodemo must not create a unix listener");
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported, "got: {err}");
        assert!(err.to_string().contains("dokodemo network excludes"), "got: {err}");
        assert!(!sock_path.exists(), "fail-fast 不得留下 socket 文件");
    }

    /// GH #586 回归 4：RemoveInbound 关闭 Unix listener 并终止已接受的会话。
    #[cfg(unix)]
    #[tokio::test]
    async fn remove_inbound_closes_dokodemo_unix_listener_and_session() {
        let ohm = Arc::new(SimpleOhm::new());
        let capture = Arc::new(DokodemoUdsCapture {
            dest: parking_lot::Mutex::new(None),
            access: parking_lot::Mutex::new(None),
        });
        ohm.set_default(Arc::clone(&capture) as Arc<dyn DispatchHandler>);
        let rt = InboundRuntime::new(
            ohm,
            None,
            CancellationToken::new(),
            Arc::new(xray_frame::ArmScopeRegistry::new()),
        );
        let sock_path =
            std::env::temp_dir().join(format!("xray-uds-dokodemo-rm-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);
        let ib = BuiltInbound {
            entry: xray_conf::BuiltEntry {
                kind: "dokodemo-door".to_string(),
                data: serde_json::to_vec(&serde_json::json!({
                    "address": "10.0.0.5", "port": 8443, "network": "tcp"
                }))
                .unwrap(),
            },
            tag: "uds-dokodemo-rm".to_string(),
            ports: Vec::new(),
            listen: Some(sock_path.to_string_lossy().into_owned()),
            stream_settings_json: None,
            sniffing_json: None,
        };
        let _handles = rt.start_inbound(&ib).await.expect("uds dokodemo should start");

        let mut client = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 2];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
        // 会话已建立（dispatch 已发生）后才移除入站。
        assert!(capture.dest.lock().is_some(), "dispatch must have run before removal");

        rt.remove_inbound("uds-dokodemo-rm").await.expect("remove_inbound");

        // 已接受会话被终止（客户端读到 EOF/错误）。
        let eof = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let mut b = [0u8; 8];
                match client.read(&mut b).await {
                    Ok(0) | Err(_) => break true,
                    Ok(_) => continue,
                }
            }
        })
        .await
        .unwrap_or(false);
        assert!(eof, "accepted unix session must terminate on inbound removal");

        // listener 已关闭：新连接被拒（socket 文件可能残留为 stale，但无监听）。
        let mut refused = false;
        for _ in 0..100 {
            if tokio::net::UnixStream::connect(&sock_path).await.is_err() {
                refused = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(refused, "unix listener must stop accepting after removal");
        let _ = std::fs::remove_file(&sock_path);
    }

    /// bd q2crg（unix 端到端）：socks 入站端口的 HTTP fallback **与传输层无关**
    /// （Go `proxy/socks/server.go:38-43` 无条件构造 httpServer，`proxyman/inbound`
    /// 一律把 `net.Conn` 交给它），故 UDS 上的 socks 端口同样服务 HTTP 代理。
    /// 修复前 unix 分支走纯 SOCKS 握手 → 首字节 'G' 被当 SOCKS version 拒绝。
    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_socks_inbound_serves_http_proxy() {
        // 1. 本地 HTTP 上游：记录收到的请求字节，回 200 + 固定 body
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let got = Arc::new(parking_lot::Mutex::new(Vec::<u8>::new()));
        let got_task = Arc::clone(&got);
        tokio::spawn(async move {
            let Ok((mut sock, _)) = up_listener.accept().await else { return };
            let mut b = [0u8; 4096];
            loop {
                let Ok(n) = sock.read(&mut b).await else { return };
                if n == 0 {
                    return;
                }
                let head_done = {
                    let mut g = got_task.lock();
                    g.extend_from_slice(&b[..n]);
                    g.windows(4).any(|w| w == b"\r\n\r\n")
                };
                if head_done {
                    break;
                }
            }
            let _ =
                sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nbody-uds-http").await;
            // 保持连接（不让代理读到 EOF 干扰定界判定）
            tokio::time::sleep(std::time::Duration::from_secs(6)).await;
        });

        // 2. UDS socks inbound：走 spawn_one_inbound 的 unix 路径分派
        let sock_path =
            std::env::temp_dir().join(format!("xray-uds-socks-http-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);
        let ib = BuiltInbound {
            entry: xray_conf::BuiltEntry { kind: "socks".to_string(), data: b"{}".to_vec() },
            tag: "uds-socks-http".to_string(),
            ports: Vec::new(),
            listen: Some(sock_path.to_string_lossy().into_owned()),
            stream_settings_json: None,
            sniffing_json: None,
        };
        let mut handles = spawn_one_inbound(
            &ib,
            {
                // plain HTTP 的 dispatch 必须「spawn 后立即返回」（生产
                // `DefaultDispatcher::dispatch_link` 同款）；`DialBridge::dispatch`
                // 内联 join 会与 handle_plain_http「dispatch 返回后才写请求」互等死锁。
                let ohm = Arc::new(SimpleOhm::new());
                ohm.set_default(
                    Arc::new(DialDispatch) as Arc<dyn xray_app_dispatcher::DispatchHandler>
                );
                ohm
            },
            None,
            CancellationToken::new(),
            None,
        )
        .await
        .expect("uds socks inbound should spawn");
        assert_eq!(handles.len(), 1, "uds socks inbound should spawn exactly one serve task");
        let handle = handles.remove(0);

        // 3. UDS client 发 plain HTTP 代理请求（首字节 'G' ∉ {0x05,0x04}）
        let mut client = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
        let req = format!(
            "GET http://127.0.0.1:{port}/uds-http HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n",
            port = up_addr.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();

        // 4. 读到「200 头 + 上游 body」即断言（plain HTTP 走 keep-alive，
        //    代理转发后不关连接——不能等 EOF，见 Go server.go errWaitAnother）
        let mut acc: Vec<u8> = Vec::new();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut b = [0u8; 4096];
            loop {
                match client.read(&mut b).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => acc.extend_from_slice(&b[..n]),
                }
                if acc.starts_with(b"HTTP/1.1 200") && acc.ends_with(b"body-uds-http") {
                    break;
                }
            }
        })
        .await;
        let text = String::from_utf8_lossy(&acc);
        let up_req = String::from_utf8_lossy(&got.lock()).to_string();
        assert!(
            text.starts_with("HTTP/1.1 200"),
            "UDS socks 端口须按 HTTP 代理应答，实际: {text:?}；上游收到: {up_req:?}"
        );
        assert!(
            text.ends_with("body-uds-http"),
            "上游 body 必须经代理回传，实际: {text:?}；上游收到: {up_req:?}"
        );
        assert!(up_req.starts_with("GET /uds-http "), "上游须收到相对 path，实际: {up_req:?}");

        handle.abort();
        let _ = std::fs::remove_file(&sock_path);
    }

    // ===== bd lfrg：transport 协议 unix 监听接入生产 inbound 路径 =====

    /// TCP echo server（freedom 出站的真实目的地）。
    #[cfg(unix)]
    async fn spawn_echo_server() -> std::net::SocketAddr {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });
        echo_addr
    }

    /// freedom 出站 SimpleOhm（与 [`unix_socket_socks_inbound_e2e`] 同装配）。
    #[cfg(unix)]
    fn freedom_ohm() -> Arc<SimpleOhm> {
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(Arc::new(xray_app_dispatcher::default::DialBridge::new(
            "freedom",
            xray_proxy_freedom::make_freedom_dial_fn(),
        )) as Arc<dyn xray_app_dispatcher::DispatchHandler>);
        ohm
    }

    #[cfg(unix)]
    const VLESS_TEST_UUID: &str = "d342d11e-d424-4583-b36e-524ab1f0afa4";

    /// vless inbound settings：单用户 + decryption none。
    #[cfg(unix)]
    fn vless_entry_data() -> Vec<u8> {
        format!(r#"{{"clients":[{{"id":"{VLESS_TEST_UUID}"}}],"decryption":"none"}}"#).into_bytes()
    }

    /// 生产 VLESS 客户端编码器穿任意 IO：请求头 → 响应头 → 载荷 echo 往返
    /// （freedom → echo server）。httpupgrade/TLS 流等已升级后的字节流直接用。
    #[cfg(unix)]
    async fn vless_echo_roundtrip<S>(mut stream: S, dest: std::net::SocketAddr)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        use xray_common::net::address::Address;
        let uuid = xray_common::uuid::UUID::parse(VLESS_TEST_UUID).unwrap();
        let v4 = match dest.ip() {
            std::net::IpAddr::V4(v4) => Address::from_ipv4_bytes(v4.octets()),
            _ => unreachable!("echo binds ipv4"),
        };
        xray_proxy_vless::encoding::client::encode_request_header(
            &mut stream,
            xray_proxy_vless::encoding::VERSION,
            &uuid,
            xray_proxy_vless::encoding::VlessCommand::Tcp,
            Some(&v4),
            Some(dest.port()),
            &xray_proxy_vless::encoding::empty_addons(),
        )
        .await
        .unwrap();
        let addons = xray_proxy_vless::encoding::decode_response_header(
            &mut stream,
            xray_proxy_vless::encoding::VERSION,
        )
        .await
        .unwrap();
        assert_eq!(addons.flow, "", "no flow addons expected");
        let payload = b"uds roundtrip payload";
        stream.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, payload, "echo through unix transport inbound");
    }

    /// 测试用 RFC6455 客户端（binary 帧）：握手 accept key 校验复用 ws hub
    /// 同一 handshake 模块；[`Self::recv`] 聚合分帧（容忍服务端响应头/数据合帧）。
    #[cfg(unix)]
    struct TestWsClient<S> {
        inner: S,
        pending: Vec<u8>,
    }

    #[cfg(unix)]
    impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> TestWsClient<S> {
        async fn handshake(mut inner: S, path: &str) -> Self {
            use xray_transport_websocket::handshake::{
                compute_accept_key, generate_client_key_for_testing,
            };
            let key = generate_client_key_for_testing();
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\
                 Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
                 Sec-WebSocket-Key: {key}\r\n\r\n"
            );
            inner.write_all(req.as_bytes()).await.unwrap();
            let mut buf: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 512];
            loop {
                let n = inner.read(&mut chunk).await.unwrap();
                assert!(n > 0, "EOF during ws handshake");
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..pos]).into_owned();
                    assert!(head.starts_with("HTTP/1.1 101"), "ws handshake failed: {head}");
                    assert!(
                        head.contains(&compute_accept_key(&key)),
                        "Sec-WebSocket-Accept mismatch: {head}"
                    );
                    break;
                }
            }
            Self { inner, pending: Vec::new() }
        }

        async fn send(&mut self, data: &[u8]) {
            assert!(data.len() < 126, "test-only: short frames");
            let mask = [0x2au8, 0x4b, 0x19, 0x7e];
            let mut frame = Vec::with_capacity(6 + data.len());
            frame.push(0x82); // FIN | binary
            frame.push(0x80 | data.len() as u8); // MASK | len
            frame.extend_from_slice(&mask);
            frame.extend(data.iter().zip(mask.iter().cycle()).map(|(b, m)| b ^ m));
            self.inner.write_all(&frame).await.unwrap();
        }

        /// 读恰好 `want` 字节（服务器帧不掩码；首字节 = vless 响应头时按流聚合）。
        async fn recv(&mut self, want: usize) -> Vec<u8> {
            while self.pending.len() < want {
                let mut hdr = [0u8; 2];
                self.inner.read_exact(&mut hdr).await.unwrap();
                assert_eq!(hdr[0] & 0x0f, 0x2, "expected binary frame, got {:#x}", hdr[0]);
                assert_eq!(hdr[1] & 0x80, 0, "server frames must be unmasked");
                let mut len = (hdr[1] & 0x7f) as usize;
                if len == 126 {
                    let mut ext = [0u8; 2];
                    self.inner.read_exact(&mut ext).await.unwrap();
                    len = u16::from_be_bytes(ext) as usize;
                }
                let mut payload = vec![0u8; len];
                self.inner.read_exact(&mut payload).await.unwrap();
                self.pending.extend_from_slice(&payload);
            }
            self.pending.drain(..want).collect()
        }
    }

    /// bd lfrg（unix 端到端）：vless + ws 经 `spawn_one_inbound` unix 分派 →
    /// `listen_unix`（ws hub，生产 on_conn）→ RFC6455 握手 → vless 握手 →
    /// freedom → echo 收发字节。证明 transport-unix 接线被主分派入口真实调用。
    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_vless_ws_inbound_e2e() {
        xray_transport_websocket::register::register_unix_listener().unwrap();

        let echo_addr = spawn_echo_server().await;
        let ohm = freedom_ohm();
        let sock_path =
            std::env::temp_dir().join(format!("xray-uds-vless-ws-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);
        let ib = BuiltInbound {
            entry: xray_conf::BuiltEntry { kind: "vless".to_string(), data: vless_entry_data() },
            tag: "vless-ws-uds".to_string(),
            ports: Vec::new(),
            listen: Some(sock_path.to_string_lossy().into_owned()),
            stream_settings_json: Some(serde_json::json!({
                "network": "ws",
                "security": "none",
                "wsSettings": { "path": "/ws" }
            })),
            sniffing_json: None,
        };
        let mut handles = spawn_one_inbound(&ib, ohm, None, CancellationToken::new(), None)
            .await
            .expect("vless+ws unix inbound should spawn");
        assert_eq!(handles.len(), 1, "vless+ws unix inbound should spawn exactly one serve task");
        let handle = handles.remove(0);

        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            let uds = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
            let mut ws = TestWsClient::handshake(uds, "/ws").await;

            // vless 请求头（生产编码器）→ 响应头 → 载荷 echo 往返
            let uuid = xray_common::uuid::UUID::parse(VLESS_TEST_UUID).unwrap();
            let mut req = Vec::new();
            let v4 = match echo_addr.ip() {
                std::net::IpAddr::V4(v4) => v4.octets(),
                _ => unreachable!("echo binds ipv4"),
            };
            xray_proxy_vless::encoding::client::encode_request_header(
                &mut req,
                xray_proxy_vless::encoding::VERSION,
                &uuid,
                xray_proxy_vless::encoding::VlessCommand::Tcp,
                Some(&xray_common::net::address::Address::from_ipv4_bytes(v4)),
                Some(echo_addr.port()),
                &xray_proxy_vless::encoding::empty_addons(),
            )
            .await
            .unwrap();
            ws.send(&req).await;
            assert_eq!(ws.recv(2).await, vec![0, 0], "vless response [ver=0][addons=0]");
            ws.send(b"hello vless-ws-uds!").await;
            assert_eq!(ws.recv(19).await, b"hello vless-ws-uds!".to_vec());
        })
        .await
        .expect("vless+ws unix e2e timed out");
        handle.abort();
        let _ = std::fs::remove_file(&sock_path);
    }

    /// bd lfrg（unix 端到端）：vless + httpupgrade 同路径分派 →
    /// `listen_unix`（httpupgrade hub）→ 生产 [`HttpUpgradeClient`] 握手 →
    /// 生产 vless on_conn → freedom → echo。
    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_vless_httpupgrade_inbound_e2e() {
        xray_transport_httpupgrade::register::register_unix_listener().unwrap();

        let echo_addr = spawn_echo_server().await;
        let ohm = freedom_ohm();
        let sock_path =
            std::env::temp_dir().join(format!("xray-uds-vless-hu-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);
        let ib = BuiltInbound {
            entry: xray_conf::BuiltEntry { kind: "vless".to_string(), data: vless_entry_data() },
            tag: "vless-hu-uds".to_string(),
            ports: Vec::new(),
            listen: Some(sock_path.to_string_lossy().into_owned()),
            stream_settings_json: Some(serde_json::json!({
                "network": "httpupgrade",
                "security": "none",
                "httpupgradeSettings": { "path": "/hu", "host": "localhost" }
            })),
            sniffing_json: None,
        };
        let mut handles = spawn_one_inbound(&ib, ohm, None, CancellationToken::new(), None)
            .await
            .expect("vless+httpupgrade unix inbound should spawn");
        assert_eq!(
            handles.len(),
            1,
            "vless+httpupgrade unix inbound should spawn exactly one serve task"
        );
        let handle = handles.remove(0);

        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            let uds = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
            let client = xray_transport_httpupgrade::client::HttpUpgradeClient::new(
                "localhost".to_string(),
                xray_transport_httpupgrade::config::Config {
                    path: "/hu".into(),
                    ..Default::default()
                },
            );
            let (conn, _leftover) = client.dial_over_io(uds).await.expect("httpupgrade 握手失败");
            vless_echo_roundtrip(conn, echo_addr).await;
        })
        .await
        .expect("vless+httpupgrade unix e2e timed out");
        handle.abort();
        let _ = std::fs::remove_file(&sock_path);
    }

    /// bd lfrg（unix + TLS 端到端）：security=tls 的 unix 监听不再被
    /// 「security != none 即拒」门拦截，TLS accept 由 hub 内部完成（对齐 Go
    /// unix listen 照样可包 TLS）：自签证书 → vless+ws+TLS over UDS 全链路。
    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_vless_ws_tls_inbound_e2e() {
        xray_transport_websocket::register::register_unix_listener().unwrap();
        xray_common::ensure_default_crypto_provider();

        // 自签证书落盘（Go certificates[].certificateFile/keyFile 形态）
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_path =
            std::env::temp_dir().join(format!("xray-uds-tls-cert-{}.pem", std::process::id()));
        let key_path =
            std::env::temp_dir().join(format!("xray-uds-tls-key-{}.pem", std::process::id()));
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();

        let echo_addr = spawn_echo_server().await;
        let ohm = freedom_ohm();
        let sock_path =
            std::env::temp_dir().join(format!("xray-uds-vless-ws-tls-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);
        let ib = BuiltInbound {
            entry: xray_conf::BuiltEntry { kind: "vless".to_string(), data: vless_entry_data() },
            tag: "vless-ws-tls-uds".to_string(),
            ports: Vec::new(),
            listen: Some(sock_path.to_string_lossy().into_owned()),
            stream_settings_json: Some(serde_json::json!({
                "network": "ws",
                "security": "tls",
                "tlsSettings": { "certificates": [{
                    "certificateFile": cert_path.to_string_lossy(),
                    "keyFile": key_path.to_string_lossy(),
                }] },
                "wsSettings": { "path": "/wstls" }
            })),
            sniffing_json: None,
        };
        let mut handles = spawn_one_inbound(&ib, ohm, None, CancellationToken::new(), None)
            .await
            .expect("vless+ws+tls unix inbound should spawn");
        assert_eq!(
            handles.len(),
            1,
            "vless+ws+tls unix inbound should spawn exactly one serve task"
        );
        let handle = handles.remove(0);

        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            // UDS → rustls（信任自签证书）→ WS 升级 → vless
            let uds = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert.cert.der().clone()).unwrap();
            let mut client_cfg =
                rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
            client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            let connector: tokio_rustls::TlsConnector = Arc::new(client_cfg).into();
            let tls = connector
                .connect("localhost".try_into().unwrap(), uds)
                .await
                .expect("tls handshake over uds failed");
            let mut ws = TestWsClient::handshake(tls, "/wstls").await;

            let uuid = xray_common::uuid::UUID::parse(VLESS_TEST_UUID).unwrap();
            let mut req = Vec::new();
            let v4 = match echo_addr.ip() {
                std::net::IpAddr::V4(v4) => v4.octets(),
                _ => unreachable!("echo binds ipv4"),
            };
            xray_proxy_vless::encoding::client::encode_request_header(
                &mut req,
                xray_proxy_vless::encoding::VERSION,
                &uuid,
                xray_proxy_vless::encoding::VlessCommand::Tcp,
                Some(&xray_common::net::address::Address::from_ipv4_bytes(v4)),
                Some(echo_addr.port()),
                &xray_proxy_vless::encoding::empty_addons(),
            )
            .await
            .unwrap();
            ws.send(&req).await;
            assert_eq!(ws.recv(2).await, vec![0, 0], "vless response [ver=0][addons=0]");
            ws.send(b"hello vless-ws-tls-uds!").await;
            assert_eq!(ws.recv(23).await, b"hello vless-ws-tls-uds!".to_vec());
        })
        .await
        .expect("vless+ws+tls unix e2e timed out");
        handle.abort();
        let _ = std::fs::remove_file(&sock_path);
        let _ = std::fs::remove_file(&cert_path);
        let _ = std::fs::remove_file(&key_path);
    }

    /// bd lfrg（接线证明 + fail-visible 文案）：transport 协议 + unix 分派确已
    /// 进入 `listener_registry::listen_unix`——未注册 unix 监听的协议（kcp；
    /// Go kcp hub 为 UDP 面，同样无 unix 监听）返回 Go 对齐的 NotFound 文案。
    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_transport_unregistered_protocol_fail_visible() {
        let ohm = freedom_ohm();
        let ib = BuiltInbound {
            entry: xray_conf::BuiltEntry { kind: "vless".to_string(), data: vless_entry_data() },
            tag: "vless-kcp-uds".to_string(),
            ports: Vec::new(),
            listen: Some("/tmp/xray-uds-vless-kcp.sock".into()),
            stream_settings_json: Some(serde_json::json!({
                "network": "kcp",
                "security": "none"
            })),
            sniffing_json: None,
        };
        let err =
            spawn_one_inbound(&ib, ohm, None, CancellationToken::new(), None).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound, "got: {err}");
        assert!(
            err.to_string().contains("kcp unix listener not registered"),
            "error must mirror Go unix-not-registered text, got: {err}"
        );
    }

    /// bd lfrg（接线面）：vless + grpc unix → `listen_unix` 命中 grpc hub 的
    /// unix 注册（grpc/h2/http 同 fn 注册），h2 server 真实建立——spawn 成功
    /// 证配置面进到已注册 unix hub；gRPC 数据面客户端需 h2 依赖（不在本批
    /// 依赖面），数据面证据见 xray-transport-grpc 自有 unix 往返测试。
    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_vless_grpc_inbound_spawns() {
        xray_transport_grpc::register::register_unix_listener().unwrap();

        let ohm = freedom_ohm();
        let sock_path =
            std::env::temp_dir().join(format!("xray-uds-vless-grpc-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);
        let ib = BuiltInbound {
            entry: xray_conf::BuiltEntry { kind: "vless".to_string(), data: vless_entry_data() },
            tag: "vless-grpc-uds".to_string(),
            ports: Vec::new(),
            listen: Some(sock_path.to_string_lossy().into_owned()),
            stream_settings_json: Some(serde_json::json!({
                "network": "grpc",
                "security": "none",
                "grpcSettings": { "serviceName": "GunService" }
            })),
            sniffing_json: None,
        };
        let mut handles = spawn_one_inbound(&ib, ohm, None, CancellationToken::new(), None)
            .await
            .expect("vless+grpc unix inbound should spawn via registered hub");
        assert_eq!(handles.len(), 1, "vless+grpc unix inbound should spawn exactly one serve task");
        let handle = handles.remove(0);
        // listener 已 bind：UDS 建连被受理。
        let _uds = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
        handle.abort();
        let _ = std::fs::remove_file(&sock_path);
    }

    /// bd 1zko8：anytls settings 解析补 password——`password` 键解析为
    /// Some；缺省/空串为 None（不校验）；cert/key 缺省走自签（测试场景）。
    #[test]
    fn parse_anytls_tls_acceptor_password() {
        let (acceptor, pw) = parse_anytls_tls_acceptor(br#"{"password":"s3cret"}"#, None).unwrap();
        assert_eq!(pw.as_deref(), Some("s3cret"));
        // 无 ECH ⇒ 仍是既有 rustls 路径（零行为变化）。
        assert_eq!(acceptor.backend(), "rustls");

        let (_, pw) = parse_anytls_tls_acceptor(b"{}", None).unwrap();
        assert_eq!(pw, None, "missing password must stay None");

        let (_, pw) = parse_anytls_tls_acceptor(br#"{"password":""}"#, None).unwrap();
        assert_eq!(pw, None, "empty password must stay None");
    }

    /// bd a8ux1 行为矩阵：四种证书来源组合下**实际生效的叶子证书**。
    ///
    /// 断言靠真握手取 `peer_certificates()[0]`（不是「构造成功」）：统一形态
    /// `tlsSettings.certificates[]` > `tlsSettings.cert/key` > anytls `settings.cert/key`
    /// > 自签。改前 `tlsSettings.certificates[]` 整条被忽略 ⇒ 起自签、客户端校验必失败。
    #[tokio::test]
    async fn anytls_certificate_source_matrix() {
        use tokio::io::AsyncReadExt as _;

        /// 自签叶子证书：`certificates[]` 条目 + 叶子 DER（用于比对服务端实际发出的证书）。
        fn leaf(cn: &str) -> (serde_json::Value, Vec<u8>) {
            let key_pair = rcgen::KeyPair::generate().expect("keypair");
            let params = rcgen::CertificateParams::new(vec![cn.to_string()]).expect("params");
            let cert = params.self_signed(&key_pair).expect("self signed");
            (
                serde_json::json!({ "certificate": cert.pem(), "key": key_pair.serialize_pem() }),
                cert.der().to_vec(),
            )
        }

        /// 完成一次 TLS 握手，返回服务端在这条连接上实际出示的叶子证书。
        async fn served_leaf(
            acceptor: Arc<xray_tls::inbound_acceptor::InboundTlsAcceptor>,
        ) -> Vec<u8> {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("local addr");
            let server = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.expect("accept");
                let mut tls = acceptor.accept(tcp).await.expect("server handshake");
                // 客户端取完对端证书才 drop ⇒ 这里读到 EOF 即收工，不让 task 提前关连接。
                let mut buf = [0u8; 1];
                let _ = tls.read(&mut buf).await;
            });
            let insecure = serde_json::json!({ "allowInsecure": true });
            let cfg =
                xray_tls::client_config::build_client_config("tls", Some(&insecure), "localhost")
                    .expect("client config")
                    .expect("tls client config");
            let connector = tokio_rustls::TlsConnector::from(cfg);
            let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
            let sni = rustls::pki_types::ServerName::try_from("localhost").expect("sni");
            let tls = connector.connect(sni, tcp).await.expect("client handshake");
            let served = tls.get_ref().1.peer_certificates().expect("peer certs")[0].to_vec();
            drop(tls);
            let _ = server.await;
            served
        }

        let (settings_entry, settings_der) = leaf("settings.example");
        let (tls_entry, tls_der) = leaf("tls-settings.example");
        assert_ne!(settings_der, tls_der, "fixture certs must differ");
        // anytls 历史形态（interop_ci.py 同款）：PEM 放 settings，无 streamSettings。
        let settings_only = serde_json::json!({
            "cert": settings_entry["certificate"].clone(),
            "key": settings_entry["key"].clone(),
            "password": "pw",
        });
        let stream_unified = serde_json::json!({
            "security": "tls",
            "tlsSettings": { "certificates": [tls_entry.clone()] },
        });

        // ① 只配 settings.cert/key ⇒ 生效 settings 那张（既有行为不变）。
        let (acceptor, _) =
            parse_anytls_tls_acceptor(settings_only.to_string().as_bytes(), None).unwrap();
        assert_eq!(
            served_leaf(acceptor).await,
            settings_der,
            "settings.cert/key must still be served when tlsSettings carries no certificate"
        );

        // ② 只配 tlsSettings.certificates[] ⇒ 生效统一形态那张（改前落自签）。
        let (acceptor, pw) =
            parse_anytls_tls_acceptor(br#"{"password":"pw"}"#, Some(&stream_unified)).unwrap();
        assert_eq!(pw.as_deref(), Some("pw"), "password parsing is independent of the cert source");
        assert_eq!(
            served_leaf(acceptor).await,
            tls_der,
            "streamSettings.tlsSettings.certificates[] must be served"
        );

        // ③ 两处都配 ⇒ 统一形态生效（settings.cert 被忽略，启动期 WARN 点名）。
        let (acceptor, _) =
            parse_anytls_tls_acceptor(settings_only.to_string().as_bytes(), Some(&stream_unified))
                .unwrap();
        assert_eq!(
            served_leaf(acceptor).await,
            tls_der,
            "tlsSettings wins when both forms configure a certificate"
        );

        // ④ 都不配 ⇒ 自签（既非 settings 那张也非 tlsSettings 那张）。
        let (acceptor, _) = parse_anytls_tls_acceptor(br#"{"password":"pw"}"#, None).unwrap();
        let self_signed = served_leaf(acceptor).await;
        assert_ne!(self_signed, settings_der, "no config must not serve the settings cert");
        assert_ne!(self_signed, tls_der, "no config must not serve the tlsSettings cert");

        // ⑤ 历史形态只配一侧 ⇒ 硬错（静默回退自签会让客户端永远验不过）。
        let one_sided = serde_json::json!({ "cert": settings_entry["certificate"].clone() });
        let err = parse_anytls_tls_acceptor(one_sided.to_string().as_bytes(), None)
            .err()
            .expect("settings.cert without settings.key must fail");
        assert!(err.to_string().contains("settings.key"), "got: {err}");
    }

    /// BoringSSL 服务端可用的 ECH keyset（HKDF-SHA256-only，`echServerKeys` 的 base64 形态）。
    #[cfg(not(target_os = "ios"))]
    fn ech_server_keys_b64() -> String {
        use base64::Engine as _;
        let (config, priv_bytes) = xray_tls::ech::generate_ech_key_set_sha256("public.example");
        base64::engine::general_purpose::STANDARD
            .encode(xray_tls::ech::pack_ech_server_keys(&priv_bytes, &config))
    }

    /// bd ozgh9：`tlsSettings.echServerKeys` 非空 ⇒ anytls 走 btls 后端（ECH 真能用）。
    /// 证书仍取 anytls 的 settings 形态（`cert`/`key` PEM）——装配前补进 tlsSettings。
    #[cfg(not(target_os = "ios"))]
    #[test]
    fn parse_anytls_tls_acceptor_routes_ech_to_btls() {
        let ech = ech_server_keys_b64();
        let key_pair = rcgen::KeyPair::generate().expect("keypair");
        let params = rcgen::CertificateParams::new(vec!["inner.example".into()]).expect("params");
        let cert = params.self_signed(&key_pair).expect("self signed");
        let settings = serde_json::json!({
            "cert": cert.pem(),
            "key": key_pair.serialize_pem(),
            "password": "s3cret",
        });
        let stream = serde_json::json!({
            "security": "tls",
            "tlsSettings": { "echServerKeys": ech },
        });
        let (acceptor, pw) =
            parse_anytls_tls_acceptor(settings.to_string().as_bytes(), Some(&stream)).unwrap();
        assert_eq!(acceptor.backend(), "btls", "echServerKeys must select the btls backend");
        assert_eq!(pw.as_deref(), Some("s3cret"), "password parsing is independent of ECH");

        // 空串 = 未配置（Go proto 零值）⇒ 仍 rustls。
        let stream_no_ech = serde_json::json!({
            "security": "tls",
            "tlsSettings": { "echServerKeys": "" },
        });
        let (acceptor, _) =
            parse_anytls_tls_acceptor(settings.to_string().as_bytes(), Some(&stream_no_ech))
                .unwrap();
        assert_eq!(acceptor.backend(), "rustls", "empty echServerKeys must not switch backend");
    }

    /// ECH 配在非 tls 安全层上 ⇒ 硬错（静默退回 rustls 会让 ECH 配置无声失效）。
    #[cfg(not(target_os = "ios"))]
    #[test]
    fn parse_anytls_tls_acceptor_rejects_ech_without_tls_security() {
        let ech = ech_server_keys_b64();
        let stream = serde_json::json!({
            "security": "none",
            "tlsSettings": { "echServerKeys": ech },
        });
        let err = parse_anytls_tls_acceptor(b"{}", Some(&stream))
            .err()
            .expect("echServerKeys without security:tls must fail");
        assert!(err.to_string().contains("echServerKeys"), "got: {err}");
        assert!(err.to_string().contains("security"), "must name the offending setting: {err}");
    }

    /// ect：`hysteriaSettings.masquerade` JSON → proxy HysteriaConfig.masq
    /// （Go infra/conf transport_internet.go:498-549 展开路径）。
    #[test]
    fn parse_hysteria_inbound_masquerade() {
        use xray_transport_hysteria::hub::MasqType;
        let addr: std::net::SocketAddr = "127.0.0.1:8443".parse().unwrap();

        // string 类：content/headers/statusCode 全解析
        let data = br#"{"auth":"t","masquerade":{"type":"string","content":"hi","headers":{"X-A":"1"},"statusCode":418}}"#;
        let (config, _factory, _users) = parse_hysteria_inbound_config(data, addr, None).unwrap();
        match config.masq.as_ref().unwrap() {
            MasqType::String { body, headers, status_code } => {
                assert_eq!(body, "hi");
                assert_eq!(headers.get("X-A").unwrap(), "1");
                assert_eq!(*status_code, 418);
            },
            other => panic!("expected String masq, got {other:?}"),
        }

        // file 类
        let data = br#"{"masquerade":{"type":"file","dir":"/var/www"}}"#;
        let (config, _factory, _users) = parse_hysteria_inbound_config(data, addr, None).unwrap();
        assert_eq!(config.masq.as_ref().unwrap(), &MasqType::File("/var/www".into()));

        // 未知类型 → parse 错误（Go hub.go:252-253 "unknown masq type"）
        let data = br#"{"masquerade":{"type":"bogus"}}"#;
        assert!(parse_hysteria_inbound_config(data, addr, None).is_err());

        // 无 masquerade → None（零行为变化）
        let data = br#"{"auth":"t"}"#;
        let (config, _factory, _users) = parse_hysteria_inbound_config(data, addr, None).unwrap();
        assert!(config.masq.is_none());
    }

    /// rxw：HysteriaTcpDispatch 适配器——mock QUIC stream → dispatch（freedom）→ echo 回环。
    #[tokio::test]
    async fn hysteria_tcp_dispatch_to_freedom_e2e() {
        use xray_app_dispatcher::default::DialBridge;
        use xray_proxy_freedom::make_freedom_dial_fn;
        use xray_transport_hysteria::conn::{InterStreamConn, QuicStream};

        // duplex-backed mock QUIC stream（读写 halves 独立锁，避免 dispatch 桥双向互锁）
        #[derive(Debug)]
        struct DuplexQuicStream {
            r: tokio::sync::Mutex<tokio::io::ReadHalf<tokio::io::DuplexStream>>,
            w: tokio::sync::Mutex<tokio::io::WriteHalf<tokio::io::DuplexStream>>,
            local: std::net::SocketAddr,
            remote: std::net::SocketAddr,
        }
        impl QuicStream for DuplexQuicStream {
            fn read<'a>(
                &'a self,
                buf: &'a mut [u8],
            ) -> std::pin::Pin<Box<dyn Future<Output = std::io::Result<usize>> + Send + 'a>>
            {
                Box::pin(async {
                    use tokio::io::AsyncReadExt as _;
                    self.r.lock().await.read(buf).await
                })
            }

            fn write<'a>(
                &'a self,
                buf: &'a [u8],
            ) -> std::pin::Pin<Box<dyn Future<Output = std::io::Result<usize>> + Send + 'a>>
            {
                Box::pin(async {
                    use tokio::io::AsyncWriteExt as _;
                    self.w.lock().await.write(buf).await
                })
            }

            // 代 FixBehavior 补：QuicStream trait 新增 poll_write（bd HysteriaConn
            // 零分配路径）后 mock 未跟上。tokio Mutex try_lock 是同步 API，
            // 满足“锁内无 await”的 trait 约束；被占即 Pending。
            fn poll_write(
                &self,
                cx: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                use tokio::io::AsyncWrite as _;
                let mut w = match self.w.try_lock() {
                    Ok(w) => w,
                    Err(_) => return std::task::Poll::Pending,
                };
                std::pin::Pin::new(&mut *w).poll_write(cx, buf)
            }

            fn cancel_read(&self, _code: u64) {}

            fn close(&self) -> std::pin::Pin<Box<dyn Future<Output = std::io::Result<()>> + Send>> {
                Box::pin(async { Ok(()) })
            }

            fn local_addr(&self) -> std::net::SocketAddr {
                self.local
            }

            fn remote_addr(&self) -> std::net::SocketAddr {
                self.remote
            }
        }

        // echo server
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut c, _)) = echo_listener.accept().await else { break };
                tokio::spawn(async move {
                    let (mut r, mut w) = c.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });

        // SimpleOhm + freedom
        let ohm = Arc::new(SimpleOhm::new());
        let bridge = Arc::new(DialBridge::new("freedom", make_freedom_dial_fn()))
            as Arc<dyn xray_app_dispatcher::DispatchHandler>;
        ohm.set_default(bridge);
        let handler = ohm.get_default_handler().unwrap();

        let local: std::net::SocketAddr = "127.0.0.1:443".parse().unwrap();
        let remote: std::net::SocketAddr = "127.0.0.1:9000".parse().unwrap();
        let (client_side, server_side) = tokio::io::duplex(4096);
        let (sr, sw) = tokio::io::split(server_side);
        let stream: Arc<dyn QuicStream> = Arc::new(DuplexQuicStream {
            r: tokio::sync::Mutex::new(sr),
            w: tokio::sync::Mutex::new(sw),
            local,
            remote,
        });
        let conn = Arc::new(InterStreamConn::new(stream, local, remote, false));

        let dispatch = HysteriaTcpDispatch(Arc::clone(&handler));
        let conn2 = Arc::clone(&conn);
        let dest = format!("127.0.0.1:{echo_port}");
        tokio::spawn(async move {
            use xray_proxy_hysteria::TcpDispatcher as _;
            let _ = dispatch.dispatch_tcp(&dest, conn2).await;
        });

        // client：写 payload → dispatch 桥 → echo → 回包
        let payload = b"hysteria-dispatch-e2e";
        let mut client = client_side;
        client.write_all(payload).await.unwrap();
        let mut rbuf = vec![0u8; 128];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), client.read(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rbuf[..n], payload);
        drop(client);
        // 留时间给桥收尾（read EOF → 关闭）
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }

    /// agb：SS-2022 UDP inbound → dispatch → 回环 e2e（多用户 EIH，
    /// MarkerUdpDispatch 验证真正经 dispatch link，模式同 ss_udp_dispatch_roundtrip）。
    #[tokio::test]
    async fn ss2022_udp_dispatch_roundtrip() {
        use xray_proxy_ss::ss2022::{
            key::{CipherKind2022, psk_identity},
            packet::ClientUdpSession2022,
        };

        // 1. PSK（多用户：server iPSK + user uPSK）+ serve_ss2022_udp
        let ipsk: Vec<u8> = (0..32u8).collect();
        let upsk: Vec<u8> = (32..64u8).collect();
        let cancel = xray_frame::CancelHandle::new();
        let users =
            vec![(psk_identity(&upsk), upsk.clone(), String::from("up@ss"), 0u32, cancel.token())];
        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let handler: Arc<dyn xray_app_dispatcher::DispatchHandler> =
            Arc::new(MarkerUdpDispatch { marker: b"ss2022-via-dispatch" });
        tokio::spawn(serve_ss2022_udp(
            Arc::new(relay),
            CipherKind2022::Aes256Gcm,
            ipsk.clone(),
            users,
            (String::new(), 0),
            handler,
            test_plugin_ctx("shadowsocks"),
        ));

        // 2. client：2022 UDP 帧 → relay（目标任意，marker handler 不打真实包）
        let client_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_sock.connect(relay_addr).await.unwrap();
        let client =
            ClientUdpSession2022::new(CipherKind2022::Aes256Gcm, vec![ipsk, upsk]).unwrap();
        let frame = client.encode(&Address::IPv4(Ipv4Addr::LOCALHOST), 53, b"ping").unwrap();
        client_sock.send(&frame).await.unwrap();

        // 3. 收回帧并 decode 出标记 payload
        let mut rbuf = vec![0u8; 2048];
        let n =
            tokio::time::timeout(std::time::Duration::from_secs(5), client_sock.recv(&mut rbuf))
                .await
                .expect("response via dispatcher within 5s")
                .expect("recv");
        let (_addr, _port, data) = client.decode(&rbuf[..n]).unwrap();
        assert_eq!(data, b"ss2022-via-dispatch");
    }

    /// bd 29nk：server_sessions 过期清扫——deadline <= now 的条目被清
    /// （sing LruCache `expires <= now` 删语义），存活条目保留，空表 no-op。
    #[test]
    fn sweep_expired_ss2022_sessions_drops_only_expired() {
        use xray_proxy_ss::ss2022::{key::CipherKind2022, packet::ServerUdpSession2022};

        let mk = |sid: u64| {
            Arc::new(
                ServerUdpSession2022::new(CipherKind2022::Aes256Gcm, vec![7u8; 32], sid).unwrap(),
            )
        };
        let now = std::time::Instant::now();
        let mut table: HashMap<u64, (Arc<ServerUdpSession2022>, std::time::Instant)> =
            HashMap::new();
        // expired：deadline 恰等于 now（边界，Go `expires <= now` 删）。
        table.insert(1, (mk(1), now));
        // expired：deadline 已过。
        table.insert(2, (mk(2), now - std::time::Duration::from_secs(1)));
        // alive：还有 300s。
        table.insert(3, (mk(3), now + std::time::Duration::from_secs(300)));

        assert_eq!(sweep_expired_ss2022_sessions(&mut table, now), 1);
        assert!(table.contains_key(&3), "alive session must survive sweep");
        assert!(!table.contains_key(&1), "boundary-dead session must be swept");
        assert!(!table.contains_key(&2), "past-deadline session must be swept");

        assert_eq!(sweep_expired_ss2022_sessions(&mut table, now), 1);
        let mut empty: HashMap<u64, (Arc<ServerUdpSession2022>, std::time::Instant)> =
            HashMap::new();
        assert_eq!(sweep_expired_ss2022_sessions(&mut empty, now), 0);
    }

    /// agb：SS-2022 UDP inbound → freedom UDP dispatch → 真 echo 回环 e2e
    /// （FreedomDispatchBridge 的 UDP 分支走 udp::relay，DialBridge 仅 TCP）。
    #[tokio::test]
    async fn ss2022_udp_inbound_dispatch_to_freedom_e2e() {
        use xray_app_dispatcher::default::DialBridge;
        use xray_proxy_freedom::{dispatcher::FreedomDispatchBridge, make_freedom_dial_fn};
        use xray_proxy_ss::ss2022::{
            key::{CipherKind2022, psk_identity},
            packet::ClientUdpSession2022,
        };

        // 1. UDP echo server
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_v4 = match echo_addr.ip() {
            std::net::IpAddr::V4(v4) => v4,
            _ => panic!("echo should be ipv4"),
        };
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            loop {
                let Ok((n, peer)) = echo.recv_from(&mut buf).await else { break };
                let _ = echo.send_to(&buf[..n], peer).await;
            }
        });

        // 2. PSK（多用户）+ serve_ss2022_udp + FreedomDispatchBridge
        let ipsk: Vec<u8> = (0..32u8).collect();
        let upsk: Vec<u8> = (32..64u8).collect();
        let cancel = xray_frame::CancelHandle::new();
        let users =
            vec![(psk_identity(&upsk), upsk.clone(), String::from("up@ss"), 0u32, cancel.token())];
        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let handler: Arc<dyn xray_app_dispatcher::DispatchHandler> =
            Arc::new(FreedomDispatchBridge::from_bridge(
                test_plugin_ctx("freedom"),
                Arc::new(DialBridge::new("freedom", make_freedom_dial_fn())),
            ));
        tokio::spawn(serve_ss2022_udp(
            Arc::new(relay),
            CipherKind2022::Aes256Gcm,
            ipsk.clone(),
            users,
            (String::new(), 0),
            handler,
            test_plugin_ctx("shadowsocks"),
        ));

        // 3. client：2022 UDP 帧 → serve → freedom dispatch → echo → 回帧
        let client_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_sock.connect(relay_addr).await.unwrap();
        let client =
            ClientUdpSession2022::new(CipherKind2022::Aes256Gcm, vec![ipsk, upsk]).unwrap();

        let payload = b"ss2022-udp-dispatch-e2e".to_vec();
        let frame = client.encode(&Address::IPv4(echo_v4), echo_addr.port(), &payload).unwrap();
        client_sock.send(&frame).await.unwrap();

        let mut rbuf = vec![0u8; 65_535];
        let n =
            tokio::time::timeout(std::time::Duration::from_secs(5), client_sock.recv(&mut rbuf))
                .await
                .expect("recv timeout")
                .expect("recv");
        let (addr, port, echoed) = client.decode(&rbuf[..n]).unwrap();
        assert_eq!(addr, Address::IPv4(echo_v4));
        assert_eq!(port, echo_addr.port());
        assert_eq!(echoed, payload);
    }

    /// 1jcoo：SS-2022 中继 UDP 两跳 e2e（Go `RelayInbound.processUDP`）。
    ///
    /// client([relayPSK, destPSK]) → `serve_ss2022_relay_udp`（剥 relay 层 + 用
    /// destPSK 重加密包头）→ 下一跳 `serve_ss2022_udp`（单用户 destPSK）→
    /// freedom → UDP echo → 回程（destPSK 加密，中继原样透传）→ client 解回原文。
    #[tokio::test]
    async fn ss2022_relay_udp_two_hop_e2e() {
        use base64::Engine as _;
        use xray_app_dispatcher::default::DialBridge;
        use xray_proxy_freedom::{dispatcher::FreedomDispatchBridge, make_freedom_dial_fn};
        use xray_proxy_ss::ss2022::{
            RelayDestination, RelayInbound, key::CipherKind2022, packet::ClientUdpSession2022,
        };

        // 1. UDP echo
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_v4 = match echo_addr.ip() {
            std::net::IpAddr::V4(v4) => v4,
            _ => panic!("echo should be ipv4"),
        };
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            loop {
                let Ok((n, peer)) = echo.recv_from(&mut buf).await else { break };
                let _ = echo.send_to(&buf[..n], peer).await;
            }
        });

        // 2. 下一跳：SS-2022 单用户 UDP 入站（destPSK 即链尾 PSK）
        let dest_psk: Vec<u8> = (64..96u8).collect();
        let dest_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dest_port = dest_sock.local_addr().unwrap().port();
        let echo_handler: Arc<dyn xray_app_dispatcher::DispatchHandler> =
            Arc::new(FreedomDispatchBridge::from_bridge(
                test_plugin_ctx("freedom"),
                Arc::new(DialBridge::new("freedom", make_freedom_dial_fn())),
            ));
        tokio::spawn(serve_ss2022_udp(
            Arc::new(dest_sock),
            CipherKind2022::Aes256Gcm,
            dest_psk.clone(),
            Vec::new(),
            (String::new(), 0),
            Arc::clone(&echo_handler),
            test_plugin_ctx("shadowsocks"),
        ));

        // 3. 中继：relayPSK + destinations=[127.0.0.1:dest_port]
        let relay_psk: Vec<u8> = (0..32u8).collect();
        let b64 = base64::engine::general_purpose::STANDARD;
        let relay_ib = Arc::new(
            RelayInbound::new(
                "2022-blake3-aes-256-gcm",
                &b64.encode(&relay_psk),
                vec![RelayDestination {
                    key: dest_psk.clone(),
                    address: Address::IPv4(Ipv4Addr::LOCALHOST),
                    port: dest_port,
                    email: "dest@relay".into(),
                    level: 0,
                }],
            )
            .expect("relay inbound"),
        );
        let relay_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_sock.local_addr().unwrap();
        let hop_handler: Arc<dyn xray_app_dispatcher::DispatchHandler> =
            Arc::new(FreedomDispatchBridge::from_bridge(
                test_plugin_ctx("freedom"),
                Arc::new(DialBridge::new("freedom", make_freedom_dial_fn())),
            ));
        tokio::spawn(serve_ss2022_relay_udp(
            Arc::new(relay_sock),
            relay_ib,
            hop_handler,
            test_plugin_ctx("shadowsocks"),
        ));

        // 4. client：多 key（链首 relay、链尾 dest），目标 = echo
        let client_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_sock.connect(relay_addr).await.unwrap();
        let client =
            ClientUdpSession2022::new(CipherKind2022::Aes256Gcm, vec![relay_psk, dest_psk])
                .unwrap();
        let payload = b"ss2022-relay-udp-two-hop".to_vec();
        let frame = client.encode(&Address::IPv4(echo_v4), echo_addr.port(), &payload).unwrap();
        client_sock.send(&frame).await.unwrap();

        let mut rbuf = vec![0u8; 65_535];
        let n =
            tokio::time::timeout(std::time::Duration::from_secs(5), client_sock.recv(&mut rbuf))
                .await
                .expect("relay two-hop recv timeout")
                .expect("recv");
        let (addr, port, echoed) = client.decode(&rbuf[..n]).unwrap();
        assert_eq!(addr, Address::IPv4(echo_v4));
        assert_eq!(port, echo_addr.port());
        assert_eq!(echoed, payload);
    }

    /// agb：SS-2022 UDP outbound（make_ss_dial_fn 2022 分支）→ serve_ss2022_udp
    /// 完整对拉 e2e：duplex XUDP 帧 → SsConnection 2022 pump → UDP → inbound
    /// 解包 → freedom → echo → 回程全链。
    #[tokio::test]
    async fn ss2022_udp_outbound_inbound_roundtrip_e2e() {
        use base64::Engine as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use xray_app_dispatcher::default::DialBridge;
        use xray_proxy_freedom::{dispatcher::FreedomDispatchBridge, make_freedom_dial_fn};
        use xray_proxy_ss::ss2022::key::{CipherKind2022, psk_identity};
        use xray_xudp::packet::{PacketReader, PacketWriter};

        // 1. UDP echo server
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_v4 = match echo_addr.ip() {
            std::net::IpAddr::V4(v4) => v4,
            _ => panic!("echo should be ipv4"),
        };
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            loop {
                let Ok((n, peer)) = echo.recv_from(&mut buf).await else { break };
                let _ = echo.send_to(&buf[..n], peer).await;
            }
        });

        // 2. SS-2022 server（inbound 侧，多用户）
        let ipsk: Vec<u8> = (0..32u8).collect();
        let upsk: Vec<u8> = (32..64u8).collect();
        let cancel = xray_frame::CancelHandle::new();
        let users =
            vec![(psk_identity(&upsk), upsk.clone(), String::from("up@ss"), 0u32, cancel.token())];
        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_port = relay.local_addr().unwrap().port();
        let echo_handler: Arc<dyn xray_app_dispatcher::DispatchHandler> =
            Arc::new(FreedomDispatchBridge::from_bridge(
                test_plugin_ctx("freedom"),
                Arc::new(DialBridge::new("freedom", make_freedom_dial_fn())),
            ));
        tokio::spawn(serve_ss2022_udp(
            Arc::new(relay),
            CipherKind2022::Aes256Gcm,
            ipsk.clone(),
            users,
            (String::new(), 0),
            echo_handler,
            test_plugin_ctx("shadowsocks"),
        ));

        // 3. SS-2022 outbound：parse_ss_config（2022 method 分流）+ make_ss_dial_fn
        let b64 = base64::engine::general_purpose::STANDARD;
        let cfg_json = format!(
            r#"{{"address":"127.0.0.1","port":{relay_port},
            "method":"2022-blake3-aes-256-gcm",
            "password":"{}:{}"}}"#,
            b64.encode(&ipsk),
            b64.encode(&upsk),
        );
        let cfg = std::sync::Arc::new(xray_proxy_ss::parse_ss_config(cfg_json.as_bytes()).unwrap());
        assert!(cfg.ss2022.is_some(), "2022 method should route to ss2022 params");
        let ss_bridge =
            Arc::new(DialBridge::new("ss2022-out", xray_proxy_ss::make_ss_dial_fn(cfg)));

        // 4. dispatch link：duplex 承载 XUDP 帧流（模拟 inbound 侧）
        let (mut client_io, server_io) = tokio::io::duplex(64 * 1024);
        let dest =
            Destination::new(Address::IPv4(echo_v4), Port::new(echo_addr.port()), Network::UDP);
        let (srv_rd, srv_wr) = tokio::io::split(server_io);
        tokio::spawn(async move {
            ss_bridge
                .dispatch(
                    &dest,
                    xray_transport::link::Link::new(
                        xray_buf::io::new_reader(srv_rd),
                        xray_buf::io::new_writer(srv_wr),
                    ),
                )
                .await;
        });

        // 5. 写 XUDP 帧 → 2022 outbound → inbound 解包 → freedom → echo → 回帧
        let payload = b"ss2022-outbound-e2e".to_vec();
        let mut frame = Vec::new();
        let mut pw = PacketWriter::new(
            &mut frame,
            Destination::new(Address::IPv4(echo_v4), Port::new(echo_addr.port()), Network::UDP),
            [0u8; 8],
        );
        pw.write_packet(&payload).unwrap();
        drop(pw);
        client_io.write_all(&frame).await.unwrap();

        let mut accum = Vec::new();
        let mut buf = vec![0u8; 8 * 1024];
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let n = tokio::time::timeout_at(deadline, client_io.read(&mut buf))
                .await
                .expect("response within 5s")
                .expect("read");
            accum.extend_from_slice(&buf[..n]);
            let mut cursor = std::io::Cursor::new(&accum[..]);
            let mut pr = PacketReader::new(&mut cursor);
            if let Ok(Some(pkt)) = pr.read_packet() {
                let (data, _) = pkt.into_parts();
                assert_eq!(data, payload);
                return;
            }
        }
    }

    /// SS-2022 chacha 单用户 UDP 全链 e2e（v26.9.30 对齐：chacha UDP 解封）：
    /// parse（chacha 单 PSK）→ pump_ss2022_udp（XChaCha 24B nonce 帧）→
    /// serve_ss2022_udp（chacha_plain 整包解密）→ freedom → echo → 回程。
    #[tokio::test]
    async fn ss2022_chacha_udp_outbound_inbound_roundtrip_e2e() {
        use base64::Engine as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use xray_app_dispatcher::default::DialBridge;
        use xray_proxy_freedom::{dispatcher::FreedomDispatchBridge, make_freedom_dial_fn};
        use xray_xudp::packet::{PacketReader, PacketWriter};

        // 1. UDP echo server
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_v4 = match echo_addr.ip() {
            std::net::IpAddr::V4(v4) => v4,
            _ => panic!("echo should be ipv4"),
        };
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            loop {
                let Ok((n, peer)) = echo.recv_from(&mut buf).await else { break };
                let _ = echo.send_to(&buf[..n], peer).await;
            }
        });

        // 2. SS-2022 server（inbound 侧，chacha 单用户：users 空）
        let psk: Vec<u8> = (0x40..0x60u8).collect();
        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_port = relay.local_addr().unwrap().port();
        let echo_handler: Arc<dyn xray_app_dispatcher::DispatchHandler> =
            Arc::new(FreedomDispatchBridge::from_bridge(
                test_plugin_ctx("freedom"),
                Arc::new(DialBridge::new("freedom", make_freedom_dial_fn())),
            ));
        tokio::spawn(serve_ss2022_udp(
            Arc::new(relay),
            xray_proxy_ss::ss2022::key::CipherKind2022::ChaCha20Poly1305,
            psk.clone(),
            Vec::new(),
            (String::new(), 0),
            echo_handler,
            test_plugin_ctx("shadowsocks"),
        ));

        // 3. SS-2022 outbound（chacha 单 PSK 密码）
        let b64 = base64::engine::general_purpose::STANDARD;
        let cfg_json = format!(
            r#"{{"address":"127.0.0.1","port":{relay_port},
            "method":"2022-blake3-chacha20-poly1305",
            "password":"{}"}}"#,
            b64.encode(&psk),
        );
        let cfg = std::sync::Arc::new(xray_proxy_ss::parse_ss_config(cfg_json.as_bytes()).unwrap());
        assert!(cfg.ss2022.is_some(), "chacha 2022 method should route to ss2022 params");
        let ss_bridge =
            Arc::new(DialBridge::new("ss2022-chacha-out", xray_proxy_ss::make_ss_dial_fn(cfg)));

        // 4. dispatch link：duplex 承载 XUDP 帧流
        let (mut client_io, server_io) = tokio::io::duplex(64 * 1024);
        let dest =
            Destination::new(Address::IPv4(echo_v4), Port::new(echo_addr.port()), Network::UDP);
        let (srv_rd, srv_wr) = tokio::io::split(server_io);
        tokio::spawn(async move {
            ss_bridge
                .dispatch(
                    &dest,
                    xray_transport::link::Link::new(
                        xray_buf::io::new_reader(srv_rd),
                        xray_buf::io::new_writer(srv_wr),
                    ),
                )
                .await;
        });

        // 5. XUDP 帧 → chacha UDP pump → inbound → freedom → echo → 回帧
        let payload = b"ss2022-chacha-udp-e2e".to_vec();
        let mut frame = Vec::new();
        let mut pw = PacketWriter::new(
            &mut frame,
            Destination::new(Address::IPv4(echo_v4), Port::new(echo_addr.port()), Network::UDP),
            [0u8; 8],
        );
        pw.write_packet(&payload).unwrap();
        drop(pw);
        client_io.write_all(&frame).await.unwrap();

        let mut accum = Vec::new();
        let mut buf = vec![0u8; 8 * 1024];
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let n = tokio::time::timeout_at(deadline, client_io.read(&mut buf))
                .await
                .expect("chacha response within 5s")
                .expect("read");
            accum.extend_from_slice(&buf[..n]);
            let mut cursor = std::io::Cursor::new(&accum[..]);
            let mut pr = PacketReader::new(&mut cursor);
            if let Ok(Some(pkt)) = pr.read_packet() {
                let (data, _) = pkt.into_parts();
                assert_eq!(data, payload);
                return;
            }
        }
    }

    /// parse_socks_server_config：auth/users/accounts/udp/userLevel 字段对齐 Go conf。
    #[test]
    fn parse_socks_server_config_full_fields() {
        let json = br#"{"auth":"password","users":[{"user":"alice","pass":"p1"}],"udp":true,"userLevel":3}"#;
        let cfg = parse_socks_server_config(json).unwrap();
        assert_eq!(cfg.auth_type, xray_proxy_socks::config::AuthType::Password);
        assert!(cfg.has_account("alice", "p1"));
        assert!(cfg.requires_auth());
        assert!(cfg.udp_enabled);
        assert_eq!(cfg.user_level, 3);
    }

    /// accounts 别名 + 默认 noauth + 空配置。
    #[test]
    fn parse_socks_server_config_accounts_alias_and_default() {
        let cfg =
            parse_socks_server_config(br#"{"accounts":[{"user":"bob","pass":"p2"}]}"#).unwrap();
        assert!(cfg.has_account("bob", "p2"));
        assert_eq!(cfg.auth_type, xray_proxy_socks::config::AuthType::NoAuth);
        assert!(!cfg.udp_enabled);
        let empty = parse_socks_server_config(b"").unwrap();
        assert_eq!(empty, ServerConfig::default());
    }

    /// `ip` 字段（Go socks.go:35 `Host`）→ config.address（UDP relay 绑定消费）。
    #[test]
    fn parse_socks_server_config_ip_field() {
        use xray_proto::xray::common::net::ip_or_domain::Address as ProtoAddr;
        let cfg = parse_socks_server_config(br#"{"ip":"127.0.0.9","udp":true}"#).unwrap();
        let addr = cfg.address.expect("ip should populate config.address");
        assert_eq!(addr.address, Some(ProtoAddr::Ip(vec![127, 0, 0, 9])), "ipv4 → 4-byte Ip");
        let cfg6 = parse_socks_server_config(br#"{"ip":"::1"}"#).unwrap();
        let addr6 = cfg6.address.expect("ipv6 should populate too");
        assert!(matches!(
            &addr6.address,
            Some(ProtoAddr::Ip(b)) if b.len() == 16
        ));
        let cfg_none = parse_socks_server_config(br#"{"udp":true}"#).unwrap();
        assert!(cfg_none.address.is_none(), "no ip → None（127.0.0.1 回退在 socks 侧）");
    }

    /// legacy ss：`users` 主键（Go shadowsocks.go:46）与 `clients` 旧名回退。
    #[test]
    fn parse_ss_inbound_config_users_alias_and_clients_fallback() {
        let users_json = br#"{"method":"aes-128-gcm","users":[
            {"method":"aes-128-gcm","password":"pw1","email":"a@x"},
            {"method":"aes-256-gcm","password":"pw2","email":"b@x"}]}"#;
        let mode = super::parse_ss_inbound_config(users_json).unwrap();
        let SsInboundMode::Legacy(ib) = &mode else {
            panic!("users[] should build legacy ss inbound");
        };
        assert_eq!(ib.server().users_count(), 2, "users[] → 2 users");

        let clients_json = br#"{"method":"aes-128-gcm","clients":[
            {"method":"aes-128-gcm","password":"pw1","email":"a@x"}]}"#;
        let mode = super::parse_ss_inbound_config(clients_json).unwrap();
        let SsInboundMode::Legacy(ib) = &mode else {
            panic!("clients[] fallback should still work");
        };
        assert_eq!(ib.server().users_count(), 1, "clients[] → 1 user");
    }

    /// bd ttni：wireguard 入站复用 outbound 归一化——base64 密钥/PSK 归一为
    /// hex、allowedIPs 保留、level/email 透传；归一化后密钥能走既有 Tunnel 链
    /// （旧实现 hex-only，base64 secret 进 Tunnel 必然 decode 失败）。
    #[test]
    fn parse_wireguard_inbound_config_base64_keys_normalize() {
        use base64::Engine as _;
        let secret_b64 = base64::engine::general_purpose::STANDARD.encode([0x11u8; 32]);
        let pub_b64 = base64::engine::general_purpose::STANDARD.encode([0x22u8; 32]);
        let psk_b64 = base64::engine::general_purpose::STANDARD.encode([0x33u8; 32]);
        let data = format!(
            r#"{{"secretKey": "{}", "address": ["10.0.0.1/32"], "port": 51820,
                "peers": [{{"publicKey": "{}", "preSharedKey": "{}",
                "allowedIPs": ["10.0.0.2/32"], "endpoint": "203.0.113.9:51820",
                "level": 2, "email": "u@wg"}}]}}"#,
            secret_b64, pub_b64, psk_b64
        );
        let (config, port) = parse_wireguard_inbound_config(data.as_bytes()).unwrap();
        assert_eq!(port, 51820);
        assert_eq!(config.secret_key, "11".repeat(32), "base64 secret 归一化为 hex");
        let peer = &config.peers[0];
        assert_eq!(peer.public_key, "22".repeat(32));
        assert_eq!(peer.pre_shared_key, "33".repeat(32), "PSK 归一化");
        assert_eq!(peer.allowed_ips, vec!["10.0.0.2/32"], "allowedIPs 保留");
        assert_eq!(peer.email, "u@wg");
        assert_eq!(peer.level, 2);
        // 归一化后的密钥必须能走既有 Tunnel 链（hex decode 成功）
        xray_proxy_wireguard::Tunnel::from_config(&config, peer)
            .expect("normalized keys feed the existing tunnel chain");
    }

    /// bd 7v0k③：peers 空允许解析（Go 官方空配置 + API 建户另票）。
    #[test]
    fn parse_wireguard_inbound_config_empty_peers_allowed() {
        let secret = "aa".repeat(32);
        let data = format!(r#"{{"secretKey": "{}"}}"#, secret);
        let (config, port) = parse_wireguard_inbound_config(data.as_bytes()).unwrap();
        assert!(config.peers.is_empty(), "空 peers 允许启动");
        assert_eq!(port, 51820);
        // address 缺省 → bogon 双栈（7v0k①）
        assert_eq!(config.endpoint, vec!["10.0.0.1", "fd59:7153:2388:b5fd::1"]);
    }

    /// ss2022 多用户：`users[]`（无 address → multi，Go shadowsocks.go:130）。
    #[test]
    fn parse_ss2022_inbound_config_users_alias_multi() {
        // 16 字节 PSK 的标准 base64（aes-128-gcm PSK 长度要求）。
        let psk = "EREREREREREREREREREREA==";
        let json = format!(
            r#"{{"method":"2022-blake3-aes-128-gcm","password":"{psk}",
                "users":[{{"password":"{psk}","email":"a@x"}},
                         {{"password":"{psk}","email":"b@x","level":2}}]}}"#
        );
        let mode = super::parse_ss_inbound_config(json.as_bytes()).unwrap();
        let SsInboundMode::Ss2022Multi(multi) = &mode else {
            panic!("users[] without address should build multi-user inbound");
        };
        assert_eq!(multi.users_count(), 2);
        // clients 旧名回退
        let json = format!(
            r#"{{"method":"2022-blake3-aes-128-gcm","password":"{psk}",
                "clients":[{{"password":"{psk}","email":"a@x"}}]}}"#
        );
        let mode = super::parse_ss_inbound_config(json.as_bytes()).unwrap();
        let SsInboundMode::Ss2022Multi(multi) = &mode else {
            panic!("clients[] fallback should build multi-user inbound");
        };
        assert_eq!(multi.users_count(), 1);
    }

    /// Go 26.10.17 `proxy/shadowsocks_2022/cipher.go:24-28` `GetCipherMethod`
    /// 先 `strings.ToLower` → **大写 2022 method 必须命中 ss2022 入站面**
    /// （路由门 + 运行期 `CipherKind2022::from_name` 两道闸都要大小写不敏感）。
    #[test]
    fn parse_ss_inbound_config_accepts_uppercase_2022_method() {
        let psk = "EREREREREREREREREREREA==";
        let json = format!(r#"{{"method":"2022-BLAKE3-AES-128-GCM","password":"{psk}"}}"#);
        let mode = super::parse_ss_inbound_config(json.as_bytes()).unwrap();
        assert!(
            matches!(mode, super::SsInboundMode::Ss2022(_)),
            "大写 2022 method 应命中 ss2022 面（Go GetCipherMethod 大小写不敏感）"
        );
    }

    /// 未知 method 仍被拒（大小写放宽不得变成「什么都能进」）：
    /// 近似 2022 前缀但非已知方法名 → 过路由门后在 ss2022 cipher 名解析闸被拒。
    #[test]
    fn parse_ss_inbound_config_rejects_unknown_2022_like_method() {
        let json = r#"{"method":"2022-BLAKE3-AES-192-GCM","password":"EREREREREREREREREREREA=="}"#;
        let Err(err) = super::parse_ss_inbound_config(json.as_bytes()) else {
            panic!("未知 2022 变体 method 应被拒");
        };
        assert!(
            err.to_string().contains("2022-BLAKE3-AES-192-GCM"),
            "未知 2022 变体 method 应被拒，实际: {err}"
        );
    }

    /// ss2022 中继 Go 形：`users[0].address` 非空 → relay（Go shadowsocks.go:130），
    /// address/port 主键 + server/server_port 旧名回退；`destinations[]` 旧形保持兼容。
    #[test]
    fn parse_ss2022_inbound_config_go_relay_users_address() {
        use xray_common::net::address::Address;
        let psk = "EREREREREREREREREREREA==";
        // Go 形：users[].address/port
        let json = format!(
            r#"{{"method":"2022-blake3-aes-128-gcm","password":"{psk}",
                "users":[{{"password":"{psk}","address":"10.0.0.1","port":8388,"email":"r1"}},
                         {{"password":"{psk}","address":"relay.example.com","port":9}}]}}"#
        );
        let mode = super::parse_ss_inbound_config(json.as_bytes()).unwrap();
        let SsInboundMode::Ss2022Relay(relay) = &mode else {
            panic!("users[0].address should detect relay mode");
        };
        assert_eq!(relay.destinations_count(), 2);

        // 旧名回退：users[] 带 server/server_port 也判 relay（键回退，判定仍看 address）
        let json = format!(
            r#"{{"method":"2022-blake3-aes-128-gcm","password":"{psk}",
                "users":[{{"password":"{psk}","address":"10.0.0.2","server_port":8388}}]}}"#
        );
        let mode = super::parse_ss_inbound_config(json.as_bytes()).unwrap();
        assert!(matches!(mode, SsInboundMode::Ss2022Relay(_)));

        // Rust 旧形：destinations[] → relay（既有行为不回归）
        let json = format!(
            r#"{{"method":"2022-blake3-aes-128-gcm","password":"{psk}",
                "destinations":[{{"password":"{psk}","server":"10.0.0.3","server_port":8388}}]}}"#
        );
        let mode = super::parse_ss_inbound_config(json.as_bytes()).unwrap();
        let SsInboundMode::Ss2022Relay(relay) = &mode else {
            panic!("destinations[] legacy form should stay relay");
        };
        assert_eq!(relay.destinations_count(), 1);
        let _ = Address::Domain(String::new()); // 类型锚定
    }

    /// ss2022：users[] 无 address 时绝不误判 relay（回归防护）。
    #[test]
    fn parse_ss2022_inbound_config_users_without_address_stays_multi() {
        let psk = "EREREREREREREREREREREA==";
        let json = format!(
            r#"{{"method":"2022-blake3-aes-128-gcm","password":"{psk}",
                "users":[{{"password":"{psk}","port":8388}}]}}"#
        );
        let mode = super::parse_ss_inbound_config(json.as_bytes()).unwrap();
        assert!(matches!(mode, SsInboundMode::Ss2022Multi(_)));
    }

    /// b2e：SS Legacy UDP relay 经 dispatcher（UdpDispatchSession）。
    ///
    /// MarkerUdpDispatch 只有经 dispatch link 才能回标记帧，raw 直连路径
    /// 给不出；回包必须能用发起用户 account 解出标记 payload。
    #[tokio::test]
    async fn ss_udp_dispatch_roundtrip() {
        use xray_proxy_ss::{
            config::MemoryAccount as SsAccount,
            protocol::{decode_udp_packet, encode_udp_packet},
        };

        // 1. SS inbound（单用户 aes-128-gcm）+ serve_ss_udp（dispatch handler）
        let account = SsAccount::from_proto(&xray_proto::xray::proxy::shadowsocks::Account {
            password: "udp-test-pass".into(),
            cipher_type: SsCipherType::Aes128Gcm.as_i32(),
            iv_check: false,
        })
        .unwrap();
        let ib = Arc::new(SsInbound::new(account.clone(), "u@ss.udp"));
        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let handler: Arc<dyn xray_app_dispatcher::DispatchHandler> =
            Arc::new(MarkerUdpDispatch { marker: b"ss-via-dispatch" });
        let ib_clone = Arc::clone(&ib);
        tokio::spawn(async move {
            let _ =
                serve_ss_udp(Arc::new(relay), ib_clone, handler, test_plugin_ctx("shadowsocks"))
                    .await;
        });

        // 2. client：encode 一个 UDP 包发给 relay（目标任意，dispatch 标记 handler 不打真实包）
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let packet =
            encode_udp_packet(&account, &Address::IPv4(Ipv4Addr::LOCALHOST), 53, b"ping").unwrap();
        client.send_to(&packet, relay_addr).await.unwrap();

        // 3. 收回包并解密（发起用户 account 可解出标记 payload）
        let mut rbuf = vec![0u8; 2048];
        let (n, _from) =
            tokio::time::timeout(std::time::Duration::from_secs(5), client.recv_from(&mut rbuf))
                .await
                .unwrap()
                .unwrap();
        let (_header, data) = decode_udp_packet(ib.validator(), &rbuf[..n]).unwrap();
        assert_eq!(data, b"ss-via-dispatch");
    }

    /// bd zhjhv：SS 同端口 UDP 必须绑**配置的监听地址**、同端口，且 bind 失败
    /// 必须上报（装配期拒启）而不是 `warn` 后继续半启动。
    ///
    /// Go 基准 `app/proxyman/inbound/worker.go:413`
    /// `udp.ListenUDP(ctx, w.address, w.port)` + `Start()` 返回 err。
    #[tokio::test]
    async fn ss_udp_binds_configured_listen_addr_and_fails_visible() {
        let sockopt = xray_transport::sockopt::SocketOptions::default();

        // TCP 的 0 号端口只保证 TCP 空间空闲：UDP 端口空间独立，同号的 UDP 端口可能正被
        // 并行用例/进程占住（PR #809 Test 实锤 EADDRINUSE，bd hmwnk）⇒ AddrInUse 就换一个
        // TCP 端口重来（有界）；其它错误立即上抛，不掩盖。
        const MAX_BIND_ATTEMPTS: u32 = 8;
        let mut attempt = 0;
        let (tcp, udp) = loop {
            attempt += 1;
            let tcp =
                InboundTcpListener::bind("127.0.0.1:0", sockopt.clone()).await.expect("tcp bind");
            match bind_ss_udp(&tcp, None).await {
                Ok(udp) => break (tcp, udp),
                Err(e)
                    if e.kind() == std::io::ErrorKind::AddrInUse && attempt < MAX_BIND_ATTEMPTS =>
                {
                    drop(tcp);
                },
                Err(e) => panic!("ss udp bind（已换 {attempt} 个端口仍失败）: {e}"),
            }
        };
        let tcp_port = tcp.local_addr().expect("tcp local addr").port();
        let bound = udp.local_addr().expect("udp local addr");
        assert_eq!(
            bound.ip(),
            std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
            "UDP 必须跟随配置的 listen（旧实现硬编 0.0.0.0 = 全接口暴露）"
        );
        assert_eq!(bound.port(), tcp_port, "UDP 与 TCP 同端口");
        drop(udp);

        // UDP 端口已被占 ⇒ 必须返回 Err（旧实现只 warn，TCP 照常服务）。
        // 占号 UDP → 绑同号 TCP 假设该端口号在 TCP 空间空闲，而同进程并行用例可能恰好持有同号
        // TCP 端口（PR #764 debug 档 Test 实锤 EADDRINUSE；bd k3yih R6b）⇒ AddrInUse 就换一个
        // UDP 端口重来（有界）；`squat` 一直存活到断言之后。
        const MAX_SQUAT_ATTEMPTS: u32 = 8;
        let mut attempt = 0;
        let (_squat, tcp2) = loop {
            let squat = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.expect("squat udp");
            let squat_port = squat.local_addr().unwrap().port();
            attempt += 1;
            match InboundTcpListener::bind(&format!("127.0.0.1:{squat_port}"), sockopt.clone())
                .await
            {
                Ok(tcp2) => break (squat, tcp2),
                Err(e)
                    if e.kind() == std::io::ErrorKind::AddrInUse
                        && attempt < MAX_SQUAT_ATTEMPTS =>
                {
                    drop(squat);
                },
                Err(e) => panic!(
                    "tcp bind on squatted port（TCP/UDP 端口空间独立）: {e:?}（已尝试 {attempt}/{MAX_SQUAT_ATTEMPTS} 个端口）"
                ),
            }
        };
        let err = bind_ss_udp(&tcp2, None)
            .await
            .err()
            .expect("UDP bind 失败必须上抛（fail-visible），不得静默禁用 UDP relay");
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::AddrInUse,
            "占用端口上的 UDP bind 应以 AddrInUse 失败（按语义而非文案判别），实际: {err}"
        );
    }

    /// parse_reality_config：privateKey/shortIds/dest 双形态/默认值。
    #[test]
    fn parse_reality_config_full_fields() {
        use base64::Engine as _;
        let key = [7u8; 32];
        let key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key);
        let json = serde_json::json!({
            "privateKey": key_b64,
            "serverNames": ["example.com"],
            "shortIds": ["", "0123456789abcdef"],
            "target": "example.com:443",
            "xver": 1,
            // maxTimeDiff 单位毫秒（Go `time.Duration(c.MaxTimeDiff) * time.Millisecond`）。
            // 30000 ms = 30s → 转秒后 30。
            "maxTimeDiff": 30000
        });
        let settings = xray_transport::dialer::StreamSettings {
            security: "reality".to_string(),
            security_json: Some(json),
            ..xray_transport::dialer::StreamSettings::tcp()
        };
        let cfg = parse_reality_config(&settings).unwrap();
        assert_eq!(cfg.server_private_key, key);
        assert_eq!(cfg.server_names, vec!["example.com".to_string()]);
        assert_eq!(cfg.short_ids.len(), 2);
        assert_eq!(cfg.short_ids[0], [0u8; 8]);
        assert_eq!(cfg.short_ids[1][0], 0x01);
        assert_eq!(cfg.fallback_dest, "example.com:443");
        assert_eq!(cfg.xver, 1);
        assert_eq!(cfg.max_diff, 30);
    }

    #[test]
    fn parse_reality_config_port_dest_and_defaults() {
        use base64::Engine as _;
        let key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);
        // dest 为 int 端口 → localhost:port；缺省 xver=0/maxTimeDiff=0（Go 兼容：禁用时间窗）。
        // 257w 后 serverNames/shortIds 均为必填（Go :94/:135 拒启），fixture 显式给出。
        let json = serde_json::json!({
            "privateKey": key_b64,
            "serverNames": ["a.example.com"],
            "shortIds": ["01"],
            "dest": 8443
        });
        let settings = xray_transport::dialer::StreamSettings {
            security: "reality".to_string(),
            security_json: Some(json),
            ..xray_transport::dialer::StreamSettings::tcp()
        };
        let cfg = parse_reality_config(&settings).unwrap();
        assert_eq!(cfg.fallback_dest, "localhost:8443");
        assert_eq!(cfg.xver, 0);
        assert_eq!(cfg.max_diff, 0);
        // 左对齐补零（Go hex.Decode → make([]byte,8)）："01" → [0x01,0,...]
        assert_eq!(cfg.short_ids, vec![[0x01, 0, 0, 0, 0, 0, 0, 0]]);
    }

    #[test]
    fn parse_reality_config_rejects_missing_key() {
        let settings = xray_transport::dialer::StreamSettings {
            security: "reality".to_string(),
            security_json: Some(serde_json::json!({"serverNames": ["a.com"]})),
            ..xray_transport::dialer::StreamSettings::tcp()
        };
        assert!(parse_reality_config(&settings).is_err());
    }

    /// bd b62b5 能力矩阵：默认 rustls acceptor + mldsa65Seed → 拒启（签名输入
    /// 含 ServerHello，rustls cert 在 SH 之前定），文案点名 serverAcceptor=btls
    /// 出路 + mldsa65Verify 连带（bd mxxzi 语义保留）。
    #[test]
    fn parse_reality_config_rejects_mldsa65_seed() {
        use base64::Engine as _;
        let key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);
        let json = serde_json::json!({
            "privateKey": key_b64,
            "serverNames": ["a.com"],
            "shortIds": ["01"],
            "mldsa65Seed": "deadbeef00000000000000000000000000000000000000000000000000000000",
        });
        let settings = xray_transport::dialer::StreamSettings {
            security: "reality".to_string(),
            security_json: Some(json),
            ..xray_transport::dialer::StreamSettings::tcp()
        };
        let err = parse_reality_config(&settings).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("mldsa65Seed"), "must name the key, got: {msg}");
        assert!(
            msg.contains("serverAcceptor") && msg.contains("btls"),
            "must point at the btls acceptor, got: {msg}"
        );
        assert!(
            msg.contains("remove mldsa65Seed") && msg.contains("mldsa65Verify"),
            "must give a way out (drop the key / drop client-side mldsa65Verify), got: {msg}"
        );
    }

    /// bd b62b5：btls acceptor + mldsa65Seed = 服务端 ML-DSA-65 签发路径，
    /// 解析按 Go transport_security.go:154-161（base64 RawURL + 32B）。
    #[test]
    fn parse_reality_config_accepts_mldsa65_seed_with_btls() {
        use base64::Engine as _;
        let key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);
        let seed_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0xabu8; 32]);
        let json = serde_json::json!({
            "privateKey": key_b64,
            "serverNames": ["a.com"],
            "shortIds": ["01"],
            "serverAcceptor": "btls",
            "mldsa65Seed": seed_b64,
        });
        let settings = xray_transport::dialer::StreamSettings {
            security: "reality".to_string(),
            security_json: Some(json),
            ..xray_transport::dialer::StreamSettings::tcp()
        };
        let cfg = parse_reality_config(&settings).unwrap();
        assert_eq!(cfg.mldsa65_seed, Some(vec![0xabu8; 32]));
    }

    /// Go transport_security.go:155-157：mldsa65Seed 与 privateKey 同值硬错。
    #[test]
    fn parse_reality_config_rejects_mldsa65_seed_same_as_private_key() {
        use base64::Engine as _;
        let key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);
        let json = serde_json::json!({
            "privateKey": key_b64,
            "serverNames": ["a.com"],
            "shortIds": ["01"],
            "serverAcceptor": "btls",
            "mldsa65Seed": key_b64,
        });
        let settings = xray_transport::dialer::StreamSettings {
            security: "reality".to_string(),
            security_json: Some(json),
            ..xray_transport::dialer::StreamSettings::tcp()
        };
        let err = parse_reality_config(&settings).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("can not be the same value"),
            "Go same-value guard must fire, got: {msg}"
        );
    }

    /// Go transport_security.go:158-161：mldsa65Seed 必须 base64 RawURL 解码为
    /// 恰 32B；非 32B（如 24B）拒启。
    #[test]
    fn parse_reality_config_rejects_mldsa65_seed_bad_length() {
        use base64::Engine as _;
        let key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);
        let bad_seed = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0xabu8; 24]);
        let json = serde_json::json!({
            "privateKey": key_b64,
            "serverNames": ["a.com"],
            "shortIds": ["01"],
            "serverAcceptor": "btls",
            "mldsa65Seed": bad_seed,
        });
        let settings = xray_transport::dialer::StreamSettings {
            security: "reality".to_string(),
            security_json: Some(json),
            ..xray_transport::dialer::StreamSettings::tcp()
        };
        let err = parse_reality_config(&settings).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("invalid \"mldsa65Seed\""), "length guard must fire, got: {msg}");
    }

    /// bd mxxzi：limitFallback* 由「拒启」改为「接受 + WARN 一次」——Go 只把值拷进
    /// `reality.Config`（reality/config.go:45-54），全仓无读者 ⇒ 限速在 Go 同样不生效。
    /// 断言：①解析成功（不再拦 Go 配置）；②该键进 WARN 名单（解析点据此发一次 warn）；
    /// ③类型错仍硬错。
    #[test]
    fn parse_reality_config_accepts_inert_limit_fallback() {
        use base64::Engine as _;
        let key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);
        for (key, val) in [
            ("limitFallbackUpload", serde_json::json!({ "afterBytes": 1024 })),
            ("limitFallbackDownload", serde_json::json!({ "bytesPerSec": 8 })),
        ] {
            let mut json = serde_json::json!({
                "privateKey": key_b64,
                "serverNames": ["a.com"],
                "shortIds": ["01"],
                "target": "example.com:443",
            });
            json[key] = val;
            let settings = xray_transport::dialer::StreamSettings {
                security: "reality".to_string(),
                security_json: Some(json.clone()),
                ..xray_transport::dialer::StreamSettings::tcp()
            };
            parse_reality_config(&settings)
                .unwrap_or_else(|e| panic!("{key} must now be accepted, got: {e}"));
            assert_eq!(inert_reality_keys(&json).expect("keys"), vec![key]);
        }
        // 类型错（非对象）仍硬错。
        assert!(
            inert_reality_keys(&serde_json::json!({"limitFallbackUpload": true})).is_err(),
            "non-object limitFallback must stay rejected"
        );
    }

    /// t38j：空/缺失 serverNames 拒启（Go transport_security.go:94-96）。
    #[test]
    fn parse_reality_config_rejects_empty_server_names() {
        use base64::Engine as _;
        let key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);
        for names in [serde_json::json!([]), serde_json::json!("not-an-array")] {
            let json = serde_json::json!({
                "privateKey": key_b64,
                "serverNames": names,
                "shortIds": ["01"],
            });
            let settings = xray_transport::dialer::StreamSettings {
                security: "reality".to_string(),
                security_json: Some(json),
                ..xray_transport::dialer::StreamSettings::tcp()
            };
            let err = parse_reality_config(&settings).unwrap_err();
            assert!(
                err.to_string().contains("serverNames"),
                "expected empty serverNames error, got: {err}"
            );
        }
    }

    /// 257w：shortIds 三重硬错（Go transport_security.go:135-147）——空数组/
    /// 过长/奇数或非法 hex 均拒启；非字符串项同拒。
    #[test]
    fn parse_reality_config_rejects_bad_short_ids() {
        use base64::Engine as _;
        let key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);
        let cases = [
            serde_json::json!([]),                     // 空数组
            serde_json::json!(["0123456789abcdef00"]), // >16 字符
            serde_json::json!(["abc"]),                // 奇数长度
            serde_json::json!(["zz"]),                 // 非法 hex
            serde_json::json!([42]),                   // 非字符串项
        ];
        for short_ids in cases {
            let json = serde_json::json!({
                "privateKey": key_b64,
                "serverNames": ["a.com"],
                "shortIds": short_ids,
            });
            let settings = xray_transport::dialer::StreamSettings {
                security: "reality".to_string(),
                security_json: Some(json),
                ..xray_transport::dialer::StreamSettings::tcp()
            };
            let err = parse_reality_config(&settings).unwrap_err();
            assert!(err.to_string().contains("shortIds"), "expected shortIds error, got: {err}");
        }
    }

    /// 票 037f：Go 有 Rust 无的 realitySettings 键——有意图值配置层硬错指名键；
    /// 关闭值/缺省放行（Go 兼容配置不破）。
    #[test]
    fn parse_reality_config_rejects_unsupported_go_keys() {
        use base64::Engine as _;
        let key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);
        // 有意图值 → 拒，文案指名键。（dest 仅在 target 缺席时被读取，
        // dest case 需移除基底 target。）
        let build = |extra: &serde_json::Value, drop_target: bool| {
            let mut obj = serde_json::json!({
                "privateKey": key_b64,
                "serverNames": ["a.com"],
                "shortIds": ["ab"],
                "target": "example.com:443",
            });
            {
                let base = obj.as_object_mut().expect("object literal");
                if drop_target {
                    base.remove("target");
                }
                if let Some(patch) = extra.as_object() {
                    for (k, v) in patch {
                        base.insert(k.clone(), v.clone());
                    }
                }
            }
            xray_transport::dialer::StreamSettings {
                security: "reality".to_string(),
                security_json: Some(obj),
                ..xray_transport::dialer::StreamSettings::tcp()
            }
        };
        let cases: Vec<(serde_json::Value, &str, bool)> = vec![
            (serde_json::json!({ "show": true }), "show", false),
            (serde_json::json!({ "masterKeyLog": "keys.log" }), "masterKeyLog", false),
            (serde_json::json!({ "type": "unix" }), "type", false),
            (serde_json::json!({ "target": "@@reality-fallback" }), "unix socket", false),
            (serde_json::json!({ "dest": "/run/reality.sock" }), "unix socket", true),
        ];
        for (extra, needle, drop_target) in cases {
            let err = parse_reality_config(&build(&extra, drop_target))
                .err()
                .unwrap_or_else(|| panic!("case {needle:?}: must reject, got Ok"));
            assert!(err.to_string().contains(needle), "expected error naming {needle}, got: {err}");
        }

        // 关闭值/缺省/「Go 亦 inert」→ 放行（Go 兼容配置零回归）。
        for extra in [
            serde_json::json!({ "show": false }),
            serde_json::json!({ "masterKeyLog": "none" }),
            serde_json::json!({ "limitFallbackUpload": { "afterBytes": 1024 } }),
            serde_json::json!({ "limitFallbackDownload": {} }),
            serde_json::json!({ "type": "tcp" }),
            serde_json::json!({}),
        ] {
            parse_reality_config(&build(&extra, false))
                .unwrap_or_else(|e| panic!("closed/absent values must pass, got: {e}"));
        }
    }
    use xray_proxy_freedom::make_freedom_dial_fn;
    use xray_proxy_socks::protocol::{ATYP_DOMAIN, ATYP_IPV4};

    /// 端到端：SOCKS5 client → SOCKS5 inbound → freedom outbound → echo server。
    #[tokio::test]
    async fn socks5_inbound_to_freedom_outbound_e2e() {
        // 1. 起 echo server
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        // 2. 配置 dispatcher：freedom outbound → SimpleOhm default
        let ohm = Arc::new(SimpleOhm::new());
        let dial_fn = make_freedom_dial_fn();
        let bridge =
            std::sync::Arc::new(xray_app_dispatcher::default::DialBridge::new("freedom", dial_fn))
                as std::sync::Arc<dyn xray_app_dispatcher::DispatchHandler>;
        ohm.set_default(bridge);

        // 3. 起 SOCKS5 inbound
        let socks_listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let socks_addr = socks_listener.local_addr().unwrap();
        let config = Arc::new(ServerConfig::default());
        let ohm_clone = Arc::clone(&ohm);
        tokio::spawn(async move {
            // socks 入站生产栈（bd q2crg 起即 socks + HTTP 复合）
            let _ = serve_mixed(
                socks_listener,
                ohm_clone,
                config,
                Arc::new(HttpServerConfig::default()),
                None,
                std::time::Duration::from_secs(300),
                test_plugin_ctx("socks"),
            )
            .await;
        });

        // 4. SOCKS5 client：连 socks5 → handshake → 请求 echo server → 写数据 → 读 echo
        let mut client = TcpStream::connect(socks_addr).await.unwrap();
        // 握手：版本 5，1 method，no-auth(0)
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00], "server should select no-auth");

        // 请求 CONNECT echo_addr（IPv4）
        let ip = echo_addr.ip();
        assert!(ip.is_ipv4(), "echo addr should be ipv4");
        let ipv4_bytes = match ip {
            std::net::IpAddr::V4(v4) => v4.octets(),
            _ => unreachable!(),
        };
        let port_bytes = echo_addr.port().to_be_bytes();
        let mut req = vec![0x05, 0x01, 0x00, ATYP_IPV4];
        req.extend_from_slice(&ipv4_bytes);
        req.extend_from_slice(&port_bytes);
        client.write_all(&req).await.unwrap();

        // 读 CONNECT 成功响应（10 字节）
        let mut connect_resp = [0u8; 10];
        client.read_exact(&mut connect_resp).await.unwrap();
        assert_eq!(connect_resp[1], 0x00, "CONNECT should succeed");

        // 5. 发数据 + 读 echo
        let payload = b"hello socks5 proxy!";
        client.write_all(payload).await.unwrap();

        let mut got = vec![0u8; payload.len()];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, payload, "should receive echo through proxy");
    }

    /// 4vkp：socks 独立入站 TCP 裸流接 readv（InboundConnMeta::into_link_io
    /// TcpStream 分支）。单缓冲阶段（current=1）读满 8KB 扩到 2 后，一次
    /// read_multi_buffer 把剩余 16KB 聚合进 2 个缓冲——对齐 Go NewReader
    /// syscall.Conn → ReadVReader 分支。若回退 new_reader（顺序读），第二读
    /// 只能拿单缓冲 8KB，第二组断言失败。
    #[tokio::test]
    async fn socks_tcp_inbound_reader_aggregates_payload_single_read() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let client = tokio::spawn(async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            // 3 个满缓冲：首读必读满 8192 → IsFull 扩容分支确定性触发
            s.write_all(&vec![0xABu8; 8192 * 3]).await.unwrap();
            s.shutdown().await.unwrap();
        });

        let (sock, _) = listener.accept().await.unwrap();
        let (mut reader, _writer) = sock.into_link_io();

        let mb =
            tokio::time::timeout(std::time::Duration::from_secs(5), reader.read_multi_buffer())
                .await
                .expect("read timeout")
                .expect("read ok");
        assert_eq!(mb.len(), 8192, "首读（current=1）单缓冲");

        let mb =
            tokio::time::timeout(std::time::Duration::from_secs(5), reader.read_multi_buffer())
                .await
                .expect("read timeout")
                .expect("read ok");
        assert_eq!(mb.len(), 16 * 1024, "第二读应单次 readv 聚合 2 缓冲");
        assert_eq!(mb.buffer_count(), 2);

        let mb =
            tokio::time::timeout(std::time::Duration::from_secs(5), reader.read_multi_buffer())
                .await
                .expect("read timeout")
                .expect("read ok");
        assert!(mb.is_empty(), "对端 shutdown → EOF 空 MultiBuffer");
        client.await.unwrap();
    }

    /// 4vkp：分片到达边界不回归——残片先到时 reader 立即短读返回已到达字节
    /// （不等满缓冲），后续分片按到达序完整重组（readv 短读语义）。
    #[tokio::test]
    async fn socks_tcp_inbound_reader_fragmented_arrival_boundary() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let client = tokio::spawn(async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(b"HEADA").await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            s.write_all(b"YLOAD-BYTES").await.unwrap();
            s.shutdown().await.unwrap();
        });

        let (sock, _) = listener.accept().await.unwrap();
        let (mut reader, _writer) = sock.into_link_io();

        let mb =
            tokio::time::timeout(std::time::Duration::from_secs(5), reader.read_multi_buffer())
                .await
                .expect("read timeout")
                .expect("read ok");
        assert_eq!(mb.to_vec(), b"HEADA", "残片短读：只返回已到达字节");

        let mb =
            tokio::time::timeout(std::time::Duration::from_secs(5), reader.read_multi_buffer())
                .await
                .expect("read timeout")
                .expect("read ok");
        assert_eq!(mb.to_vec(), b"YLOAD-BYTES", "后续分片按序完整到达");

        let mb =
            tokio::time::timeout(std::time::Duration::from_secs(5), reader.read_multi_buffer())
                .await
                .expect("read timeout")
                .expect("read ok");
        assert!(mb.is_empty(), "EOF 空 MultiBuffer");
        client.await.unwrap();
    }

    /// 端到端：VLESS client（tcp+reality 出站）→ serve_reality_vless → freedom → echo。
    /// 同时验证 Invalid（非 REALITY 客户端）→ fallback dest 透明转发。
    #[tokio::test]
    async fn vless_reality_inbound_e2e() {
        // rustls 全局 provider（并行测试只装一次）
        static PROVIDER: std::sync::Once = std::sync::Once::new();
        PROVIDER.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
        use base64::Engine as _;
        use xray_proxy_vless::encoding::{
            VlessCommand,
            client::{decode_response_header, encode_request_header},
        };
        use xray_transport::{
            dialer::{StreamSettings, dial_with_settings},
            sockopt::SocketOptions,
        };

        // 1. echo server（VLESS 数据目标）
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        // 2. freedom outbound → SimpleOhm
        let ohm = Arc::new(SimpleOhm::new());
        let bridge = Arc::new(xray_app_dispatcher::default::DialBridge::new(
            "freedom",
            make_freedom_dial_fn(),
        )) as Arc<dyn xray_app_dispatcher::DispatchHandler>;
        ohm.set_default(bridge);

        // 3. validator（test UUID）
        let validator = Arc::new(VlessMemoryValidator::new());
        let test_uuid = UUID::parse("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap();
        let proto_account = VlessProtoAccount {
            id: "b831381d-6324-4d53-ad4f-8cda48b30811".to_string(),
            ..Default::default()
        };
        let account = VlessMemoryAccount::from_proto_account(&proto_account).unwrap();
        validator.add(VlessMemoryUser::new("e2e-user", 0, account)).unwrap();

        // 4. serve_reality_vless
        let server_secret = x25519_dalek::StaticSecret::from([0x99u8; 32]);
        let server_public = x25519_dalek::PublicKey::from(&server_secret);
        let short_id = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let reality_cfg = RealityInboundConfig {
            server_private_key: server_secret.to_bytes(),
            // 客户端 SNI=reality.local（下方 settings），白名单含它 → SNI 门放行。
            server_names: vec!["reality.local".to_string()],
            short_ids: vec![short_id],
            max_diff: 43200,
            fallback_dest: format!("127.0.0.1:{}", echo_addr.port()),
            xver: 0,
            min_client_ver: Vec::new(),
            max_client_ver: Vec::new(),
            max_useless_records: xray_reality::MaxUselessRecordsSetting::Disabled,
            server_acceptor: xray_reality::ServerAcceptorSetting::Rustls,
            mldsa65_seed: None,
        };
        let rl = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let rl_addr = rl.local_addr().unwrap();
        let ohm_c = Arc::clone(&ohm);
        let val_c = Arc::clone(&validator) as Arc<dyn VlessValidator>;
        tokio::spawn(async move {
            let _ = serve_reality_vless(
                rl,
                ohm_c,
                val_c,
                reality_cfg,
                None,
                std::sync::Arc::new(xray_frame::PluginContext::for_plugin("vless-reality-test")),
            )
            .await;
        });

        // 5. client：tcp+reality dial → VLESS 请求 → echo 回读
        let _ = xray_transport_tcp::register::register_dialer();
        let mut settings = StreamSettings::tcp();
        settings.security = "reality".to_string();
        settings.security_json = Some(serde_json::json!({
            "serverName": "reality.local",
            "publicKey": base64::engine::general_purpose::STANDARD.encode(server_public.to_bytes()),
            "shortId": hex::encode(short_id),
            "fingerprint": "chrome"
        }));
        let dest = Destination::tcp(
            Address::IPv4(std::net::Ipv4Addr::LOCALHOST),
            Port::new(rl_addr.port()),
        );
        let mut conn = dial_with_settings("tcp", &dest, &SocketOptions::default(), &settings)
            .await
            .expect("tcp+reality dial should succeed");

        // VLESS 请求头（TCP → echo）
        encode_request_header(
            &mut conn,
            0,
            &test_uuid,
            VlessCommand::Tcp,
            Some(&Address::IPv4(std::net::Ipv4Addr::LOCALHOST)),
            Some(echo_addr.port()),
            &Default::default(),
        )
        .await
        .unwrap();
        let _ = decode_response_header(&mut conn, 0).await.unwrap();

        let payload = b"hello vless+reality!";
        conn.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        conn.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, payload, "vless over reality should echo");
    }

    /// F3（bd 8q0d）：REALITY 入站 `tcpSettings.header` 伪装头接线回归。
    ///
    /// 装配处 `with_header_auth` 注入 → serve_reality_vless 读 `header_auth()`
    /// → Verified 后对 reality 解包流套 `maybe_wrap_server`（Go hub.go:106-120
    /// `authConfig.Server` 套在 `reality.Server` 之后）。客户端对称 `wrap_client`
    /// 首写前置伪装 GET。
    ///
    /// 修前行为：服务端把伪装 GET 字节直接喂 VLESS 解析（首字节 'G' 非合法
    /// VLESS version）→ 请求头解码失败连接被关 → `decode_response_header`
    /// 读 EOF，本测试红。
    #[tokio::test]
    async fn vless_reality_inbound_applies_tcp_header_auth() {
        // rustls 全局 provider（并行测试只装一次）
        static PROVIDER: std::sync::Once = std::sync::Once::new();
        PROVIDER.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
        use base64::Engine as _;
        use xray_proxy_vless::encoding::{
            VlessCommand,
            client::{decode_response_header, encode_request_header},
        };
        use xray_transport::{
            dialer::{StreamSettings, dial_with_settings},
            sockopt::SocketOptions,
        };

        // 1. echo server（VLESS 数据目标）
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = match echo_listener.accept().await {
                Ok(v) => v,
                Err(_) => return,
            };
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        // 2. freedom outbound → SimpleOhm
        let ohm = Arc::new(SimpleOhm::new());
        let bridge = Arc::new(xray_app_dispatcher::default::DialBridge::new(
            "freedom",
            make_freedom_dial_fn(),
        )) as Arc<dyn xray_app_dispatcher::DispatchHandler>;
        ohm.set_default(bridge);

        // 3. validator（test UUID）
        let validator = Arc::new(VlessMemoryValidator::new());
        let test_uuid = UUID::parse("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap();
        let proto_account = VlessProtoAccount {
            id: "b831381d-6324-4d53-ad4f-8cda48b30811".to_string(),
            ..Default::default()
        };
        let account = VlessMemoryAccount::from_proto_account(&proto_account).unwrap();
        validator.add(VlessMemoryUser::new("e2e-user", 0, account)).unwrap();

        // 4. serve_reality_vless + tcpSettings.header（默认 chrome 伪装请求）
        let server_secret = x25519_dalek::StaticSecret::from([0x42u8; 32]);
        let server_public = x25519_dalek::PublicKey::from(&server_secret);
        let short_id = [2u8, 4, 6, 8, 1, 3, 5, 7];
        let reality_cfg = RealityInboundConfig {
            server_private_key: server_secret.to_bytes(),
            // 客户端 SNI=reality.local（下方 settings），白名单含它 → SNI 门放行。
            server_names: vec!["reality.local".to_string()],
            short_ids: vec![short_id],
            max_diff: 43200,
            fallback_dest: format!("127.0.0.1:{}", echo_addr.port()),
            xver: 0,
            min_client_ver: Vec::new(),
            max_client_ver: Vec::new(),
            max_useless_records: xray_reality::MaxUselessRecordsSetting::Disabled,
            server_acceptor: xray_reality::ServerAcceptorSetting::Rustls,
            mldsa65_seed: None,
        };
        let header_json = serde_json::json!({"header": {"type": "http"}});
        let server_auth =
            xray_transport::headers::conn::auth_from_json(Some(&header_json)).unwrap().unwrap();
        let rl = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap()
        .with_header_auth(Some(server_auth));
        let rl_addr = rl.local_addr().unwrap();
        let ohm_c = Arc::clone(&ohm);
        let val_c = Arc::clone(&validator) as Arc<dyn VlessValidator>;
        tokio::spawn(async move {
            let _ = serve_reality_vless(
                rl,
                ohm_c,
                val_c,
                reality_cfg,
                None,
                std::sync::Arc::new(xray_frame::PluginContext::for_plugin("vless-reality-test")),
            )
            .await;
        });

        // 5. client：tcp+reality dial → wrap_client（首写前置伪装 GET）→ VLESS 请求 → echo
        let _ = xray_transport_tcp::register::register_dialer();
        let mut settings = StreamSettings::tcp();
        settings.security = "reality".to_string();
        settings.security_json = Some(serde_json::json!({
            "serverName": "reality.local",
            "publicKey": base64::engine::general_purpose::STANDARD.encode(server_public.to_bytes()),
            "shortId": hex::encode(short_id),
            "fingerprint": "chrome"
        }));
        let dest = Destination::tcp(
            Address::IPv4(std::net::Ipv4Addr::LOCALHOST),
            Port::new(rl_addr.port()),
        );
        let conn = dial_with_settings("tcp", &dest, &SocketOptions::default(), &settings)
            .await
            .expect("tcp+reality dial should succeed");
        let client_auth =
            xray_transport::headers::conn::auth_from_json(Some(&header_json)).unwrap().unwrap();
        let mut conn = xray_transport::headers::conn::wrap_client(conn, &client_auth);

        encode_request_header(
            &mut conn,
            0,
            &test_uuid,
            VlessCommand::Tcp,
            Some(&Address::IPv4(std::net::Ipv4Addr::LOCALHOST)),
            Some(echo_addr.port()),
            &Default::default(),
        )
        .await
        .unwrap();
        let _ = decode_response_header(&mut conn, 0).await.unwrap();

        let payload = b"hello vless+reality+header!";
        conn.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        conn.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, payload, "vless over reality with tcpSettings.header should echo");
    }

    /// 39824 修 A 回归共享脚手架：REALITY+vision 入站（serve_reality_vless，
    /// 修 A 三件套：dup + RecordFramer + raw 通道）+ capture 型 echo + flow=XRV
    /// validator + 已完成 REALITY 握手的客户端连接 + 客户端侧裸流克隆
    /// （Go 客户端 UnwrapRawConn 后的 rawConn 形态）。
    #[allow(clippy::type_complexity)] // 测试脚手架元组
    async fn spawn_reality_vision_harness() -> (
        Box<dyn xray_transport::connection::Connection>,
        tokio::net::TcpStream,
        u16,
        std::sync::Arc<parking_lot::Mutex<Vec<u8>>>,
        UUID,
    ) {
        static PROVIDER: std::sync::Once = std::sync::Once::new();
        PROVIDER.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
        use base64::Engine as _;
        use xray_transport::dialer::StreamSettings;

        // 1. capture 型 echo（记录收到的全部字节）
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        let received = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let received_c = Arc::clone(&received);
        tokio::spawn(async move {
            let Ok((mut sock, _)) = echo_listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 4096];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => received_c.lock().extend_from_slice(&buf[..n]),
                }
            }
        });

        // 2. freedom outbound → SimpleOhm
        let ohm = Arc::new(SimpleOhm::new());
        let bridge = Arc::new(xray_app_dispatcher::default::DialBridge::new(
            "freedom",
            make_freedom_dial_fn(),
        )) as Arc<dyn xray_app_dispatcher::DispatchHandler>;
        ohm.set_default(bridge);

        // 3. validator（flow=xtls-rprx-vision 账号）
        let validator = Arc::new(VlessMemoryValidator::new());
        let test_uuid = UUID::parse("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap();
        let proto_account = VlessProtoAccount {
            id: "b831381d-6324-4d53-ad4f-8cda48b30811".to_string(),
            flow: xray_proxy_vless::FLOW_XRV.to_string(),
            ..Default::default()
        };
        let account = VlessMemoryAccount::from_proto_account(&proto_account).unwrap();
        validator.add(VlessMemoryUser::new("vision-user", 0, account)).unwrap();

        // 4. serve_reality_vless（options=Some → Verified 分支置 outer_tls13）
        let server_secret = x25519_dalek::StaticSecret::from([0x42u8; 32]);
        let server_public = x25519_dalek::PublicKey::from(&server_secret);
        let short_id = [4u8, 3, 9, 8, 2, 7, 1, 6];
        let reality_cfg = RealityInboundConfig {
            server_private_key: server_secret.to_bytes(),
            server_names: vec!["reality.local".to_string()],
            short_ids: vec![short_id],
            max_diff: 43200,
            fallback_dest: format!("127.0.0.1:{echo_port}"),
            xver: 0,
            min_client_ver: Vec::new(),
            max_client_ver: Vec::new(),
            max_useless_records: xray_reality::MaxUselessRecordsSetting::Disabled,
            server_acceptor: xray_reality::ServerAcceptorSetting::Rustls,
            mldsa65_seed: None,
        };
        let rl = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let rl_addr = rl.local_addr().unwrap();
        let ohm_c = Arc::clone(&ohm);
        let val_c = Arc::clone(&validator) as Arc<dyn VlessValidator>;
        tokio::spawn(async move {
            let _ = serve_reality_vless(
                rl,
                ohm_c,
                val_c,
                reality_cfg,
                Some(xray_proxy_vless::VlessInboundOptions::default()),
                std::sync::Arc::new(xray_frame::PluginContext::for_plugin("vless-reality-test")),
            )
            .await;
        });

        // 5. 客户端：TCP 连接 → 握手前 dup 裸流克隆（Go 客户端
        // switchToDirectCopy 的 rawConn 等价物）→ REALITY over u_client 指纹
        let mut settings = StreamSettings::tcp();
        settings.security = "reality".to_string();
        settings.security_json = Some(serde_json::json!({
            "serverName": "reality.local",
            "publicKey": base64::engine::general_purpose::STANDARD.encode(server_public.to_bytes()),
            "shortId": hex::encode(short_id),
            "fingerprint": "chrome"
        }));
        let tcp = tokio::net::TcpStream::connect(rl_addr).await.unwrap();
        let raw_dup = xray_transport::connection::dup_tcp_stream(&tcp)
            .expect("dup_tcp_stream must succeed on a fresh loopback socket");
        let conn = xray_transport::connection::TcpConnection::new(tcp);
        let reality_conn = xray_reality::register::handshake_over(Box::new(conn), &settings)
            .await
            .expect("reality handshake should succeed");
        (reality_conn, raw_dup, echo_port, received, test_uuid)
    }

    /// 轮询等待 capture echo 收到目标字节（超时 panic，附已收内容）。
    async fn wait_for_echo_received(received: &Arc<parking_lot::Mutex<Vec<u8>>>, needle: &[u8]) {
        for _ in 0..100 {
            if received.lock().windows(needle.len()).any(|w| w == needle) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!(
            "echo never received expected bytes; got: {}",
            String::from_utf8_lossy(&received.lock())
        );
    }

    /// 构造完整 TLS app-data record（客户端内层 0x17 批次）。
    fn build_vision_app_record(payload: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(payload.len() + 5);
        buf.extend_from_slice(&[0x17, 0x03, 0x03]);
        buf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        buf.extend_from_slice(payload);
        buf
    }

    /// 39824 修 A 回归（debugger 阶段 tmp_repro_no_raw_channel_dies_on_client_splice
    /// 的正向化）：REALITY+vision 入站必须提供裸流通道。Go 形态客户端在安全层
    /// 内发 [UUID Continue 帧][DIRECT 帧] 后切裸 socket 直写（Go proxy.go
    /// switchToDirectCopy：UnwrapRawConn + rawConn.Write）——服务端必须经 raw
    /// 通道把裸字节送达目标。修复前装配（无 dup/framer/raw）：裸字节被 rustls
    /// 当下一条隧道记录 AEAD 解密 → fatal bad_record_mac 断链，目标永远收不到
    /// （公网 :39824 下载 0.0 的第一现场）。
    #[tokio::test]
    async fn reality_vision_inbound_delivers_raw_upstream_after_client_direct() {
        use rand::SeedableRng;
        use xray_proxy_vless::encryption::vision::{DEFAULT_PADDING_SEED, xtls_padding};

        let (mut reality_conn, mut raw_dup, echo_port, received, test_uuid) =
            spawn_reality_vision_harness().await;

        // VLESS 请求头（flow=XRV）走外层 REALITY/TLS conn
        let addons = xray_proxy_vless::encoding::EncAddons {
            flow: xray_proxy_vless::FLOW_XRV.to_string(),
            seed: Vec::new(),
        };
        xray_proxy_vless::encoding::client::encode_request_header(
            &mut reality_conn,
            0,
            &test_uuid,
            xray_proxy_vless::encoding::VlessCommand::Tcp,
            Some(&Address::IPv4(std::net::Ipv4Addr::LOCALHOST)),
            Some(echo_port),
            &addons,
        )
        .await
        .unwrap();

        // Go 客户端上行帧序列：首帧 Continue 带 uuid（内层 TLS 批次），随后
        // DIRECT 帧（splice 触发，content 空）
        let first = build_vision_app_record(b"GET / HTTP/1.1\r\n\r\n");
        let mut frame_continue = Vec::new();
        xtls_padding(
            Some(&first),
            xray_proxy_vless::encryption::vision::COMMAND_PADDING_CONTINUE,
            &mut Some(test_uuid.as_bytes().to_vec()),
            true,
            &DEFAULT_PADDING_SEED,
            &mut rand::rngs::StdRng::from_os_rng(),
            &mut frame_continue,
        );
        let mut frame_direct = Vec::new();
        xtls_padding(
            Some(&[]),
            xray_proxy_vless::encryption::vision::COMMAND_PADDING_DIRECT,
            &mut None,
            true,
            &DEFAULT_PADDING_SEED,
            &mut rand::rngs::StdRng::from_os_rng(),
            &mut frame_direct,
        );
        reality_conn.write_all(&frame_continue).await.unwrap();
        reality_conn.write_all(&frame_direct).await.unwrap();
        reality_conn.flush().await.unwrap();

        // 客户端切裸 socket 直写（同一 TCP 连接的 dup 克隆，字节级等价
        // Go rawConn.Write）
        raw_dup.write_all(b"raw-upstream-payload").await.unwrap();
        raw_dup.flush().await.unwrap();

        // 目标必须收到裸写字节（修复前：服务端 AEAD 解密失败断链，收不到）
        wait_for_echo_received(&received, b"raw-upstream-payload").await;
    }

    /// 39824 修 A framer 接线回归：DIRECT 帧 TLS 记录与裸尾背靠背（同/相邻
    /// TCP 段）入站时，记录对齐读把裸尾留在内核缓冲交 raw 通道完整送达——
    /// 修复前 rustls deframer 贪婪 recv 把裸尾拉进 TLS 层（完整记录形态 →
    /// DecryptError 断链；半记录 → 滞留不可达），字节永久丢失（bd jeu9
    /// Linux CI body=0B 形态）。
    #[tokio::test]
    async fn reality_vision_inbound_delivers_coalesced_raw_tail() {
        use rand::SeedableRng;
        use xray_proxy_vless::encryption::vision::{DEFAULT_PADDING_SEED, xtls_padding};

        let (mut reality_conn, mut raw_dup, echo_port, received, test_uuid) =
            spawn_reality_vision_harness().await;

        let addons = xray_proxy_vless::encoding::EncAddons {
            flow: xray_proxy_vless::FLOW_XRV.to_string(),
            seed: Vec::new(),
        };
        xray_proxy_vless::encoding::client::encode_request_header(
            &mut reality_conn,
            0,
            &test_uuid,
            xray_proxy_vless::encoding::VlessCommand::Tcp,
            Some(&Address::IPv4(std::net::Ipv4Addr::LOCALHOST)),
            Some(echo_port),
            &addons,
        )
        .await
        .unwrap();

        let first = build_vision_app_record(b"GET / HTTP/1.1\r\n\r\n");
        let mut frame_continue = Vec::new();
        xtls_padding(
            Some(&first),
            xray_proxy_vless::encryption::vision::COMMAND_PADDING_CONTINUE,
            &mut Some(test_uuid.as_bytes().to_vec()),
            true,
            &DEFAULT_PADDING_SEED,
            &mut rand::rngs::StdRng::from_os_rng(),
            &mut frame_continue,
        );
        let mut frame_direct = Vec::new();
        xtls_padding(
            Some(&[]),
            xray_proxy_vless::encryption::vision::COMMAND_PADDING_DIRECT,
            &mut None,
            true,
            &DEFAULT_PADDING_SEED,
            &mut rand::rngs::StdRng::from_os_rng(),
            &mut frame_direct,
        );
        // DIRECT 帧上线后立即（零 sleep）背靠背裸写两段：TCP 侧帧记录与裸尾
        // 大概率合并/相邻段到达，服务端 framer + raw 通道必须完整保序送达。
        reality_conn.write_all(&frame_continue).await.unwrap();
        reality_conn.write_all(&frame_direct).await.unwrap();
        reality_conn.flush().await.unwrap();
        raw_dup.write_all(b"coalesced-tail-A").await.unwrap();
        raw_dup.write_all(b"coalesced-tail-B").await.unwrap();
        raw_dup.flush().await.unwrap();

        wait_for_echo_received(&received, b"coalesced-tail-A").await;
        wait_for_echo_received(&received, b"coalesced-tail-B").await;
    }

    /// 39436 回归锁定：trojan + tcp + reality inbound 必须走 REALITY 验证路径
    /// （serve_reality_trojan），不得误装配标准 rustls。
    ///
    /// 缺陷形态（修复前）：`spawn_one_inbound` trojan 分支 `security=reality`
    /// 落入 `build_tls_acceptor` → 标准自签证书 TLS——REALITY 客户端证书校验
    /// 必败（"received real certificate"），服务端把 TLS record 当裸 trojan
    /// header 读，`failed to read user hash: peer closed`。VPS 生产实测：
    /// Go 同配置 204+6.19MB/s 通，Rust 回环 dial failed。
    ///
    /// 本测试从函数级复刻该装配（serve_reality_trojan）：REALITY dial →
    /// trojan header → freedom → echo 回环。修复前该函数不存在（编译红）；
    /// 修复后装配层已接线（inbound.rs trojan 分支 security=reality 分派）。
    #[tokio::test]
    async fn trojan_reality_inbound_e2e() {
        static PROVIDER: std::sync::Once = std::sync::Once::new();
        PROVIDER.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
        use base64::Engine as _;
        use xray_proxy_trojan::protocol::{Network as TrojanNetwork, write_request_header};
        use xray_transport::{
            dialer::{StreamSettings, dial_with_settings},
            sockopt::SocketOptions,
        };

        // 1. echo server（trojan 数据目标）
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        // 2. freedom outbound → SimpleOhm
        let ohm = Arc::new(SimpleOhm::new());
        let bridge = Arc::new(xray_app_dispatcher::default::DialBridge::new(
            "freedom",
            make_freedom_dial_fn(),
        )) as Arc<dyn xray_app_dispatcher::DispatchHandler>;
        ohm.set_default(bridge);

        // 3. trojan users（bd hl8q6 形态：共享 validator 由装配/测试侧构造）
        let account = TrojanMemoryAccount::new("trojan-reality-39436-pass");
        let user = TrojanMemoryUser::new("reality-e2e@trojan", 0, account.clone());
        let mut users = HashMap::new();
        users.insert(user.key_hash(), user);
        let trojan_validator =
            build_trojan_validator_shared(&users).expect("build trojan validator");

        // 4. serve_reality_trojan（修复后的装配路径）
        let server_secret = x25519_dalek::StaticSecret::from([0x77u8; 32]);
        let server_public = x25519_dalek::PublicKey::from(&server_secret);
        let short_id = [9u8, 8, 7, 6, 5, 4, 3, 2];
        let reality_cfg = RealityInboundConfig {
            server_private_key: server_secret.to_bytes(),
            // 客户端 SNI=reality.local（下方 settings），白名单含它 → SNI 门放行。
            server_names: vec!["reality.local".to_string()],
            short_ids: vec![short_id],
            max_diff: 43200,
            fallback_dest: format!("127.0.0.1:{}", echo_addr.port()),
            xver: 0,
            min_client_ver: Vec::new(),
            max_client_ver: Vec::new(),
            max_useless_records: xray_reality::MaxUselessRecordsSetting::Disabled,
            server_acceptor: xray_reality::ServerAcceptorSetting::Rustls,
            mldsa65_seed: None,
        };
        let rl = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let rl_addr = rl.local_addr().unwrap();
        let ohm_c = Arc::clone(&ohm);
        tokio::spawn(async move {
            let _ = serve_reality_trojan(
                rl,
                ohm_c,
                trojan_validator,
                None,
                reality_cfg,
                std::time::Duration::from_secs(30),
                None,
            )
            .await;
        });

        // 5. client：tcp+reality dial → trojan header + payload → echo 回读
        let _ = xray_transport_tcp::register::register_dialer();
        let mut settings = StreamSettings::tcp();
        settings.security = "reality".to_string();
        settings.security_json = Some(serde_json::json!({
            "serverName": "reality.local",
            "publicKey": base64::engine::general_purpose::STANDARD.encode(server_public.to_bytes()),
            "shortId": hex::encode(short_id),
            "fingerprint": "chrome"
        }));
        let dest = Destination::tcp(
            Address::IPv4(std::net::Ipv4Addr::LOCALHOST),
            Port::new(rl_addr.port()),
        );
        let mut conn = dial_with_settings("tcp", &dest, &SocketOptions::default(), &settings)
            .await
            .expect("tcp+reality dial should succeed against trojan+reality inbound");

        // trojan 请求头（TCP → echo）+ payload 一次写入
        let mut header = Vec::with_capacity(128);
        write_request_header(
            &mut header,
            &account,
            TrojanNetwork::Tcp,
            &Address::IPv4(std::net::Ipv4Addr::LOCALHOST),
            echo_addr.port(),
        )
        .unwrap();
        let payload = b"hello trojan+reality!";
        header.extend_from_slice(payload);
        conn.write_all(&header).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        conn.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, payload, "trojan over reality should echo");
    }

    #[test]
    fn socks_addr_to_destination_ipv4() {
        let addr = SocksAddr { host: Host::Ipv4(Ipv4Addr::new(1, 2, 3, 4)), port: 8080 };
        let dest = socks_addr_to_destination(&addr, Network::TCP);
        assert!(dest.is_tcp());
        assert_eq!(dest.port(), Port::new(8080));
        match dest.address() {
            Address::IPv4(ip) => assert_eq!(ip.octets(), [1, 2, 3, 4]),
            other => panic!("expected IPv4, got {other:?}"),
        }
    }

    #[test]
    fn socks_addr_to_destination_domain() {
        let addr = SocksAddr { host: Host::Domain("example.com".to_string()), port: 443 };
        let dest = socks_addr_to_destination(&addr, Network::TCP);
        assert_eq!(dest.port(), Port::new(443));
        match dest.address() {
            Address::Domain(d) => assert_eq!(d, "example.com"),
            other => panic!("expected Domain, got {other:?}"),
        }
        let _ = ATYP_DOMAIN; // 确认 import 路径
    }

    /// b2e：dispatch 被以 UDP dest 调用即回一个标记 XUDP 响应帧。
    ///
    /// 用于验证 inbound UDP relay 真正走 dispatcher（而非 raw socket 直连）：
    /// 标记 payload 只有经 dispatch link 回来才可能出现。
    #[derive(Debug)]
    struct MarkerUdpDispatch {
        marker: &'static [u8],
    }

    impl xray_app_dispatcher::DispatchHandler for MarkerUdpDispatch {
        fn tag(&self) -> &str {
            "marker-udp-dispatch"
        }

        fn dispatch(
            &self,
            dest: &Destination,
            link: Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            let source = Destination::udp(dest.address().clone(), dest.port());
            let marker = self.marker;
            Box::pin(async move {
                let Link { mut writer, .. } = link;
                let mut frame = Vec::with_capacity(marker.len() + 64);
                let mut pw = xray_xudp::packet::PacketWriter::new(&mut frame, source, [0u8; 8]);
                let _ = pw.write_packet(marker);
                drop(pw);
                let mut mb = xray_buf::multi::MultiBuffer::new();
                mb.merge_bytes(&frame);
                let _ = writer.write_multi_buffer(mb).await;
            })
        }
    }

    /// csya：mixed inbound 的 socks 分支 UDP ASSOCIATE 必须真接线（spawn relay
    /// pump + 保持控制连接）。此前回成功响应后丢弃 relay socket = 假成功，
    /// UDP 查询黑洞——本测通过 mixed TCP 入口走完整握手 + relay 往返锁死该语义。
    #[tokio::test]
    async fn mixed_socks_udp_associate_roundtrip() {
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(Arc::new(MarkerUdpDispatch { marker: b"via-mixed-dispatch" })
            as Arc<dyn xray_app_dispatcher::DispatchHandler>);

        let listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let addr = listener.local_addr().unwrap();
        let socks_cfg = Arc::new(parse_socks_server_config(br#"{"udp":true}"#).unwrap());
        let http_cfg = Arc::new(HttpServerConfig::default());
        tokio::spawn(async move {
            let _ = serve_mixed(
                listener,
                ohm,
                socks_cfg,
                http_cfg,
                Some(std::time::Duration::from_secs(5)),
                std::time::Duration::from_secs(300),
                test_plugin_ctx("mixed"),
            )
            .await;
        });

        // 1. TCP 控制连接：SOCKS5 noauth 握手 + CMD_UDP_ASSOCIATE
        let mut ctrl = tokio::net::TcpStream::connect(addr).await.unwrap();
        ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method_resp = [0u8; 2];
        ctrl.read_exact(&mut method_resp).await.unwrap();
        assert_eq!(method_resp, [0x05, 0x00]);
        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut reply = [0u8; 10];
        ctrl.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0x00, "UDP ASSOCIATE must succeed");
        let relay_addr = std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            u16::from_be_bytes([reply[8], reply[9]]),
        );

        // 2. 往 relay 发 SOCKS5 UDP 帧；MarkerUdpDispatch 标记帧经 relay 返回 （假成功路径下 relay
        //    socket 已被丢弃，此步超时）
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = SocksAddr { host: Host::Ipv4(Ipv4Addr::new(8, 8, 8, 8)), port: 53 };
        client.send_to(&encode_udp_packet(&target, b"ping").unwrap(), relay_addr).await.unwrap();

        let mut rbuf = [0u8; 1500];
        let (n, _) =
            tokio::time::timeout(std::time::Duration::from_secs(5), client.recv_from(&mut rbuf))
                .await
                .expect("mixed udp relay must roundtrip via dispatcher")
                .unwrap();
        let (_src, payload) = decode_udp_packet(&rbuf[..n]).unwrap();
        assert_eq!(payload, b"via-mixed-dispatch");
    }

    /// GH #510：控制连接上的任意字节不得终止 UDP relay（Go `handleUDP` 是
    /// `io.Copy(buf.DiscardBytes, c)`，只有控制连接关闭才返回）；控制连接 EOF
    /// 后 relay 必须及时结束。
    #[tokio::test]
    async fn mixed_socks_udp_associate_survives_control_bytes() {
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(Arc::new(MarkerUdpDispatch { marker: b"alive" })
            as Arc<dyn xray_app_dispatcher::DispatchHandler>);

        let listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let addr = listener.local_addr().unwrap();
        let socks_cfg = Arc::new(parse_socks_server_config(br#"{"udp":true}"#).unwrap());
        let http_cfg = Arc::new(HttpServerConfig::default());
        tokio::spawn(async move {
            let _ = serve_mixed(
                listener,
                ohm,
                socks_cfg,
                http_cfg,
                Some(std::time::Duration::from_secs(5)),
                std::time::Duration::from_secs(300),
                test_plugin_ctx("mixed-ctrl"),
            )
            .await;
        });

        let mut ctrl = tokio::net::TcpStream::connect(addr).await.unwrap();
        ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method_resp = [0u8; 2];
        ctrl.read_exact(&mut method_resp).await.unwrap();
        assert_eq!(method_resp, [0x05, 0x00]);
        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut reply = [0u8; 10];
        ctrl.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0x00, "UDP ASSOCIATE must succeed");
        let relay_addr = std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            u16::from_be_bytes([reply[8], reply[9]]),
        );

        // 控制通道写普通字节：旧实现一次 read 后即 abort relay。
        ctrl.write_all(b"keepalive-bytes").await.unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = SocksAddr { host: Host::Ipv4(Ipv4Addr::new(8, 8, 8, 8)), port: 53 };
        let frame = encode_udp_packet(&target, b"ping").unwrap();
        client.send_to(&frame, relay_addr).await.unwrap();
        let mut rbuf = [0u8; 1500];
        let (n, _) =
            tokio::time::timeout(std::time::Duration::from_secs(5), client.recv_from(&mut rbuf))
                .await
                .expect("relay must survive control-channel bytes")
                .unwrap();
        let (_src, payload) = decode_udp_packet(&rbuf[..n]).unwrap();
        assert_eq!(payload, b"alive");

        // 控制连接 EOF → relay 及时终止：再发一包不应有成功响应（超时，或
        // Windows 上对已关闭 UDP 端口的 ICMP 反馈把 recv 变成 Err）。
        drop(ctrl);
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        client.send_to(&frame, relay_addr).await.unwrap();
        let res = tokio::time::timeout(
            std::time::Duration::from_millis(300),
            client.recv_from(&mut rbuf),
        )
        .await;
        assert!(
            !matches!(res, Ok(Ok((n, _))) if n > 0),
            "relay must terminate after control connection EOF, got: {res:?}"
        );
    }

    /// z8i0：plain HTTP 上游被 dispatch 层立即中断（dial 失败/no handler 形态）
    /// → 客户端收到 503 并关闭（对齐 Go handlePlainHTTP 读不到响应回 503
    /// Service Unavailable）。
    #[tokio::test]
    async fn plain_http_dispatch_error_returns_503() {
        struct FailingDispatch;
        impl std::fmt::Debug for FailingDispatch {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("FailingDispatch")
            }
        }
        impl xray_app_dispatcher::DispatchHandler for FailingDispatch {
            fn tag(&self) -> &str {
                "failing"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                link: xray_transport::link::Link,
            ) -> xray_app_dispatcher::default::PinFuture<()> {
                // dispatcher 错误路径关闭下行（对齐 default.rs missing-tag/reject 的
                // outbound_writer.shutdown()——pipe Writer 裸 drop 不传播关闭）
                link.writer.shutdown();
                drop(link);
                Box::pin(async {})
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();

        let hs = HandshakeResult {
            dest: Destination::tcp(Address::IPv4(Ipv4Addr::new(1, 2, 3, 4)), Port::new(80)),
            method: "GET".into(),
            target: "http://1.2.3.4/".into(),
            http_version: xray_proxy_http::server::HttpVersion::H11,
            headers: HashMap::new(),
            user: None,
        };
        tokio::spawn(async move {
            handle_plain_http(
                &mut server,
                &hs,
                Arc::new(FailingDispatch),
                xray_app_dispatcher::AccessContext::default(),
            )
            .await;
        });

        let mut buf = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), client.read_to_end(&mut buf))
            .await
            .expect("503 within 5s")
            .unwrap();
        let resp = String::from_utf8_lossy(&buf);
        assert!(resp.starts_with("HTTP/1.1 503"), "got: {resp}");
        assert!(resp.contains("Connection: close"), "got: {resp}");
    }

    /// plain HTTP leg 必须向 dispatch 摘除入站 splice 资格（conn/can_splice_copy）：
    /// 该元数据是连接粒度（socks/CONNECT 隧道 leg 消费），泄漏到 plain HTTP
    /// dispatch 时 Linux 的 DialBridge 下行零拷贝直达客户端 raw fd——响应绕过
    /// 本函数 pipe（客户端收裸响应 + 寄生 503，CI parser-parity H 系 17 例根因）。
    /// 只验信号摘除，跨平台可跑（不依赖 Linux splice 泵）。
    #[tokio::test]
    async fn plain_http_dispatch_strips_splice_eligibility() {
        use std::sync::Mutex;

        use xray_common::platform::splice::{CAN_SPLICE_COPY_NEVER, CAN_SPLICE_COPY_YES};

        struct CaptureDispatch(Arc<Mutex<Option<xray_app_dispatcher::AccessContext>>>);
        impl std::fmt::Debug for CaptureDispatch {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("CaptureDispatch")
            }
        }
        impl xray_app_dispatcher::DispatchHandler for CaptureDispatch {
            fn tag(&self) -> &str {
                "capture"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                link: xray_transport::link::Link,
            ) -> xray_app_dispatcher::default::PinFuture<()> {
                link.writer.shutdown();
                drop(link);
                Box::pin(async {})
            }

            fn dispatch_with_access(
                &self,
                dest: &Destination,
                link: xray_transport::link::Link,
                access: xray_app_dispatcher::AccessContext,
            ) -> xray_app_dispatcher::default::PinFuture<()> {
                *self.0.lock().unwrap() = Some(access);
                self.dispatch(dest, link)
            }
        }

        let captured = Arc::new(Mutex::new(None));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();

        let hs = HandshakeResult {
            dest: Destination::tcp(Address::IPv4(Ipv4Addr::new(1, 2, 3, 4)), Port::new(80)),
            method: "GET".into(),
            target: "http://1.2.3.4/".into(),
            http_version: xray_proxy_http::server::HttpVersion::H11,
            headers: HashMap::new(),
            user: None,
        };
        // 模拟生产形态：入站 accept 时挂上的 raw fd + YES 信号（http_inbound_access）。
        // 可连对象复用监听 addr（新连接入 backlog，无人 accept，随 listener drop 消亡）。
        let raw = Arc::new(tokio::net::TcpStream::connect(addr).await.unwrap());
        let access = xray_app_dispatcher::AccessContext {
            from: "127.0.0.1:9999".into(),
            conn: Some(raw),
            can_splice_copy: CAN_SPLICE_COPY_YES,
            ..xray_app_dispatcher::AccessContext::default()
        };
        let captured_in = Arc::clone(&captured);
        tokio::spawn(async move {
            handle_plain_http(&mut server, &hs, Arc::new(CaptureDispatch(captured_in)), access)
                .await;
        });

        // dispatch 摘除信号 + 关下行 → 客户端收 503 收尾（同步点 = 信号已捕获）。
        let mut buf = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), client.read_to_end(&mut buf))
            .await
            .expect("503 within 5s")
            .unwrap();

        let got = captured.lock().unwrap().clone().expect("dispatch must receive access context");
        assert_eq!(
            got.can_splice_copy, CAN_SPLICE_COPY_NEVER,
            "plain HTTP leg must strip splice eligibility"
        );
        assert!(got.conn.is_none(), "plain HTTP leg must not leak the raw client fd");
        assert_eq!(got.from, "127.0.0.1:9999", "非 splice 字段必须原样保留");
    }

    /// z8i0：dispatch Ok 但目标零响应即关闭（后台 dial 失败形态）→ 客户端
    /// 仍收到 503 兜底；已写出响应字节后断流则不再补 503（HTTP 单响应）。
    #[tokio::test]
    async fn plain_http_silent_upstream_returns_503() {
        struct DropLinkDispatch;
        impl std::fmt::Debug for DropLinkDispatch {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("DropLinkDispatch")
            }
        }
        impl xray_app_dispatcher::DispatchHandler for DropLinkDispatch {
            fn tag(&self) -> &str {
                "drop-link"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                link: xray_transport::link::Link,
            ) -> xray_app_dispatcher::default::PinFuture<()> {
                Box::pin(async move {
                    // bridge 存活片刻（上行请求头写入 pipe），随后不回任何响应即
                    // 显式关闭下行（pipe Writer 裸 drop 不传播关闭）
                    let keep = link;
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    keep.writer.shutdown();
                })
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();

        let hs = HandshakeResult {
            dest: Destination::tcp(Address::IPv4(Ipv4Addr::new(1, 2, 3, 4)), Port::new(80)),
            method: "GET".into(),
            target: "http://1.2.3.4/".into(),
            http_version: xray_proxy_http::server::HttpVersion::H11,
            headers: HashMap::new(),
            user: None,
        };
        tokio::spawn(async move {
            handle_plain_http(
                &mut server,
                &hs,
                Arc::new(DropLinkDispatch),
                xray_app_dispatcher::AccessContext::default(),
            )
            .await;
        });

        let mut buf = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), client.read_to_end(&mut buf))
            .await
            .expect("503 within 5s")
            .unwrap();
        let resp = String::from_utf8_lossy(&buf);
        assert!(resp.starts_with("HTTP/1.1 503"), "got: {resp}");
    }

    /// bd os438：请求发完**不得**立刻 half-close 上游写侧（`shutdown(SHUT_WR)`）。
    /// 微信图床等 CDN 把"请求未完成 + FIN"判为拒回 → 零字节响应 → 我们合成 503。
    /// 上游在回响应前先探一次 EOF：收到 FIN 即说明代理提前半关。
    #[tokio::test]
    async fn plain_http_does_not_half_close_upstream_before_response() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let saw_eof = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&saw_eof);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            let mut acc = Vec::new();
            while !acc.windows(4).any(|w| w == b"\r\n\r\n") {
                let mut b = [0u8; 4096];
                match sock.read(&mut b).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => acc.extend_from_slice(&b[..n]),
                }
            }
            // 探 EOF：代理若已 half-close（FIN），read 立即返回 0；未半关则挂起
            // → 300ms 超时（窗口 ≥ 100ms，判定不依赖竞态：FIN 要么已到要么没到）。
            let mut probe = [0u8; 16];
            if let Ok(Ok(0)) =
                tokio::time::timeout(std::time::Duration::from_millis(300), sock.read(&mut probe))
                    .await
            {
                flag.store(true, Ordering::SeqCst);
            }
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
            let _ = sock.shutdown().await;
        });

        let proxy_addr = spawn_http_proxy_for_test().await;
        let mut client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "GET http://127.0.0.1:{}/x HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            upstream_addr.port(),
            upstream_addr.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let (status, _head, body) = read_http_response_for_test(&mut client).await;
        assert_eq!(status, 200);
        assert_eq!(body, b"ok");
        assert!(
            !saw_eof.load(Ordering::SeqCst),
            "proxy must not half-close upstream before the response (bd os438)"
        );
    }

    /// bd x23tr：上游先回 1xx 中间响应再回最终响应 → 1xx 原样透传后**继续读**
    /// 最终响应（Go `readResponseAndHandle100Continue`）。本测同时锁定 Go
    /// v26.10.17 的最终响应字节布局（Content-Length 先写 + 其余头 canonical
    /// 排序 + keep-alive 三头）。
    #[tokio::test]
    async fn plain_http_1xx_then_final_response_matches_go_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            let mut acc = Vec::new();
            while !acc.windows(4).any(|w| w == b"\r\n\r\n") {
                let mut b = [0u8; 4096];
                match sock.read(&mut b).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => acc.extend_from_slice(&b[..n]),
                }
            }
            let _ = sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello").await;
            let _ = sock.shutdown().await;
        });

        let proxy_addr = spawn_http_proxy_for_test().await;
        let mut client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "GET http://127.0.0.1:{}/x HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            upstream_addr.port(),
            upstream_addr.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), client.read_to_end(&mut buf))
            .await
            .expect("response within 5s")
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&buf),
            "HTTP/1.1 100 Continue\r\n\r\n\
             HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\
             Connection: keep-alive\r\nKeep-Alive: timeout=60\r\n\
             Proxy-Connection: keep-alive\r\n\r\nhello"
        );
    }

    /// GH #607：`Expect: 100-continue` 下客户端持 body 等上游 1xx——请求泵与
    /// 响应泵必须并发（Go `task.Run(requestDone, responseDone)`），串行会让
    /// 1xx 永远到不了客户端（两侧互等直到超时）。
    #[tokio::test]
    async fn plain_http_expect_100_continue_forwarded_before_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            // 只读请求头，回 100 后等 body——客户端收到 100 才会发送。
            let mut acc = Vec::new();
            while !acc.windows(4).any(|w| w == b"\r\n\r\n") {
                let mut b = [0u8; 4096];
                match sock.read(&mut b).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => acc.extend_from_slice(&b[..n]),
                }
            }
            assert!(sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.is_ok());
            let mut body = [0u8; 5];
            if sock.read_exact(&mut body).await.is_err() {
                return;
            }
            assert_eq!(&body, b"hello", "request body must reach the upstream after 100");
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
            let _ = sock.shutdown().await;
        });

        let proxy_addr = spawn_http_proxy_for_test().await;
        let mut client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "POST http://127.0.0.1:{}/up HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\
             Content-Length: 5\r\nExpect: 100-continue\r\n\r\n",
            upstream_addr.port(),
            upstream_addr.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();
        // 100 必须在客户端发送 body 之前到达（串行实现在此超时）。
        let mut interim = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut byte = [0u8; 1];
            while !interim.ends_with(b"\r\n\r\n") {
                let n = client.read(&mut byte).await.unwrap();
                assert!(n > 0, "proxy closed before forwarding 100 Continue");
                interim.push(byte[0]);
            }
        })
        .await
        .expect("100 Continue must be forwarded while the body is still pending");
        assert_eq!(interim, b"HTTP/1.1 100 Continue\r\n\r\n");

        client.write_all(b"hello").await.unwrap();
        let mut rest = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), client.read_to_end(&mut rest))
            .await
            .expect("final response within 5s")
            .unwrap();
        let text = String::from_utf8_lossy(&rest);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.ends_with("\r\n\r\nok"), "{text}");
    }

    /// GH #614：上游状态行按 Go `http.ReadResponse` 严格校验（版本 token +
    /// 恰好 3 位状态码）——畸形状态行整条响应作废走 503，不回写客户端。
    #[tokio::test]
    async fn plain_http_malformed_upstream_status_line_returns_503() {
        for raw in [
            &b"HTTP/1.1 2000 OK\r\n\r\n"[..],
            &b"HTTP/1.1 20 OK\r\n\r\n"[..],
            &b"GARBAGE 200 OK\r\n\r\n"[..],
        ] {
            let upstream = spawn_raw_response_upstream_for_test(raw).await;
            let proxy = spawn_http_proxy_for_test().await;
            let mut client = tokio::net::TcpStream::connect(proxy).await.unwrap();
            let req = format!(
                "GET http://127.0.0.1:{}/x HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                upstream.port(),
                upstream.port()
            );
            client.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            tokio::time::timeout(std::time::Duration::from_secs(5), client.read_to_end(&mut resp))
                .await
                .expect("503 within 5s")
                .unwrap();
            let text = String::from_utf8_lossy(&resp);
            assert!(text.starts_with("HTTP/1.1 503"), "raw={raw:?} got: {text}");
            assert!(
                !text.contains("2000") && !text.contains("GARBAGE"),
                "malformed status leaked: {text}"
            );
        }
    }

    /// GH #606：HTTP/1.1 上游的组合/未知 Transfer-Encoding 与请求侧同款严格
    /// 拒绝 → 503（Go `ReadResponse` 报错，不得按子串猜成 chunked）。
    #[tokio::test]
    async fn plain_http_upstream_invalid_transfer_encoding_returns_503() {
        for raw in [
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: xchunked\r\n\r\n"[..],
        ] {
            let upstream = spawn_raw_response_upstream_for_test(raw).await;
            let proxy = spawn_http_proxy_for_test().await;
            let mut client = tokio::net::TcpStream::connect(proxy).await.unwrap();
            let req = format!(
                "GET http://127.0.0.1:{}/x HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                upstream.port(),
                upstream.port()
            );
            client.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            tokio::time::timeout(std::time::Duration::from_secs(5), client.read_to_end(&mut resp))
                .await
                .expect("503 within 5s")
                .unwrap();
            let text = String::from_utf8_lossy(&resp);
            assert!(text.starts_with("HTTP/1.1 503"), "raw={raw:?} got: {text}");
        }
    }

    /// GH #606：HTTP/1.0 上游响应按 Go `parseTransferEncoding` **忽略**
    /// Transfer-Encoding——删头、按 close 定界（不是 503，也不按 chunked 读体）。
    #[tokio::test]
    async fn plain_http_http10_upstream_ignores_transfer_encoding() {
        let upstream = spawn_raw_response_upstream_for_test(
            b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nraw-body",
        )
        .await;
        let proxy = spawn_http_proxy_for_test().await;
        let mut client = tokio::net::TcpStream::connect(proxy).await.unwrap();
        let req = format!(
            "GET http://127.0.0.1:{}/x HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            upstream.port(),
            upstream.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), client.read_to_end(&mut resp))
            .await
            .expect("response within 5s")
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&resp),
            "HTTP/1.0 200 OK\r\nConnection: close\r\n\r\nraw-body",
            "HTTP/1.0 must drop Transfer-Encoding and close-delimit the body"
        );
    }

    /// GH #608 类：响应头块预算（含终止符）严格 64 KiB——终止符恰在界内接受。
    #[tokio::test]
    async fn plain_http_response_head_at_byte_limit_is_accepted() {
        let prefix = b"HTTP/1.1 200 OK\r\nX-Pad: ";
        let suffix = b"\r\nContent-Length: 2\r\n\r\n";
        let pad_len = MAX_RESPONSE_HEAD_BYTES - prefix.len() - suffix.len();
        let mut raw = Vec::with_capacity(MAX_RESPONSE_HEAD_BYTES + 2);
        raw.extend_from_slice(prefix);
        raw.extend(std::iter::repeat_n(b'a', pad_len));
        raw.extend_from_slice(suffix);
        raw.extend_from_slice(b"ok");
        assert_eq!(raw.len(), MAX_RESPONSE_HEAD_BYTES + 2);

        let upstream = spawn_owned_raw_response_upstream_for_test(raw).await;
        let proxy = spawn_http_proxy_for_test().await;
        let mut client = tokio::net::TcpStream::connect(proxy).await.unwrap();
        let req = format!(
            "GET http://127.0.0.1:{}/x HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            upstream.port(),
            upstream.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let (status, _head, body) = read_http_response_for_test(&mut client).await;
        assert_eq!(status, 200, "terminator at the byte limit must be accepted");
        assert_eq!(body, b"ok");
    }

    /// GH #608 类：缓冲填满仍未见 `\r\n\r\n` 即容量超限错误（绝不把已有字节当
    /// "头结束"）→ 503。
    #[tokio::test]
    async fn plain_http_response_head_over_limit_without_terminator_returns_503() {
        let mut raw = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
        raw.extend(std::iter::repeat_n(b'a', MAX_RESPONSE_HEAD_BYTES));
        let upstream = spawn_owned_raw_response_upstream_for_test(raw).await;
        let proxy = spawn_http_proxy_for_test().await;
        let mut client = tokio::net::TcpStream::connect(proxy).await.unwrap();
        let req = format!(
            "GET http://127.0.0.1:{}/x HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            upstream.port(),
            upstream.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), client.read_to_end(&mut resp))
            .await
            .expect("503 within 5s")
            .unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 503"), "got: {text}");
    }

    /// bd g3mvq：重复 Host 头必须拒收（Go `http.ReadRequest`："too many Host
    /// headers" → 读请求失败 → **断链不回响应**）。重复 Host 是请求走私面
    /// （首个 Host 决定路由、第二个到达上游）。
    #[tokio::test]
    async fn plain_http_duplicate_host_header_is_rejected_without_response() {
        let proxy_addr = spawn_http_proxy_for_test().await;
        let mut client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        client
            .write_all(
                b"GET http://127.0.0.1:1/x HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\
                  Host: evil.example\r\n\r\n",
            )
            .await
            .unwrap();
        let mut buf = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), client.read_to_end(&mut buf))
            .await
            .expect("close within 5s")
            .unwrap();
        assert!(
            buf.is_empty(),
            "duplicate Host must be rejected without any response, got: {:?}",
            String::from_utf8_lossy(&buf)
        );
    }

    /// Go `Process`：客户端连接复用 = 请求带 `Proxy-Connection: keep-alive`
    /// 且响应可定界；未宣告则响应后即关连接（Go v26.10.17 实测）。
    #[tokio::test]
    async fn plain_http_without_proxy_keep_alive_closes_after_response() {
        let (proxy, upstream, _conns) = spawn_http_proxy_harness_for_test().await;
        let mut client = tokio::net::TcpStream::connect(proxy).await.unwrap();
        let req = format!(
            "GET http://127.0.0.1:{}/x HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            upstream.port(),
            upstream.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let (status, _head, _body) = read_http_response_for_test(&mut client).await;
        assert_eq!(status, 200);
        let mut trailing = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), client.read_to_end(&mut trailing))
            .await
            .expect("EOF within 5s")
            .unwrap();
        assert!(
            trailing.is_empty(),
            "connection must close after the response without Proxy-Connection: keep-alive (Go parity), got {trailing:?}"
        );
    }

    /// bd e0gos：上游不可达（拨号失败 / 上游读端已关）→ 回 **503**（Go
    /// `responseDone` 失败语义），不是断链（Go 的请求写进缓冲区成功，失败
    /// 发生在读响应阶段 → 503）。
    #[tokio::test]
    async fn plain_http_upstream_gone_returns_503() {
        struct DeadUpstreamDispatch;
        impl std::fmt::Debug for DeadUpstreamDispatch {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("DeadUpstreamDispatch")
            }
        }
        impl xray_app_dispatcher::DispatchHandler for DeadUpstreamDispatch {
            fn tag(&self) -> &str {
                "dead-upstream"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                link: xray_transport::link::Link,
            ) -> xray_app_dispatcher::default::PinFuture<()> {
                Box::pin(async move {
                    // 上游不可达 = 链路两端立即消失（生产里 dial 失败后 dispatch 桥
                    // 就是丢 link）：下行零字节断流 → 代理必须回 503，不能挂住。
                    let xray_transport::link::Link { reader, writer } = link;
                    writer.shutdown();
                    drop(reader);
                })
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();

        let hs = HandshakeResult {
            dest: Destination::tcp(Address::IPv4(Ipv4Addr::new(1, 2, 3, 4)), Port::new(80)),
            method: "GET".into(),
            target: "http://1.2.3.4/".into(),
            http_version: xray_proxy_http::server::HttpVersion::H11,
            headers: HashMap::new(),
            user: None,
        };
        tokio::spawn(async move {
            handle_plain_http(
                &mut server,
                &hs,
                Arc::new(DeadUpstreamDispatch),
                xray_app_dispatcher::AccessContext::default(),
            )
            .await;
        });

        let mut buf = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), client.read_to_end(&mut buf))
            .await
            .expect("503 within 5s")
            .unwrap();
        let resp = String::from_utf8_lossy(&buf);
        assert!(resp.starts_with("HTTP/1.1 503"), "got: {resp}");
    }

    /// bd e0gos：空 Host 头 + 绝对 URI → Go 用 URI 的 host（`request.Host =
    /// request.URL.Host`）→ 正常转发 200；不是断链。
    #[tokio::test]
    async fn plain_http_empty_host_header_uses_absolute_uri_host() {
        let (proxy, upstream, _conns) = spawn_http_proxy_harness_for_test().await;
        let mut client = tokio::net::TcpStream::connect(proxy).await.unwrap();
        let req = format!("GET http://127.0.0.1:{}/x HTTP/1.1\r\nHost:\r\n\r\n", upstream.port());
        client.write_all(req.as_bytes()).await.unwrap();
        let (status, _head, _body) = read_http_response_for_test(&mut client).await;
        assert_eq!(status, 200, "empty Host header must fall back to the absolute URI host");
    }

    /// bd e0gos：绝对 URI 的 host 决定**路由**与转发的 Host 头（Go
    /// `request.Host = request.URL.Host`）——客户端给的 Host 头不参与选路
    /// （否则是请求走私面）。
    #[tokio::test]
    async fn plain_http_absolute_uri_host_wins_over_host_header() {
        let (proxy, upstream, _conns) = spawn_http_proxy_harness_for_test().await;
        let mut client = tokio::net::TcpStream::connect(proxy).await.unwrap();
        // Host 头指向关闭端口（19999），URI 指向真实上游 → 必须按 URI 路由 → 200
        let req = format!(
            "GET http://127.0.0.1:{}/x HTTP/1.1\r\nHost: 127.0.0.1:19999\r\n\r\n",
            upstream.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let (status, _head, _body) = read_http_response_for_test(&mut client).await;
        assert_eq!(status, 200, "absolute URI host must win over the Host header");
    }

    /// bd 971x5：mixed 入站的 1 字节分流必须认 SOCKS4（0x04）——库层
    /// `socks_handshake` 已实现 `handshake4`（Go `handshake4` 同款），此前
    /// mixed 分流只有 0x05 / ASCII 两支 → SOCKS4 直接复位。
    #[tokio::test]
    async fn mixed_socks4_connect_is_accepted() {
        let (upstream, _conns) = spawn_http_upstream_for_test().await;
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(Arc::new(DialDispatch) as Arc<dyn xray_app_dispatcher::DispatchHandler>);

        let listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve_mixed(
            listener,
            ohm,
            Arc::new(ServerConfig::default()),
            Arc::new(HttpServerConfig::default()),
            Some(std::time::Duration::from_secs(5)),
            std::time::Duration::from_secs(300),
            test_plugin_ctx("mixed"),
        ));

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        // SOCKS4 CONNECT：VER=0x04 CMD=0x01 DSTPORT(2BE) DSTIP(4) USERID\0
        let port = upstream.port().to_be_bytes();
        client.write_all(&[0x04, 0x01, port[0], port[1], 127, 0, 0, 1, 0x00]).await.unwrap();
        let mut reply = [0u8; 8];
        tokio::time::timeout(std::time::Duration::from_secs(5), client.read_exact(&mut reply))
            .await
            .expect("SOCKS4 reply within 5s")
            .unwrap();
        assert_eq!(reply[0], 0x00, "SOCKS4 reply VN must be 0");
        assert_eq!(reply[1], 90, "SOCKS4 CONNECT must be granted (rep=90)");
    }

    /// ft58 S1 测试桩：按 dest 真实拨号上游，双向桥接 link ↔ 上游连接。
    /// 桥接在后台任务跑（对齐生产 dispatch_link 立即返回）；EOF 方向传播必须
    /// 显式 shutdown（pipe Writer 裸 drop 不传播关闭）。
    struct DialDispatch;
    impl std::fmt::Debug for DialDispatch {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("DialDispatch")
        }
    }
    impl xray_app_dispatcher::DispatchHandler for DialDispatch {
        fn tag(&self) -> &str {
            "dial"
        }

        fn dispatch(
            &self,
            dest: &Destination,
            link: Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            use xray_buf::{
                io::{Reader as _, Writer as _},
                multi::MultiBuffer,
            };
            let port = dest.port().value();
            let ip = dest
                .address()
                .ip()
                .unwrap_or_else(|| panic!("test dest must be an IP, got {:?}", dest));
            Box::pin(async move {
                let Ok(upstream) = tokio::net::TcpStream::connect((ip, port)).await else {
                    link.writer.shutdown();
                    return;
                };
                // 桥接 spawn 后立即返回（对齐生产 dispatch_link——内联 join 会与
                // handle_plain_http「dispatch 返回后才写请求」互等死锁）
                tokio::spawn(async move {
                    let (mut up_r, mut up_w) = upstream.into_split();
                    let mut lr = link.reader;
                    let mut lw = link.writer;
                    let up_task = async {
                        loop {
                            match lr.read_multi_buffer().await {
                                Ok(mb) if mb.is_empty() => break,
                                Ok(mb) => {
                                    let mut data = Vec::new();
                                    for b in mb.iter() {
                                        data.extend_from_slice(b.bytes());
                                    }
                                    if up_w.write_all(&data).await.is_err() {
                                        break;
                                    }
                                },
                                Err(_) => break,
                            }
                        }
                        let _ = up_w.shutdown().await;
                    };
                    let down_task = async {
                        let mut buf = vec![0u8; 8192];
                        loop {
                            match up_r.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    let mut mb = MultiBuffer::new();
                                    mb.merge_bytes(&buf[..n]);
                                    if lw.write_multi_buffer(mb).await.is_err() {
                                        break;
                                    }
                                },
                            }
                        }
                        lw.shutdown();
                    };
                    tokio::join!(up_task, down_task);
                });
            })
        }
    }

    /// ft58 S1 测试桩：解析缓冲中的一个完整 HTTP 请求（头 + CL/chunked body）。
    /// 不完整 → None（调用方继续读）。返回 (方法, path, body, 请求带 close
    /// token?, 消费字节数)。
    fn parse_http_request_for_test(acc: &[u8]) -> Option<(String, String, Vec<u8>, bool, usize)> {
        let head_end = acc.windows(4).position(|w| w == b"\r\n\r\n")?;
        let head = String::from_utf8_lossy(&acc[..head_end]).into_owned();
        let mut lines = head.split("\r\n");
        let request_line = lines.next()?;
        let mut parts = request_line.split_whitespace();
        let method = parts.next()?.to_string();
        let target = parts.next()?.to_string();
        let mut chunked = false;
        let mut wants_close = false;
        let mut content_len = 0usize;
        for line in lines {
            let lower = line.to_ascii_lowercase();
            if let Some(v) = lower.strip_prefix("content-length:") {
                content_len = v.trim().parse().ok()?;
            }
            if lower.starts_with("transfer-encoding:") && lower.contains("chunked") {
                chunked = true;
            }
            for key in ["connection:", "proxy-connection:"] {
                if let Some(v) = lower.strip_prefix(key) {
                    if v.split(',').any(|t| t.trim() == "close") {
                        wants_close = true;
                    }
                }
            }
        }
        let path = target
            .strip_prefix("http://")
            .and_then(|rest| rest.find('/').map(|i| &rest[i..]))
            .unwrap_or(&target)
            .to_string();
        let mut consumed = head_end + 4;
        let mut body = Vec::new();
        if chunked {
            let mut off = consumed;
            loop {
                let rest = acc.get(off..)?;
                let line_end = rest.windows(2).position(|w| w == b"\r\n")? + off;
                let size_line = String::from_utf8_lossy(&acc[off..line_end]).into_owned();
                let size = usize::from_str_radix(
                    size_line.split(';').next().unwrap_or_default().trim(),
                    16,
                )
                .ok()?;
                off = line_end + 2;
                if size == 0 {
                    // 终止块：trailer 段透传到空行
                    loop {
                        let rest = acc.get(off..)?;
                        let line_end = rest.windows(2).position(|w| w == b"\r\n")? + off;
                        let empty = line_end == off;
                        off = line_end + 2;
                        if empty {
                            break;
                        }
                    }
                    break;
                }
                body.extend_from_slice(acc.get(off..off + size)?);
                off += size + 2;
            }
            consumed = off;
        } else if content_len > 0 {
            body.extend_from_slice(acc.get(consumed..consumed + content_len)?);
            consumed += content_len;
        }
        Some((method, path, body, wants_close, consumed))
    }

    /// ft58 S1 测试桩：本地 HTTP 上游。单连接逐请求解析响应，GET 回 200+path、
    /// POST 回 200+请求体；请求带 close token 或连接 EOF 时关连接（对齐真实
    /// 上游收到转发头强制 `connection: close` 后的行为）。返回 (地址, accept 计数)。
    async fn spawn_http_upstream_for_test()
    -> (std::net::SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let conns = Arc::new(AtomicUsize::new(0));
        let conns_task = Arc::clone(&conns);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                conns_task.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let mut acc: Vec<u8> = Vec::new();
                    loop {
                        let (method, path, body, wants_close, consumed) = loop {
                            if let Some(done) = parse_http_request_for_test(&acc) {
                                break done;
                            }
                            let mut b = [0u8; 4096];
                            match sock.read(&mut b).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => acc.extend_from_slice(&b[..n]),
                            }
                        };
                        acc.drain(..consumed);
                        let body = if method == "GET" { path.into_bytes() } else { body };
                        let resp =
                            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                        if sock.write_all(resp.as_bytes()).await.is_err()
                            || sock.write_all(&body).await.is_err()
                        {
                            return;
                        }
                        if wants_close {
                            return;
                        }
                    }
                });
            }
        });
        (addr, conns)
    }

    /// ft58 S1 测试读代理响应：头块 + Content-Length 精确读完（keep-alive 下
    /// 不能多读一字节）。返回 (状态码, 头文本, body)。
    async fn read_http_response_for_test(
        sock: &mut tokio::net::TcpStream,
    ) -> (u16, String, Vec<u8>) {
        let mut acc: Vec<u8> = Vec::new();
        let head_end = loop {
            if let Some(p) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
                break p;
            }
            let mut b = [0u8; 4096];
            let n = sock.read(&mut b).await.unwrap();
            assert!(n > 0, "EOF while reading response head");
            acc.extend_from_slice(&b[..n]);
        };
        let head = String::from_utf8_lossy(&acc[..head_end]).into_owned();
        let status: u16 = head
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| panic!("bad status line: {head}"));
        let content_len: usize = head
            .lines()
            .find_map(|l| {
                l.to_ascii_lowercase()
                    .strip_prefix("content-length:")
                    .and_then(|v| v.trim().parse().ok())
            })
            .unwrap_or(0);
        let mut body = acc[head_end + 4..].to_vec();
        while body.len() < content_len {
            let mut b = [0u8; 4096];
            let n = sock.read(&mut b).await.unwrap();
            assert!(n > 0, "EOF while reading response body");
            body.extend_from_slice(&b[..n]);
        }
        body.truncate(content_len);
        (status, head, body)
    }

    /// ft58 S1 公共装配：本地 HTTP 上游 + serve_http 实例。
    /// 返回 (代理地址, 上游地址, 上游 accept 连接计数)。
    async fn spawn_http_proxy_harness_for_test()
    -> (std::net::SocketAddr, std::net::SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        let (upstream, conns) = spawn_http_upstream_for_test().await;
        let proxy_addr = spawn_http_proxy_for_test().await;
        (proxy_addr, upstream, conns)
    }

    /// serve_http 实例（上游由 DialDispatch 按请求 dest 现拨，脚本化响应桩只需
    /// 监听自己的地址即可）。
    async fn spawn_http_proxy_for_test() -> std::net::SocketAddr {
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(Arc::new(DialDispatch) as Arc<dyn xray_app_dispatcher::DispatchHandler>);
        let listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        tokio::spawn(serve_http(
            listener,
            ohm,
            Arc::new(HttpServerConfig::default()),
            Some(std::time::Duration::from_secs(5)),
            test_plugin_ctx("http"),
        ));
        proxy_addr
    }

    /// access 捕获槽：最近一次 dispatch 收到的入站上下文（未发生 = None）。
    type CapturedAccess = Arc<std::sync::Mutex<Option<xray_app_dispatcher::AccessContext>>>;

    /// GH #617 桩：记录 dispatch 收到的 access（入站身份挂载断言面）。
    #[derive(Debug)]
    struct CaptureAccessDispatch(CapturedAccess);

    impl xray_app_dispatcher::DispatchHandler for CaptureAccessDispatch {
        fn tag(&self) -> &str {
            "capture"
        }

        fn dispatch(
            &self,
            _dest: &Destination,
            _link: Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            // serve_http 一律经 dispatch_with_access 调用
            Box::pin(async {})
        }

        fn dispatch_with_access(
            &self,
            _dest: &Destination,
            _link: Link,
            access: xray_app_dispatcher::AccessContext,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            *self.0.lock().unwrap() = Some(access);
            Box::pin(async {})
        }
    }

    /// GH #617 夹具：带配置的 serve_http 实例 + access 捕获槽。
    async fn spawn_http_proxy_with_access_capture(
        config: HttpServerConfig,
    ) -> (std::net::SocketAddr, CapturedAccess) {
        let seen: CapturedAccess = Arc::new(std::sync::Mutex::new(None));
        let handler = Arc::new(CaptureAccessDispatch(Arc::clone(&seen)));
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(handler as Arc<dyn xray_app_dispatcher::DispatchHandler>);
        let listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        tokio::spawn(serve_http(
            listener,
            ohm,
            Arc::new(config),
            Some(std::time::Duration::from_secs(5)),
            test_plugin_ctx("http"),
        ));
        (proxy_addr, seen)
    }

    /// 等 dispatch 落地（5s 上限；未落地即断言失败，不留静默跳过）。
    async fn wait_access_captured(seen: &CapturedAccess) -> xray_app_dispatcher::AccessContext {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if let Some(access) = seen.lock().unwrap().clone() {
                return access;
            }
            assert!(tokio::time::Instant::now() < deadline, "http dispatch never ran");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    /// 经代理发一条请求并读回响应（5s 上限：把挂死变成指名失败）。
    async fn exchange_through_proxy(
        proxy: std::net::SocketAddr,
        request: &str,
    ) -> (u16, String, Vec<u8>) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut client = tokio::net::TcpStream::connect(proxy).await.unwrap();
            client.write_all(request.as_bytes()).await.unwrap();
            read_http_response_for_test(&mut client).await
        })
        .await
        .expect("proxy exchange completes within 5s")
    }

    /// GH #617：CONNECT 认证成功后 username 进 access.email，level 取
    /// `config.UserLevel`，inbound name 为 "http"（Go server.go:94,96-98,127）。
    /// 两个账号各自生效 = 身份不是全局共享态。
    #[tokio::test]
    async fn serve_http_attributes_each_authenticated_user_with_user_level() {
        let config = HttpServerConfig {
            accounts: HashMap::from([
                ("alice".to_string(), "a".to_string()),
                ("bob".to_string(), "b".to_string()),
            ]),
            allow_transparent: false,
            user_level: 7,
        };
        let (proxy_addr, seen) = spawn_http_proxy_with_access_capture(config).await;
        for (auth, user) in [("YWxpY2U6YQ==", "alice"), ("Ym9iOmI=", "bob")] {
            let request = format!(
                "CONNECT 1.2.3.4:443 HTTP/1.1\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
            );
            let (status, _, _) = exchange_through_proxy(proxy_addr, &request).await;
            assert_eq!(status, 200);
            let access = wait_access_captured(&seen).await;
            assert_eq!(access.email, user);
            assert_eq!(access.level, 7);
            assert_eq!(access.inbound_name, "http");
            *seen.lock().unwrap() = None;
        }
    }

    /// GH #617：匿名（未配 accounts）仍带配置的 userLevel；客户端自带的凭据头
    /// 不构成身份（Go 仅在 `len(Accounts) > 0` 时解析凭据）。
    #[tokio::test]
    async fn serve_http_anonymous_session_keeps_configured_user_level() {
        let config = HttpServerConfig { user_level: 3, ..HttpServerConfig::default() };
        let (proxy_addr, seen) = spawn_http_proxy_with_access_capture(config).await;
        let request =
            "CONNECT 1.2.3.4:443 HTTP/1.1\r\nProxy-Authorization: Basic bm9ib2R5Om5v\r\n\r\n";
        let (status, _, _) = exchange_through_proxy(proxy_addr, request).await;
        assert_eq!(status, 200);
        let access = wait_access_captured(&seen).await;
        assert_eq!(access.email, "");
        assert_eq!(access.level, 3);
        assert_eq!(access.inbound_name, "http");
    }

    /// GH #617：认证失败绝不装载身份（407 且 dispatch 从未发生）。
    #[tokio::test]
    async fn serve_http_failed_auth_never_installs_identity() {
        let config = HttpServerConfig {
            accounts: HashMap::from([("alice".to_string(), "a".to_string())]),
            allow_transparent: false,
            user_level: 7,
        };
        let (proxy_addr, seen) = spawn_http_proxy_with_access_capture(config).await;
        // "wrong:creds" 不在账号表
        let request = "CONNECT 1.2.3.4:443 HTTP/1.1\r\n\
                       Proxy-Authorization: Basic d3Jvbmc6Y3JlZHM=\r\n\r\n";
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
            client.write_all(request.as_bytes()).await.unwrap();
            let (status, head, _) = read_http_response_for_test(&mut client).await;
            let eof = client.read_to_end(&mut Vec::new()).await.unwrap();
            (status, head, eof)
        })
        .await
        .expect("407 exchange completes within 5s");
        assert_eq!(outcome.0, 407, "got: {}", outcome.1);
        // 读到 EOF = 服务端连接任务已收尾，此后再查捕获槽（不靠 sleep 赌时序）。
        assert_eq!(outcome.2, 0, "407 之后不应再有字节");
        assert!(seen.lock().unwrap().is_none(), "failed auth must not reach dispatch");
    }

    /// GH #617：mixed（socks 端口）上的 HTTP 分支同样带身份与层级。Go 给 socks
    /// 端口内嵌的 http server 配 `{UserLevel: socks 的 UserLevel, Accounts}`
    /// （proxy/socks/server.go:44-50），对应本仓 `parse_socks_http_configs` 从同一段
    /// settings JSON 解析出的 `http_cfg`。
    #[tokio::test]
    async fn mixed_http_branch_attaches_identity_and_user_level() {
        let seen: CapturedAccess = Arc::new(std::sync::Mutex::new(None));
        let handler = Arc::new(CaptureAccessDispatch(Arc::clone(&seen)));
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(handler as Arc<dyn xray_app_dispatcher::DispatchHandler>);
        let listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let http_cfg = HttpServerConfig {
            accounts: HashMap::from([("alice".to_string(), "a".to_string())]),
            allow_transparent: false,
            user_level: 7,
        };
        tokio::spawn(serve_mixed(
            listener,
            ohm,
            Arc::new(ServerConfig::default()),
            Arc::new(http_cfg),
            Some(std::time::Duration::from_secs(5)),
            std::time::Duration::from_secs(5),
            test_plugin_ctx("mixed"),
        ));

        let auth = "YWxpY2U6YQ==";
        let request =
            format!("CONNECT 1.2.3.4:443 HTTP/1.1\r\nProxy-Authorization: Basic {auth}\r\n\r\n");
        let (status, _, _) = exchange_through_proxy(proxy_addr, &request).await;
        assert_eq!(status, 200);
        let access = wait_access_captured(&seen).await;
        assert_eq!(access.email, "alice");
        assert_eq!(access.level, 7);
        assert_eq!(access.inbound_name, "http");
    }

    /// SOCKS5 密码认证握手 + 方法协商（返回仍打开的 TCP 连接）。
    async fn socks5_password_authenticate(
        proxy_addr: std::net::SocketAddr,
        user: &str,
        pass: &str,
    ) -> tokio::net::TcpStream {
        let mut client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x02]);
        let mut auth = vec![0x01, user.len() as u8];
        auth.extend_from_slice(user.as_bytes());
        auth.push(pass.len() as u8);
        auth.extend_from_slice(pass.as_bytes());
        client.write_all(&auth).await.unwrap();
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x01, 0x00]);
        client
    }

    /// Go `proxy/socks/server.go:66-67,131-132`：密码认证成功 username 进
    /// `access.email`、level 取 `config.UserLevel`、inbound name = "socks"；
    /// 两个账号各自生效（身份非共享态）。
    #[tokio::test]
    async fn mixed_socks_branch_attaches_authenticated_email_and_user_level() {
        let seen: CapturedAccess = Arc::new(std::sync::Mutex::new(None));
        let handler = Arc::new(CaptureAccessDispatch(Arc::clone(&seen)));
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(handler as Arc<dyn xray_app_dispatcher::DispatchHandler>);
        let listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let socks_cfg = ServerConfig {
            auth_type: xray_proxy_socks::AuthType::Password,
            accounts: HashMap::from([
                ("alice".to_string(), "a".to_string()),
                ("bob".to_string(), "b".to_string()),
            ]),
            udp_enabled: true,
            user_level: 7,
            ..ServerConfig::default()
        };
        tokio::spawn(serve_mixed(
            listener,
            ohm,
            Arc::new(socks_cfg),
            Arc::new(HttpServerConfig::default()),
            Some(std::time::Duration::from_secs(5)),
            std::time::Duration::from_secs(5),
            test_plugin_ctx("mixed"),
        ));

        for (user, pass) in [("alice", "a"), ("bob", "b")] {
            let mut client = socks5_password_authenticate(proxy_addr, user, pass).await;
            client.write_all(&[0x05, 0x01, 0x00, 0x01, 1, 2, 3, 4, 0, 80]).await.unwrap();
            let mut reply = [0u8; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[1], 0x00, "socks CONNECT must succeed for {user}");

            let access = wait_access_captured(&seen).await;
            assert_eq!(access.email, user);
            assert_eq!(access.level, 7);
            assert_eq!(access.inbound_name, "socks");
            *seen.lock().unwrap() = None;
        }
    }

    /// Go `server.go:270-271`：UDP ASSOCIATE 路径同样把认证 email 带进
    /// `AccessContext.email`（首包 establish → dispatch_with_access）。
    #[tokio::test]
    async fn mixed_socks_udp_associate_carries_authenticated_email() {
        let seen: CapturedAccess = Arc::new(std::sync::Mutex::new(None));
        let handler = Arc::new(CaptureAccessDispatch(Arc::clone(&seen)));
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(handler as Arc<dyn xray_app_dispatcher::DispatchHandler>);
        let listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let socks_cfg = ServerConfig {
            auth_type: xray_proxy_socks::AuthType::Password,
            accounts: HashMap::from([("alice".to_string(), "a".to_string())]),
            udp_enabled: true,
            user_level: 7,
            ..ServerConfig::default()
        };
        tokio::spawn(serve_mixed(
            listener,
            ohm,
            Arc::new(socks_cfg),
            Arc::new(HttpServerConfig::default()),
            Some(std::time::Duration::from_secs(5)),
            std::time::Duration::from_secs(5),
            test_plugin_ctx("mixed"),
        ));

        let mut control = socks5_password_authenticate(proxy_addr, "alice", "a").await;
        // UDP ASSOCIATE，目标 0.0.0.0:0（来源 IP 锁 TCP 对端、端口首包锁定）
        control.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut reply = [0u8; 10];
        control.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0x00, "UDP ASSOCIATE must succeed");
        assert_eq!(reply[3], 0x01, "relay BND.ADDR expected IPv4, reply={reply:?}");
        let relay_addr = std::net::SocketAddr::from((
            [reply[4], reply[5], reply[6], reply[7]],
            u16::from_be_bytes([reply[8], reply[9]]),
        ));

        let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dest = SocksAddr { host: Host::Ipv4(Ipv4Addr::new(1, 2, 3, 4)), port: 53 };
        let packet = encode_udp_packet(&dest, b"ping").unwrap();
        client_udp.send_to(&packet, relay_addr).await.unwrap();

        let access = wait_access_captured(&seen).await;
        assert_eq!(access.email, "alice");
        assert_eq!(access.level, 7);
        assert_eq!(access.inbound_name, "socks");
        assert_eq!(access.from, client_udp.local_addr().unwrap().to_string());
    }

    /// GH #617：仅 level 7 开 per-user 流量统计门的 policy manager（等价配置
    /// `policy.levels."7".statsUserUplink` / `statsUserDownlink`，Go
    /// infra/conf/policy.go:12-13）。
    struct LevelSevenUserStatsPolicy;

    impl xray_features::policy::PolicyManager for LevelSevenUserStatsPolicy {
        fn policy_for_level(&self, level: u32) -> xray_features::policy::Policy {
            let mut policy = xray_features::policy::Policy::default();
            if level == 7 {
                policy.stats.user_uplink = true;
                policy.stats.user_downlink = true;
            }
            policy
        }

        fn for_system(&self) -> xray_features::policy::SystemStats {
            xray_features::policy::SystemStats::default()
        }
    }

    /// GH #617 生产链路夹具：serve_http → InboundDispatchHandler → 真实
    /// DefaultDispatcher（出站 = DialDispatch 真拨上游）。
    /// 返回 (代理地址, 统计管理器)。
    async fn spawn_http_proxy_through_dispatcher(
        config: HttpServerConfig,
    ) -> (std::net::SocketAddr, Arc<xray_app_stats::Manager>) {
        let stats = Arc::new(xray_app_stats::Manager::new_running());
        let outbound = Arc::new(SimpleOhm::new());
        let dial = Arc::new(DialDispatch) as Arc<dyn xray_app_dispatcher::DispatchHandler>;
        outbound.set_default(dial);
        let mut dispatcher = xray_app_dispatcher::DefaultDispatcher::new();
        dispatcher.stats = Some(stats.clone());
        dispatcher.set_policy_manager(Arc::new(LevelSevenUserStatsPolicy));
        dispatcher.init(
            &xray_app_dispatcher::Config::default(),
            outbound,
            None,
            xray_features::policy::Policy::default(),
            None,
        );
        let handler = Arc::new(crate::wiring::InboundDispatchHandler::new(
            Arc::new(dispatcher),
            xray_app_dispatcher::default::SniffingRequest::default(),
            "http-in",
        ));
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(handler as Arc<dyn xray_app_dispatcher::DispatchHandler>);
        let listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        tokio::spawn(serve_http(
            listener,
            ohm,
            Arc::new(config),
            Some(std::time::Duration::from_secs(5)),
            test_plugin_ctx("http"),
        ));
        (proxy_addr, stats)
    }

    /// `user>>>{user}>>>traffic>>>{direction}` 计数值；未注册返回 None。
    fn user_traffic(stats: &xray_app_stats::Manager, user: &str, direction: &str) -> Option<i64> {
        let name = format!("user>>>{user}>>>traffic>>>{direction}");
        let counter = xray_features::stats::Manager::get_counter(stats, &name)?;
        Some(xray_features::stats::Counter::value(counter.as_ref()))
    }

    /// 断言 `user>>>{user}>>>traffic>>>` 的上/下行计数器都已累加（已注册且 > 0）。
    fn assert_user_traffic_counted(stats: &xray_app_stats::Manager, user: &str) {
        for direction in ["uplink", "downlink"] {
            let count = user_traffic(stats, user, direction);
            assert!(count.is_some_and(|n| n > 0), "user {user} {direction}: {count:?}");
        }
    }

    /// 经 HTTP 代理发一条带 Basic 凭据的 plain GET，返回 (状态码, 响应体)。
    async fn plain_get_through_proxy(
        proxy: std::net::SocketAddr,
        upstream: std::net::SocketAddr,
        auth: &str,
    ) -> (u16, Vec<u8>) {
        let request = format!(
            "GET http://127.0.0.1:{}/x HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\
             Proxy-Authorization: Basic {auth}\r\n\r\n",
            upstream.port(),
            upstream.port()
        );
        let (status, _, body) = exchange_through_proxy(proxy, &request).await;
        (status, body)
    }

    /// GH #617 生产链路：认证身份与 userLevel 经 InboundDispatchHandler 进入真实
    /// DefaultDispatcher，决定 per-user 统计（Go getLink：`ForLevel(User.Level).Stats`
    /// 开门 + `User.Email` 命名计数器，app/dispatcher/default.go:161-185）。
    /// - level 7：alice / bob 各自累加到自己的 `user>>>{email}>>>traffic>>>` 计数器；
    /// - 同一账号配 `userLevel: 0`：默认档未开 user 统计，计数器不注册；
    /// - 错误凭据 ⇒ 407，不产生任何 user 计数器。
    #[tokio::test]
    async fn serve_http_identity_and_user_level_reach_dispatcher_user_stats() {
        let (upstream, _) = spawn_http_upstream_for_test().await;
        let config = HttpServerConfig {
            accounts: HashMap::from([
                ("alice".to_string(), "a".to_string()),
                ("bob".to_string(), "b".to_string()),
            ]),
            allow_transparent: false,
            user_level: 7,
        };
        let (proxy, stats) = spawn_http_proxy_through_dispatcher(config).await;
        for (auth, user) in [("YWxpY2U6YQ==", "alice"), ("Ym9iOmI=", "bob")] {
            let (status, body) = plain_get_through_proxy(proxy, upstream, auth).await;
            assert_eq!(status, 200, "{user}");
            assert_eq!(body, b"/x", "{user}");
            assert_user_traffic_counted(&stats, user);
        }
        // "wrong:creds" 不在账号表：407，且没有以它命名的计数器
        let (status, _) = plain_get_through_proxy(proxy, upstream, "d3Jvbmc6Y3JlZHM=").await;
        assert_eq!(status, 407);
        assert_eq!(user_traffic(&stats, "wrong", "uplink"), None);

        // 同一账号、userLevel 0：0 档策略未开 user 统计 ⇒ 流量照常转发但不计数
        let config = HttpServerConfig {
            accounts: HashMap::from([("alice".to_string(), "a".to_string())]),
            allow_transparent: false,
            user_level: 0,
        };
        let (proxy, stats) = spawn_http_proxy_through_dispatcher(config).await;
        let (status, body) = plain_get_through_proxy(proxy, upstream, "YWxpY2U6YQ==").await;
        assert_eq!(status, 200);
        assert_eq!(body, b"/x");
        assert_eq!(user_traffic(&stats, "alice", "uplink"), None);
        assert_eq!(user_traffic(&stats, "alice", "downlink"), None);
    }

    /// 脚本化上游：按 CL/chunked 定界精确解析一条请求，记录**请求头块原文**
    /// 后回 `200` + 请求体回显并关闭（转发头强制 connection: close）。
    /// 返回 (地址, 捕获的请求头块)。
    async fn spawn_capturing_http_upstream_for_test()
    -> (std::net::SocketAddr, Arc<std::sync::Mutex<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(std::sync::Mutex::new(String::new()));
        let cap = Arc::clone(&captured);
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            let mut acc: Vec<u8> = Vec::new();
            let mut head_end: Option<usize> = None;
            let (_, _, body, _, _) = loop {
                if head_end.is_none() {
                    head_end = acc.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4);
                }
                if let Some(done) = parse_http_request_for_test(&acc) {
                    break done;
                }
                let mut b = [0u8; 4096];
                match sock.read(&mut b).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => acc.extend_from_slice(&b[..n]),
                }
            };
            let head_end = head_end.expect("request head must be complete");
            *cap.lock().unwrap() = String::from_utf8_lossy(&acc[..head_end]).into_owned();
            let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
            if sock.write_all(resp.as_bytes()).await.is_err()
                || sock.write_all(&body).await.is_err()
            {
                return;
            }
            let _ = sock.shutdown().await;
        });
        (addr, captured)
    }

    /// 脚本化上游：读到请求头结束即回写给定原始响应字节，随后关闭。
    async fn spawn_raw_response_upstream_for_test(response: &'static [u8]) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            let mut acc: Vec<u8> = Vec::new();
            loop {
                if acc.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
                let mut b = [0u8; 4096];
                match sock.read(&mut b).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => acc.extend_from_slice(&b[..n]),
                }
            }
            let _ = sock.write_all(response).await;
            let _ = sock.shutdown().await;
        });
        addr
    }

    /// [`spawn_raw_response_upstream_for_test`] 的动态长度版本（头块预算边界用例）。
    async fn spawn_owned_raw_response_upstream_for_test(response: Vec<u8>) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            let mut acc: Vec<u8> = Vec::new();
            while !acc.windows(4).any(|w| w == b"\r\n\r\n") {
                let mut b = [0u8; 4096];
                match sock.read(&mut b).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => acc.extend_from_slice(&b[..n]),
                }
            }
            let _ = sock.write_all(&response).await;
            let _ = sock.shutdown().await;
        });
        addr
    }

    /// 连接语义以 Go v26.10.17 实测为基准（探针
    /// `reports/audit-2026-10-28/tmp/http_keepalive_ref.py`，同一份 mixed+freedom
    /// 配置跑 Go 内核）：响应头**恒**回 keep-alive 三头（Go `ContentLength >= 0`
    /// 分支，与请求的任何连接头、HTTP 版本无关）；连接复用**只看**请求的
    /// `Proxy-Connection: keep-alive`（Go `Process`）——`Connection:` 头与 1.0/1.1
    /// 版本均不参与（bd g3mvq：此前按 RFC 版本分叉与 Go 反向，1.1 无头被错误续连
    /// 且第二个响应被拼进首个 body）。
    #[tokio::test]
    async fn http_connection_semantics_match_go_26_10_17() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct Case {
            name: &'static str,
            version: &'static str,
            extra: &'static str,
            expect_reuse: bool,
        }
        let cases = [
            Case { name: "1.1-无连接头", version: "HTTP/1.1", extra: "", expect_reuse: false },
            Case {
                name: "1.1-Connection: close",
                version: "HTTP/1.1",
                extra: "Connection: close\r\n",
                expect_reuse: false,
            },
            Case {
                name: "1.1-Connection: keep-alive",
                version: "HTTP/1.1",
                extra: "Connection: keep-alive\r\n",
                expect_reuse: false,
            },
            Case {
                name: "1.1-Proxy-Connection: keep-alive",
                version: "HTTP/1.1",
                extra: "Proxy-Connection: keep-alive\r\n",
                expect_reuse: true,
            },
            Case {
                // Go 只看 Proxy-Connection：Connection: close 不取消复用
                name: "1.1-close+Proxy-Connection: keep-alive",
                version: "HTTP/1.1",
                extra: "Connection: close\r\nProxy-Connection: keep-alive\r\n",
                expect_reuse: true,
            },
            Case { name: "1.0-无连接头", version: "HTTP/1.0", extra: "", expect_reuse: false },
            Case {
                name: "1.0-Proxy-Connection: keep-alive",
                version: "HTTP/1.0",
                extra: "Proxy-Connection: keep-alive\r\n",
                expect_reuse: true,
            },
        ];
        for case in cases {
            let (proxy, upstream, _conns) = spawn_http_proxy_harness_for_test().await;
            let mut client = tokio::net::TcpStream::connect(proxy).await.unwrap();
            let base = format!("http://127.0.0.1:{}/", upstream.port());
            let req = format!(
                "GET {base}f5 {}\r\nHost: 127.0.0.1:{}\r\n{}\r\n",
                case.version,
                upstream.port(),
                case.extra
            );
            client.write_all(req.as_bytes()).await.unwrap();

            let (status, head, body) = read_http_response_for_test(&mut client).await;
            assert_eq!(status, 200, "[{}]", case.name);
            assert_eq!(body, b"/f5", "[{}]", case.name);
            // Go 实测逐字节布局（响应头不受请求连接头/版本影响）
            assert_eq!(
                head,
                "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: keep-alive\r\n\
                 Keep-Alive: timeout=60\r\nProxy-Connection: keep-alive",
                "[{}]",
                case.name
            );

            if case.expect_reuse {
                let second = format!(
                    "GET {base}f5-second {}\r\nHost: 127.0.0.1:{}\r\n{}\r\n",
                    case.version,
                    upstream.port(),
                    case.extra
                );
                client.write_all(second.as_bytes()).await.unwrap();
                let (status2, _head2, body2) = read_http_response_for_test(&mut client).await;
                assert_eq!(status2, 200, "[{}]", case.name);
                assert_eq!(body2, b"/f5-second", "[{}]", case.name);
            } else {
                // Go：未宣告 Proxy-Connection: keep-alive → 响应后即断（graceful drain 后 FIN）
                let mut eof = [0u8; 64];
                let n =
                    tokio::time::timeout(std::time::Duration::from_secs(5), client.read(&mut eof))
                        .await
                        .unwrap_or_else(|_| panic!("[{}] EOF within 5s", case.name))
                        .unwrap();
                assert_eq!(n, 0, "[{}] must close after response", case.name);
            }
        }
    }

    /// ft58 S1：同一客户端连接上连续两个 plain HTTP 代理请求均成功且回包正确
    /// （keep-alive 复用，Go 语义 = 请求带 `Proxy-Connection: keep-alive`；
    /// 改动前每请求即关连接，第二请求必 EOF）；第三个请求不带该头（带
    /// `Connection: close`）→ 响应后服务端收尾关闭（EOF 干净）。
    #[tokio::test]
    async fn http_keep_alive_reuses_connection_between_requests() {
        let (proxy, upstream, upstream_conns) = spawn_http_proxy_harness_for_test().await;
        let mut client = tokio::net::TcpStream::connect(proxy).await.unwrap();
        let upstream_port = upstream.port();
        let base = format!("http://127.0.0.1:{upstream_port}/");

        client
            .write_all(
                format!(
                    "GET {base}first HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\
                     Proxy-Connection: keep-alive\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let (status, head, body) = read_http_response_for_test(&mut client).await;
        assert_eq!(status, 200, "first request: {head}");
        assert_eq!(body, b"/first");

        // 同一连接第二请求（改动前此处 EOF/断链）
        client
            .write_all(
                format!(
                    "GET {base}second HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\
                     Proxy-Connection: keep-alive\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let (status, head, body) = read_http_response_for_test(&mut client).await;
        assert_eq!(status, 200, "second request: {head}");
        assert_eq!(body, b"/second");

        // 未宣告 proxy keep-alive → 响应可读且随后干净 EOF
        client
            .write_all(
                format!("GET {base}third HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let (status, head, body) = read_http_response_for_test(&mut client).await;
        assert_eq!(status, 200, "third request: {head}");
        assert_eq!(body, b"/third");
        let mut rest = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), client.read_to_end(&mut rest))
            .await
            .expect("server must close after a request without Proxy-Connection: keep-alive")
            .unwrap();
        assert!(rest.is_empty(), "no extra bytes after close: {rest:?}");

        // 上游每请求一条新链路（对齐 Go handlePlainHTTP Dispatch per request）
        assert_eq!(
            upstream_conns.load(std::sync::atomic::Ordering::Relaxed),
            3,
            "one fresh upstream connection per request"
        );
    }

    /// P1-1：mixed 入站的 HTTP 分支同样要 keep-alive——首包 sniff 判 HTTP 后，
    /// 同一 TCP 连接上两个 plain 请求都必须成功（改动前单请求即断，第二个 EOF）。
    #[tokio::test]
    async fn mixed_http_keep_alive_reuses_connection_between_requests() {
        let (upstream, _conns) = spawn_http_upstream_for_test().await;
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(Arc::new(DialDispatch) as Arc<dyn xray_app_dispatcher::DispatchHandler>);
        let listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        tokio::spawn(serve_mixed(
            listener,
            ohm,
            Arc::new(ServerConfig::default()),
            Arc::new(HttpServerConfig::default()),
            Some(std::time::Duration::from_secs(5)),
            std::time::Duration::from_secs(5),
            test_plugin_ctx("mixed"),
        ));

        let mut client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let upstream_port = upstream.port();
        let base = format!("http://127.0.0.1:{upstream_port}/");
        for path in ["first", "second"] {
            client
                .write_all(
                    format!(
                        "GET {base}{path} HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\
                         Proxy-Connection: keep-alive\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let (status, head, body) = read_http_response_for_test(&mut client).await;
            assert_eq!(status, 200, "mixed keep-alive request {path}: {head}");
            assert_eq!(body, format!("/{path}").as_bytes(), "upstream body echo for {path}");
        }
    }

    /// ft58 S1：Content-Length 请求体必须精确消费后才读下一请求——POST+body 与
    /// 下一 GET 一次流水线写入，body 若被吞多/吞少第二请求必然错位。
    #[tokio::test]
    async fn http_keep_alive_consumes_content_length_body_before_next_request() {
        let (proxy, upstream, _conns) = spawn_http_proxy_harness_for_test().await;
        let mut client = tokio::net::TcpStream::connect(proxy).await.unwrap();
        let upstream_port = upstream.port();
        let base = format!("http://127.0.0.1:{upstream_port}/");
        let payload = "hello-proxy-body";
        let post = format!(
            "POST {base}upload HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\
             Proxy-Connection: keep-alive\r\nContent-Length: {}\r\n\r\n{payload}",
            payload.len()
        );
        let get = format!(
            "GET {base}after-post HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\
             Proxy-Connection: keep-alive\r\n\r\n"
        );
        client.write_all(format!("{post}{get}").as_bytes()).await.unwrap();

        let (status, head, body) = read_http_response_for_test(&mut client).await;
        assert_eq!(status, 200, "post response: {head}");
        assert_eq!(body, payload.as_bytes(), "upstream must echo the body");
        let (status, head, body) = read_http_response_for_test(&mut client).await;
        assert_eq!(status, 200, "request after body must not be misaligned: {head}");
        assert_eq!(body, b"/after-post");
    }

    /// ft58 S1：chunked 请求体逐帧消费到终止块后才读下一请求（帧原样转发，
    /// 转发头保留 transfer-encoding，与 Go ReadRequest 解码 + request.Write
    /// 重编码线路上等价）。
    #[tokio::test]
    async fn http_keep_alive_consumes_chunked_body_before_next_request() {
        let (proxy, upstream, _conns) = spawn_http_proxy_harness_for_test().await;
        let mut client = tokio::net::TcpStream::connect(proxy).await.unwrap();
        let upstream_port = upstream.port();
        let base = format!("http://127.0.0.1:{upstream_port}/");
        // 7 字节 + 2 字节两帧（非整缓冲对齐），终止块带空 trailer
        let post = format!(
            "POST {base}chunked HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\
             Proxy-Connection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nchunk-1\r\n2\r\nd!\r\n0\r\n\r\n"
        );
        let get = format!(
            "GET {base}after-chunked HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\
             Proxy-Connection: keep-alive\r\n\r\n"
        );
        client.write_all(format!("{post}{get}").as_bytes()).await.unwrap();

        let (status, head, body) = read_http_response_for_test(&mut client).await;
        assert_eq!(status, 200, "chunked post response: {head}");
        assert_eq!(body, b"chunk-1d!", "chunked body must be decoded by upstream");
        let (status, head, body) = read_http_response_for_test(&mut client).await;
        assert_eq!(status, 200, "request after chunked body must not be misaligned: {head}");
        assert_eq!(body, b"/after-chunked");
    }

    /// GH #613（生产主路 `handle_plain_http`）：请求体 chunk 数据后的定界不是 CRLF
    /// → 断链不回响应；坏定界不得以「合法 framing」过境到上游。
    #[tokio::test]
    async fn http_bad_request_chunk_delimiter_closes_without_forwarding() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
        tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            // 收到 EOF 为止全量捕获（坏帧下代理不会发完请求，上游不该回任何东西）
            let mut acc = Vec::new();
            let mut b = [0u8; 1024];
            loop {
                match sock.read(&mut b).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => acc.extend_from_slice(&b[..n]),
                }
            }
            let _ = tx.send(acc);
        });
        let proxy = spawn_http_proxy_for_test().await;
        let mut client = tokio::net::TcpStream::connect(proxy).await.unwrap();
        let port = upstream.port();
        client
            .write_all(
                format!(
                    "POST http://127.0.0.1:{port}/x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
                     Transfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();

        let mut resp = Vec::new();
        let _ =
            tokio::time::timeout(std::time::Duration::from_secs(5), client.read_to_end(&mut resp))
                .await
                .expect("connection must close after the bad chunk frame");
        assert!(resp.is_empty(), "no response bytes on bad chunk frame: {resp:?}");
        let forwarded = tokio::time::timeout(std::time::Duration::from_secs(5), rx)
            .await
            .expect("upstream must observe EOF")
            .unwrap();
        assert!(forwarded.ends_with(b"5\r\nhello"), "forwarded: {forwarded:?}");
        assert!(
            !forwarded.windows(2).any(|w| w == b"XX"),
            "bad delimiter reached upstream: {forwarded:?}"
        );
    }

    /// GH #613：上游 chunked 响应逐帧校验后转发——合法帧（含 trailer）逐字节到达；
    /// 坏定界（`XX`）到客户端即断流，不得把坏 framing 原样下发。
    #[tokio::test]
    async fn http_upstream_chunked_body_is_validated_frame_by_frame() {
        let head = b"HTTP/1.1 200 OK\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n";
        let proxy = spawn_http_proxy_for_test().await;

        let frames = &b"4\r\nWiki\r\n0\r\nX-Trailer: yes\r\n\r\n"[..];
        let mut raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        raw.extend_from_slice(frames);
        let upstream = spawn_owned_raw_response_upstream_for_test(raw).await;
        let port = upstream.port();
        let mut client = tokio::net::TcpStream::connect(proxy).await.unwrap();
        client
            .write_all(
                format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), client.read_to_end(&mut resp))
            .await
            .expect("chunked response must complete")
            .unwrap();
        let mut expected = head.to_vec();
        expected.extend_from_slice(frames);
        assert_eq!(resp, expected, "valid frames + trailer must arrive verbatim");

        let mut raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        raw.extend_from_slice(b"5\r\nhelloXX0\r\n\r\n");
        let upstream = spawn_owned_raw_response_upstream_for_test(raw).await;
        let port = upstream.port();
        let mut client = tokio::net::TcpStream::connect(proxy).await.unwrap();
        client
            .write_all(
                format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut resp = Vec::new();
        let _ =
            tokio::time::timeout(std::time::Duration::from_secs(5), client.read_to_end(&mut resp))
                .await
                .expect("connection must close after the bad chunk frame");
        let mut expected = head.to_vec();
        expected.extend_from_slice(b"5\r\nhello");
        assert_eq!(resp, expected, "bad delimiter must not reach the client");
    }

    /// 构造 header map（同名多值逐条 push，模拟线上重复头）。
    fn framing_headers(pairs: &[(&str, &str)]) -> HashMap<String, Vec<String>> {
        let mut headers: HashMap<String, Vec<String>> = HashMap::new();
        for (key, value) in pairs {
            headers.entry((*key).to_string()).or_default().push((*value).to_string());
        }
        headers
    }

    /// F8：请求定界走私加固（对齐 Go `fixLength`/`parseTransferEncoding`，
    /// net/http/transfer.go:661）。多值 CL 不一致、非法 CL 值、非单一 chunked
    /// TE 全部拒绝（Go 侧 `ReadRequest` 报错 → 断链）。
    #[test]
    fn request_framing_rejects_conflicting_content_length_and_bad_values() {
        assert!(
            plan_request_framing(
                &framing_headers(&[("content-length", "5"), ("content-length", "6")]),
                HttpVersion::H11,
            )
            .is_err()
        );
        // 空 / 负数 / 带符号 / 非数字 / 超 i64::MAX（Go ParseUint(…, 63) 全拒）
        for bad in ["", " -1", "+5", "abc", "12a", "9223372036854775808"] {
            assert!(
                plan_request_framing(
                    &framing_headers(&[("content-length", bad)]),
                    HttpVersion::H11
                )
                .is_err(),
                "Content-Length {bad:?} must be rejected"
            );
        }
        // TE：多个头 / 多编码栈 / 未知编码 → 拒绝
        assert!(
            plan_request_framing(
                &framing_headers(&[
                    ("transfer-encoding", "chunked"),
                    ("transfer-encoding", "chunked"),
                ]),
                HttpVersion::H11,
            )
            .is_err()
        );
        assert!(
            plan_request_framing(
                &framing_headers(&[("transfer-encoding", "gzip, chunked")]),
                HttpVersion::H11,
            )
            .is_err()
        );
        assert!(
            plan_request_framing(
                &framing_headers(&[("transfer-encoding", "identity")]),
                HttpVersion::H11,
            )
            .is_err()
        );
    }

    /// D-H6：HTTP/1.0 的 `Transfer-Encoding` 一律删除并忽略（Go
    /// `net/http/transfer.go:631-641`：先 `delete(t.Header,"Transfer-Encoding")`，
    /// 再 `if !t.protoAtLeast(1,1) { return nil }`，Issue 12785）——1.0 请求按无
    /// TE 定界正常转发，且转发头里不再有 TE；1.1 同输入仍拒（走私敏感面不变）。
    #[test]
    fn request_framing_ignores_transfer_encoding_on_http_1_0() {
        for te in ["gzip", "chunked", "gzip, chunked"] {
            let headers = framing_headers(&[("transfer-encoding", te)]);
            let (plan, forward) =
                plan_request_framing(&headers, HttpVersion::H10).expect("1.0 忽略 TE");
            assert!(matches!(plan, RequestBodyPlan::None), "TE={te}");
            assert!(!forward.contains_key("transfer-encoding"), "1.0 必须删除 TE（TE={te}）");
        }
        // HTTP/1.1 走私敏感面不变：单一 `chunked` 仍是 chunked，其余仍拒。
        let chunked = framing_headers(&[("transfer-encoding", "chunked")]);
        let (plan, _) = plan_request_framing(&chunked, HttpVersion::H11).unwrap();
        assert!(matches!(plan, RequestBodyPlan::Chunked));
        assert!(matches!(
            plan_request_framing(&chunked, HttpVersion::H10).unwrap().0,
            RequestBodyPlan::None
        ));
        for te in ["gzip", "gzip, chunked", "identity"] {
            assert!(
                plan_request_framing(
                    &framing_headers(&[("transfer-encoding", te)]),
                    HttpVersion::H11
                )
                .is_err(),
                "HTTP/1.1 的 TE={te} 仍须拒绝"
            );
        }
        // 1.0 + TE 与 CL 并存：TE 丢弃后按 CL 定界（Go fixLength 语义）
        let headers = framing_headers(&[("transfer-encoding", "gzip"), ("content-length", "5")]);
        let (plan, _) = plan_request_framing(&headers, HttpVersion::H10).unwrap();
        assert!(matches!(plan, RequestBodyPlan::Length(5)));
    }

    /// F8：值相同的重复 CL 折叠为一条；chunked 与 CL 并存时 chunked 生效且转发
    /// 头删除 CL（RFC 9112 §6.3 中间件义务，防 CL.TE 走私；对齐 Go
    /// `fixLength` 的 `header.Del("Content-Length")`）。
    #[test]
    fn request_framing_dedupes_content_length_and_drops_it_for_chunked() {
        let headers = framing_headers(&[("content-length", "42"), ("content-length", "42")]);
        let (plan, forward) = plan_request_framing(&headers, HttpVersion::H11).unwrap();
        assert!(matches!(plan, RequestBodyPlan::Length(42)));
        assert_eq!(forward.get("content-length"), Some(&vec!["42".to_string()]));

        let headers = framing_headers(&[("content-length", "5"), ("transfer-encoding", "chunked")]);
        let (plan, forward) = plan_request_framing(&headers, HttpVersion::H11).unwrap();
        assert!(matches!(plan, RequestBodyPlan::Chunked));
        assert!(!forward.contains_key("content-length"), "chunked 生效时 CL 必须删除");
        assert_eq!(forward.get("transfer-encoding"), Some(&vec!["chunked".to_string()]));
    }

    /// F8：坏头行（无冒号）不再被静默跳过——整条响应作废走 503（Go textproto
    /// 严格语义）。静默跳过会让畸形行被忽略而按 CL 定界，留下走私空间。
    #[test]
    fn parse_head_block_rejects_header_line_without_colon() {
        // 头块契约：不含结尾空行（`\r\n\r\n` 已被调用方切掉，最后一行无尾随 CRLF）
        assert!(parse_head_block(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nbogus").is_none());
        let (_, code, headers) = parse_head_block(b"HTTP/1.1 200 OK\r\nContent-Length: 5")
            .expect("well-formed head must parse");
        assert_eq!(code, 200);
        assert_eq!(headers.get("content-length"), Some(&vec!["5".to_string()]));
    }

    /// bd t3lzr 残余：响应头值可以是任意字节（Go 全程按字节），解析/回写必须 1:1
    /// ——`from_utf8_lossy` 会把 `e9ff` 变成 U+FFFD 再被放大成 `efbfbdefbfbd`。
    #[test]
    fn parse_head_block_keeps_non_utf8_response_header_bytes() {
        let (status_line, code, headers) =
            parse_head_block(b"HTTP/1.1 200 OK\r\nX-Bin: \xe9\xff\r\nContent-Length: 5")
                .expect("head must parse");
        assert_eq!(code, 200);
        assert_eq!(status_line, "HTTP/1.1 200 OK");
        let value = &headers["x-bin"][0];
        assert_eq!(latin1_encode(value), b"\xe9\xff", "非 UTF-8 头值不得退化成 U+FFFD");
        // 回写侧（客户端可见）同样原字节——这里走 101 透传重建（头名按解析后的小写
        // 形态写回，属既有实现），故断言值字节本身：
        let head = serialize_raw_response_head(&ResponseHead {
            status_line,
            code,
            headers,
            leftover: Vec::new(),
        });
        assert!(head.windows(2).any(|w| w == b"\xe9\xff"), "回写头块丢字节: {head:?}");
        assert!(!head.windows(3).any(|w| w == "\u{fffd}".as_bytes()), "回写出现 U+FFFD: {head:?}");
    }

    /// bd t3lzr 残余 + GH #613：下行 pipe 读侧适配（[`PipeChunkSource`]）经共享
    /// relay 转发 chunked body——响应头块捎带的 leftover、非 UTF-8 trailer 值逐字节
    /// 保真，终止块之后的字节不属于本响应（不下发）。
    #[tokio::test]
    async fn pipe_chunk_source_relays_chunked_body_verbatim() {
        let body = &b"4\r\nWiki\r\n0\r\nX-Trail: \xe9\xff\r\n\r\n"[..];
        let (mut dn_r, mut dn_w) = xray_buf::pipe::new();
        // 头块之后多读到的 3 字节是 leftover，其余在 pipe 里；终止块后再塞一段
        // 不属于本响应的字节。
        let mut mb = xray_buf::multi::MultiBuffer::new();
        mb.merge_bytes(&body[3..]);
        mb.merge_bytes(b"not-part-of-the-response");
        dn_w.write_multi_buffer(mb).await.unwrap();
        dn_w.close().unwrap();
        let mut out = Vec::new();
        let mut source = PipeChunkSource { buf: body[..3].to_vec(), pos: 0, pipe: &mut dn_r };
        relay_chunked_frames(&mut source, &mut out).await.unwrap();
        assert_eq!(out, body, "非 UTF-8 trailer 与帧字节必须逐字节到达");
    }

    /// GH #613：pipe 读侧走同一套帧校验——坏定界 / 截断都不得下发。
    #[tokio::test]
    async fn pipe_chunk_source_rejects_bad_chunk_delimiter_and_truncation() {
        let (mut dn_r, mut dn_w) = xray_buf::pipe::new();
        let mut mb = xray_buf::multi::MultiBuffer::new();
        mb.merge_bytes(b"4\r\nWikiXX0\r\n\r\n");
        dn_w.write_multi_buffer(mb).await.unwrap();
        dn_w.close().unwrap();
        let mut out = Vec::new();
        let mut source = PipeChunkSource { buf: Vec::new(), pos: 0, pipe: &mut dn_r };
        let err = relay_chunked_frames(&mut source, &mut out).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(out, b"4\r\nWiki", "bad delimiter must not be forwarded");

        let (mut dn_r, mut dn_w) = xray_buf::pipe::new();
        let mut mb = xray_buf::multi::MultiBuffer::new();
        mb.merge_bytes(b"4\r\nWik");
        dn_w.write_multi_buffer(mb).await.unwrap();
        dn_w.close().unwrap();
        let mut out = Vec::new();
        let mut source = PipeChunkSource { buf: Vec::new(), pos: 0, pipe: &mut dn_r };
        let err = relay_chunked_frames(&mut source, &mut out).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    /// F8：多值 CL 不一致的请求直接被拒——客户端读到 EOF、零响应字节，且不
    /// 触发任何上游拨号（对齐 Go `ReadRequest` 失败后不回包断链）。
    #[tokio::test]
    async fn http_conflicting_duplicate_content_length_closes_connection() {
        let (proxy, upstream, upstream_conns) = spawn_http_proxy_harness_for_test().await;
        let mut client = tokio::net::TcpStream::connect(proxy).await.unwrap();
        let upstream_port = upstream.port();
        client
            .write_all(
                format!(
                    "POST http://127.0.0.1:{upstream_port}/smuggle HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhelloX"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut resp = Vec::new();
        let mut buf = [0u8; 4096];
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                match client.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => resp.extend_from_slice(&buf[..n]),
                    // Windows：关闭时仍有未读客户端字节（body）→ RST 而非 FIN
                    // （F6 已知项，不在本修复范围）；协议层判定只看「无响应字节」。
                    Err(_) => break,
                }
            }
        })
        .await
        .expect("malformed request must end the connection");
        assert!(
            resp.is_empty(),
            "no response bytes on framing error: {:?}",
            String::from_utf8_lossy(&resp)
        );
        assert_eq!(
            upstream_conns.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "framing error must be rejected before dispatch"
        );
    }

    /// F8：值相同的重复 CL 转发时只留一条（上游收到的头块里只有一次
    /// content-length，body 按该长度转发一次）。
    #[tokio::test]
    async fn http_identical_duplicate_content_length_is_forwarded_once() {
        let (upstream, captured) = spawn_capturing_http_upstream_for_test().await;
        let proxy = spawn_http_proxy_for_test().await;
        let mut client = tokio::net::TcpStream::connect(proxy).await.unwrap();
        let upstream_port = upstream.port();
        client
            .write_all(
                format!(
                    "POST http://127.0.0.1:{upstream_port}/dup HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let (status, head, body) = read_http_response_for_test(&mut client).await;
        assert_eq!(status, 200, "{head}");
        assert_eq!(body, b"hello", "body forwarded once per Content-Length");

        let forwarded = captured.lock().unwrap().to_ascii_lowercase();
        assert_eq!(
            forwarded.matches("content-length:").count(),
            1,
            "duplicate Content-Length must be collapsed: {forwarded}"
        );
    }

    /// F8（CL.TE）：CL 与 `Transfer-Encoding: chunked` 并存 → chunked 生效、
    /// 转发头删除 CL，chunked 帧原样到达上游（不出现「两者都信」）。
    #[tokio::test]
    async fn http_content_length_with_chunked_drops_length_on_forward() {
        let (upstream, captured) = spawn_capturing_http_upstream_for_test().await;
        let proxy = spawn_http_proxy_for_test().await;
        let mut client = tokio::net::TcpStream::connect(proxy).await.unwrap();
        let upstream_port = upstream.port();
        client
            .write_all(
                format!(
                    "POST http://127.0.0.1:{upstream_port}/te HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nContent-Length: 999\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let (status, head, body) = read_http_response_for_test(&mut client).await;
        assert_eq!(status, 200, "{head}");
        assert_eq!(body, b"hello", "chunked body must reach upstream");

        let forwarded = captured.lock().unwrap().to_ascii_lowercase();
        assert!(forwarded.contains("transfer-encoding: chunked"), "{forwarded}");
        assert!(
            !forwarded.contains("content-length"),
            "Content-Length must be dropped when chunked: {forwarded}"
        );
    }

    /// F4：101 Switching Protocols 头块原样交给客户端（`Upgrade` 与
    /// `Connection: Upgrade` 不被当 hop-by-hop 剥掉，RFC 7230 §6.7），随后是
    /// 裸隧道字节流直到上游断开。
    #[tokio::test]
    async fn http_101_switching_protocols_keeps_upgrade_headers() {
        let upstream = spawn_raw_response_upstream_for_test(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n\x00tunnel-bytes",
        )
        .await;
        let proxy = spawn_http_proxy_for_test().await;
        let mut client = tokio::net::TcpStream::connect(proxy).await.unwrap();
        let upstream_port = upstream.port();
        client
            .write_all(
                format!(
                    "GET http://127.0.0.1:{upstream_port}/ws HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), client.read_to_end(&mut resp))
            .await
            .expect("101 + tunnel bytes then EOF")
            .unwrap();

        let text = String::from_utf8_lossy(&resp).to_ascii_lowercase();
        assert!(text.starts_with("http/1.1 101 switching protocols\r\n"), "{text}");
        assert!(text.contains("upgrade: websocket"), "Upgrade must survive: {text}");
        assert!(text.contains("connection: upgrade"), "Connection: Upgrade must survive: {text}");
        assert!(resp.ends_with(b"\x00tunnel-bytes"), "tunnel bytes must pass through: {resp:?}");
    }

    /// b2e：SOCKS UDP ASSOCIATE relay 经 dispatcher（UdpDispatchSession）。
    #[tokio::test]
    async fn socks_udp_dispatch_roundtrip() {
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let handler: Arc<dyn xray_app_dispatcher::DispatchHandler> =
            Arc::new(MarkerUdpDispatch { marker: b"via-dispatch" });
        // 客户端先 bind：expected 取客户端地址（来源过滤，bd wq16g）
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = TempUdpRelay::new(relay, client.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = handle_udp_associate(
                relay,
                handler,
                std::time::Duration::from_secs(300),
                String::new(),
                0,
            )
            .await;
        });

        // 客户端 → relay socket：SOCKS5 UDP 请求帧（目标仅作路由地址，不打真实包）
        let target = SocksAddr { host: Host::Ipv4(std::net::Ipv4Addr::new(8, 8, 8, 8)), port: 53 };
        client.send_to(&encode_udp_packet(&target, b"ping").unwrap(), relay_addr).await.unwrap();

        // 响应必须是 MarkerUdpDispatch 写回的标记帧（raw 直连路径给不出）
        let mut rbuf = [0u8; 1500];
        let (n, _) =
            tokio::time::timeout(std::time::Duration::from_secs(5), client.recv_from(&mut rbuf))
                .await
                .expect("response via dispatcher within 5s")
                .unwrap();
        let (_src, payload) = decode_udp_packet(&rbuf[..n]).unwrap();
        assert_eq!(payload, b"via-dispatch");
    }

    /// wq16g 夹具：每收一帧原样回显（来源 = 请求 target），用来观测某数据报
    /// 是否真的被 relay 放行到 dispatch。
    #[derive(Debug)]
    struct EchoUdpDispatch;

    impl xray_app_dispatcher::DispatchHandler for EchoUdpDispatch {
        fn tag(&self) -> &str {
            "echo-udp-dispatch"
        }

        fn dispatch(
            &self,
            dest: &Destination,
            link: Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            let source = Destination::udp(dest.address().clone(), dest.port());
            Box::pin(async move {
                let Link { mut reader, mut writer, .. } = link;
                while let Ok(mb) = reader.read_multi_buffer().await {
                    let flat = mb.to_vec();
                    let mut cursor = std::io::Cursor::new(&flat[..]);
                    let mut pr = xray_xudp::packet::PacketReader::new(&mut cursor);
                    while let Ok(Some(pkt)) = pr.read_packet() {
                        let (data, _) = pkt.into_parts();
                        let mut frame = Vec::with_capacity(data.len() + 64);
                        let mut pw = xray_xudp::packet::PacketWriter::new(
                            &mut frame,
                            source.clone(),
                            [0u8; 8],
                        );
                        let _ = pw.write_packet(&data);
                        drop(pw);
                        let mut mb = xray_buf::multi::MultiBuffer::new();
                        mb.merge_bytes(&frame);
                        let _ = writer.write_multi_buffer(mb).await;
                    }
                }
            })
        }
    }

    /// 读一个 relay 回发的 SOCKS5 UDP 响应帧的 payload（5s 上限）。
    async fn recv_relay_payload(sock: &UdpSocket) -> Vec<u8> {
        let mut rbuf = [0u8; 1500];
        let (n, _) =
            tokio::time::timeout(std::time::Duration::from_secs(5), sock.recv_from(&mut rbuf))
                .await
                .expect("relay response within 5s")
                .unwrap();
        decode_udp_packet(&rbuf[..n]).unwrap().1.to_vec()
    }

    /// 静默观察窗：窗口内收到任何数据报即判定「被转发」。
    const DROP_WINDOW: std::time::Duration = std::time::Duration::from_millis(300);

    /// 断言 `sock` 在 [`DROP_WINDOW`] 内收不到任何数据报。
    async fn assert_dropped(sock: &UdpSocket, why: &str) {
        let mut rbuf = [0u8; 1500];
        let got = tokio::time::timeout(DROP_WINDOW, sock.recv_from(&mut rbuf)).await;
        assert!(got.is_err(), "{why}");
    }

    fn udp_test_frame(payload: &[u8]) -> Vec<u8> {
        let target = SocksAddr { host: Host::Ipv4(std::net::Ipv4Addr::new(8, 8, 8, 8)), port: 53 };
        encode_udp_packet(&target, payload).expect("socks udp frame encodes")
    }

    /// wq16g：relay 只接受客户端源**端口**——同 IP 不同端口的冒充帧必须被丢弃
    /// （不转发到 dispatch，也不改写 expected）。
    ///
    /// 判别器：冒充包若被放行，dispatch 会回显并把结果发给 expected（客户端）
    /// 或 last_client（冒充方，修前语义），两侧都能观测到——两个方向都断言为空。
    #[tokio::test]
    async fn socks_udp_associate_drops_foreign_source_port() {
        let relay_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_sock.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let impostor = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert_ne!(client.local_addr().unwrap(), impostor.local_addr().unwrap());
        let handler: Arc<dyn xray_app_dispatcher::DispatchHandler> = Arc::new(EchoUdpDispatch);
        let relay = TempUdpRelay::new(relay_sock, client.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = handle_udp_associate(
                relay,
                handler,
                std::time::Duration::from_secs(300),
                String::new(),
                0,
            )
            .await;
        });

        // 1. 合法来源：转发 + 回显
        client.send_to(&udp_test_frame(b"legit-1"), relay_addr).await.unwrap();
        assert_eq!(recv_relay_payload(&client).await, b"legit-1");

        // 2. 冒充来源（同 IP、别的端口）：不得转发（两侧都收不到回显）
        impostor.send_to(&udp_test_frame(b"evil"), relay_addr).await.unwrap();
        assert_dropped(&impostor, "foreign source port must not receive relay responses").await;
        assert_dropped(&client, "foreign frame must not be forwarded to dispatch (no echo)").await;

        // 3. expected 未被冒充包改写：客户端仍能正常往返
        client.send_to(&udp_test_frame(b"legit-2"), relay_addr).await.unwrap();
        assert_eq!(recv_relay_payload(&client).await, b"legit-2");
    }

    /// wq16g：来源**IP** 不匹配（不同主机）的帧即使最先到达也不得被接受。
    /// 生产装配 `temp_udp_relay` 的同款路径：expected = TCP 对端 IP + 端口 0（首包锁定）。
    ///
    /// 不实际 bind 第二个回环 IP——macOS CI 的 lo0 默认只有 127.0.0.1，
    /// `bind(127.0.0.2)` 会 EADDRNOTAVAIL（run 40691168154 实证）。改为反向：
    /// expected 指向 127.0.0.2（本机无人绑定），从 127.0.0.1 发来的帧即
    /// 「来源 IP 不匹配」，必须丢弃。
    #[tokio::test]
    async fn socks_udp_associate_drops_foreign_ip_frame() {
        let relay_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_sock.local_addr().unwrap();
        let handler: Arc<dyn xray_app_dispatcher::DispatchHandler> = Arc::new(EchoUdpDispatch);
        // 请求地址未指定 → 第一分支：expected = TCP 对端 IP（127.0.0.2）+ 端口 0
        let request = SocksAddr { host: Host::Ipv4(std::net::Ipv4Addr::UNSPECIFIED), port: 0 };
        let relay = temp_udp_relay(relay_sock, &request, "127.0.0.2:9".parse().unwrap());
        tokio::spawn(async move {
            let _ = handle_udp_associate(
                relay,
                handler,
                std::time::Duration::from_secs(300),
                String::new(),
                0,
            )
            .await;
        });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(&udp_test_frame(b"evil"), relay_addr).await.unwrap();
        assert_dropped(&client, "foreign source ip must be dropped").await;
    }

    /// jzre9：ASSOCIATE **显式**指定来源 IP:port（Go `protocol.go:211-219` 第二分支）
    /// 时 expected 在握手期即钉死——同 IP 其它端口先到的包既不得被放行，也不得
    /// 改写 expected（回退成首包锁定则本测试红：冒充包会被接受并把回响发给自己，
    /// 随后真实客户端被拒）。
    #[tokio::test]
    async fn socks_udp_associate_explicit_addr_pins_expected() {
        let relay_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_sock.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let impostor = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let request = SocksAddr {
            host: Host::Ipv4(std::net::Ipv4Addr::LOCALHOST),
            port: client.local_addr().unwrap().port(),
        };
        let handler: Arc<dyn xray_app_dispatcher::DispatchHandler> = Arc::new(EchoUdpDispatch);
        // TCP 对端与请求地址不同端口：第二分支忽略 peer，回响只给请求 IP:port
        let relay = temp_udp_relay(relay_sock, &request, "127.0.0.1:9".parse().unwrap());
        tokio::spawn(async move {
            let _ = handle_udp_associate(
                relay,
                handler,
                std::time::Duration::from_secs(300),
                String::new(),
                0,
            )
            .await;
        });

        // 1. 冒充包（同 IP、别的端口）先发：必须丢弃，不得锁定 expected
        impostor.send_to(&udp_test_frame(b"evil"), relay_addr).await.unwrap();
        assert_dropped(&impostor, "explicit request addr must not be overwritten by first packet")
            .await;

        // 2. 请求指定的客户端正常往返
        client.send_to(&udp_test_frame(b"legit"), relay_addr).await.unwrap();
        assert_eq!(recv_relay_payload(&client).await, b"legit");
        assert_dropped(&impostor, "relay responses must go to the explicit request addr only")
            .await;
    }

    /// jzre9 回退保护：请求地址未指定（0.0.0.0:0）时仍走首包锁定分支——客户端
    /// 实际源端口与请求端口（0）不同也必须被接受（若被改成「钉死请求 IP:port」则红）。
    #[tokio::test]
    async fn socks_udp_associate_unspecified_addr_keeps_first_packet_lock() {
        let relay_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_sock.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let request = SocksAddr { host: Host::Ipv4(std::net::Ipv4Addr::UNSPECIFIED), port: 0 };
        let handler: Arc<dyn xray_app_dispatcher::DispatchHandler> = Arc::new(EchoUdpDispatch);
        let relay = temp_udp_relay(relay_sock, &request, "127.0.0.1:9".parse().unwrap());
        tokio::spawn(async move {
            let _ = handle_udp_associate(
                relay,
                handler,
                std::time::Duration::from_secs(300),
                String::new(),
                0,
            )
            .await;
        });

        client.send_to(&udp_test_frame(b"first"), relay_addr).await.unwrap();
        assert_eq!(recv_relay_payload(&client).await, b"first");
    }

    /// UDP associate 空闲时限（Go server.go:171-175 SetTimeout(ConnectionIdle)）：
    /// 静默 relay 在 idle 到期后自行退出（task 结束）；活动续期——每次收发包
    /// 重置 deadline，持续活动下不退出。
    #[tokio::test]
    async fn socks_udp_associate_idle_timeout_expires_silent_relay() {
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let handler: Arc<dyn xray_app_dispatcher::DispatchHandler> =
            Arc::new(MarkerUdpDispatch { marker: b"idle" });
        let task = tokio::spawn(async move {
            let relay = TempUdpRelay::new(relay, "127.0.0.1:0".parse().unwrap());
            let _ = handle_udp_associate(
                relay,
                handler,
                std::time::Duration::from_millis(150),
                String::new(),
                0,
            )
            .await;
        });
        // 不发任何包：150ms 空闲后 relay 必须退出
        tokio::time::timeout(std::time::Duration::from_secs(3), task)
            .await
            .expect("silent relay must exit on idle timeout")
            .ok();
    }

    /// 留存 link 的 dispatch（完成但不关链路）：UdpDispatchSession 的会话
    /// 持续存活（对齐慢速真实上游），recv_packet 永不就绪，relay 只被
    /// recv_from 活动 / idle 超时驱动。
    struct KeepLinkDispatch {
        keepers: Arc<parking_lot::Mutex<Vec<Link>>>,
    }
    impl std::fmt::Debug for KeepLinkDispatch {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("KeepLinkDispatch")
        }
    }
    impl xray_app_dispatcher::DispatchHandler for KeepLinkDispatch {
        fn tag(&self) -> &str {
            "keep-link"
        }

        fn dispatch(
            &self,
            _dest: &Destination,
            link: Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            self.keepers.lock().push(link);
            Box::pin(async move {})
        }
    }

    /// 活动续期：每 60ms 一包（短于 150ms idle），relay 在 >400ms 观察窗内
    /// 保持存活；停发后再在 idle 内退出。
    #[tokio::test]
    async fn socks_udp_associate_idle_timeout_renews_on_activity() {
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let handler: Arc<dyn xray_app_dispatcher::DispatchHandler> =
            Arc::new(KeepLinkDispatch { keepers: Arc::new(parking_lot::Mutex::new(Vec::new())) });
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = TempUdpRelay::new(relay, client.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let _ = handle_udp_associate(
                relay,
                handler,
                std::time::Duration::from_millis(150),
                String::new(),
                0,
            )
            .await;
        });
        let target = SocksAddr { host: Host::Ipv4(std::net::Ipv4Addr::new(8, 8, 8, 8)), port: 53 };
        let t0 = std::time::Instant::now();
        while t0.elapsed() < std::time::Duration::from_millis(400) {
            let _ = client.send_to(&encode_udp_packet(&target, b"ping").unwrap(), relay_addr).await;
            tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        }
        assert!(!task.is_finished(), "active relay must survive beyond one idle window");
        // 停发：idle 内退出
        tokio::time::timeout(std::time::Duration::from_secs(3), task)
            .await
            .expect("relay must exit after activity stops")
            .ok();
    }

    /// b2e：dokodemo UDP inbound 经 dispatcher（固定 dest）。
    #[tokio::test]
    async fn dokodemo_udp_dispatch_roundtrip() {
        let hub =
            xray_transport::udp::hub::UdpHub::listen("127.0.0.1:0".parse().unwrap(), &[], None)
                .await
                .unwrap();
        let local = hub.local_addr().unwrap();
        let handler: Arc<dyn xray_app_dispatcher::DispatchHandler> =
            Arc::new(MarkerUdpDispatch { marker: b"dokodemo-via-dispatch" });
        let dest =
            Destination::udp(Address::IPv4(std::net::Ipv4Addr::new(8, 8, 8, 8)), Port::new(53));
        tokio::spawn(async move {
            let _ = serve_dokodemo_udp_on(hub, handler, Some(dest), 0, test_plugin_ctx("dokodemo"))
                .await;
        });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"ping", local).await.unwrap();
        let mut rbuf = [0u8; 1500];
        let (n, _) =
            tokio::time::timeout(std::time::Duration::from_secs(5), client.recv_from(&mut rbuf))
                .await
                .expect("response via dispatcher within 5s")
                .unwrap();
        assert_eq!(&rbuf[..n], b"dokodemo-via-dispatch");
    }

    /// bd 307tw：UDP 会话同样把 settings.userLevel 带进 access.level（Go
    /// dokodemo.go:142 的 `inbound.User.Level` 对 TCP/UDP 同源；dispatcher 据此
    /// `policy_for_level(level)` 取会话策略）。
    #[derive(Debug)]
    struct LevelCaptureUdpDispatch {
        level: Arc<parking_lot::Mutex<Option<u32>>>,
    }

    impl LevelCaptureUdpDispatch {
        fn respond(dest: &Destination, link: Link) -> xray_app_dispatcher::default::PinFuture<()> {
            let source = Destination::udp(dest.address().clone(), dest.port());
            Box::pin(async move {
                let Link { mut writer, .. } = link;
                let mut frame = Vec::new();
                let mut pw = xray_xudp::packet::PacketWriter::new(&mut frame, source, [0u8; 8]);
                let _ = pw.write_packet(b"level-udp");
                drop(pw);
                let mut mb = xray_buf::multi::MultiBuffer::new();
                mb.merge_bytes(&frame);
                let _ = writer.write_multi_buffer(mb).await;
            })
        }
    }

    impl xray_app_dispatcher::DispatchHandler for LevelCaptureUdpDispatch {
        fn tag(&self) -> &str {
            "level-capture-udp"
        }

        fn dispatch(
            &self,
            dest: &Destination,
            link: Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            Self::respond(dest, link)
        }

        fn dispatch_with_access(
            &self,
            dest: &Destination,
            link: Link,
            access: xray_app_dispatcher::AccessContext,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            *self.level.lock() = Some(access.level);
            Self::respond(dest, link)
        }
    }

    #[tokio::test]
    async fn dokodemo_udp_user_level_reaches_dispatch() {
        let hub =
            xray_transport::udp::hub::UdpHub::listen("127.0.0.1:0".parse().unwrap(), &[], None)
                .await
                .unwrap();
        let local = hub.local_addr().unwrap();
        let level = Arc::new(parking_lot::Mutex::new(None));
        let handler: Arc<dyn xray_app_dispatcher::DispatchHandler> =
            Arc::new(LevelCaptureUdpDispatch { level: Arc::clone(&level) });
        let dest =
            Destination::udp(Address::IPv4(std::net::Ipv4Addr::new(8, 8, 8, 8)), Port::new(53));
        tokio::spawn(async move {
            let _ = serve_dokodemo_udp_on(hub, handler, Some(dest), 9, test_plugin_ctx("dokodemo"))
                .await;
        });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"ping", local).await.unwrap();
        let mut rbuf = [0u8; 1500];
        tokio::time::timeout(std::time::Duration::from_secs(5), client.recv_from(&mut rbuf))
            .await
            .expect("response via dispatcher within 5s")
            .unwrap();
        assert_eq!(*level.lock(), Some(9), "userLevel 必须进 UDP 会话 access.level");
    }

    /// per-peer：每个 peer 的 dispatch 会话各自回发标记帧——两个客户端并发，
    /// 各自只收到自己会话的响应（旧单 session+last_peer 模型下两客户端共享
    /// 一个 dispatch，只会出现同一个标记 / 回包串扰）。
    #[derive(Debug)]
    struct CounterUdpDispatch {
        counter: std::sync::atomic::AtomicU32,
    }

    impl xray_app_dispatcher::DispatchHandler for CounterUdpDispatch {
        fn tag(&self) -> &str {
            "counter-udp-dispatch"
        }

        fn dispatch(
            &self,
            dest: &Destination,
            link: Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            let n = self.counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let marker = format!("peer-{n}");
            let source = Destination::udp(dest.address().clone(), dest.port());
            Box::pin(async move {
                let Link { mut writer, .. } = link;
                let mut frame = Vec::with_capacity(marker.len() + 64);
                let mut pw = xray_xudp::packet::PacketWriter::new(&mut frame, source, [0u8; 8]);
                let _ = pw.write_packet(marker.as_bytes());
                drop(pw);
                let mut mb = xray_buf::multi::MultiBuffer::new();
                mb.merge_bytes(&frame);
                let _ = writer.write_multi_buffer(mb).await;
            })
        }
    }
    #[tokio::test]
    async fn dokodemo_udp_per_peer_sessions_no_cross_delivery() {
        let hub =
            xray_transport::udp::hub::UdpHub::listen("127.0.0.1:0".parse().unwrap(), &[], None)
                .await
                .unwrap();
        let local = hub.local_addr().unwrap();
        let handler: Arc<dyn xray_app_dispatcher::DispatchHandler> =
            Arc::new(CounterUdpDispatch { counter: std::sync::atomic::AtomicU32::new(0) });
        let dest =
            Destination::udp(Address::IPv4(std::net::Ipv4Addr::new(8, 8, 8, 8)), Port::new(53));
        tokio::spawn(async move {
            let _ = serve_dokodemo_udp_on(hub, handler, Some(dest), 0, test_plugin_ctx("dokodemo"))
                .await;
        });

        let client_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_a.send_to(b"from-a", local).await.unwrap();
        client_b.send_to(b"from-b", local).await.unwrap();

        async fn recv_marker(sock: &UdpSocket) -> String {
            let mut rbuf = [0u8; 1500];
            let (n, _) =
                tokio::time::timeout(std::time::Duration::from_secs(5), sock.recv_from(&mut rbuf))
                    .await
                    .expect("per-peer response within 5s")
                    .unwrap();
            String::from_utf8_lossy(&rbuf[..n]).into_owned()
        }
        let (ma, mb) = tokio::join!(recv_marker(&client_a), recv_marker(&client_b));

        // 恰好两个会话各发各的标记：集合为 {peer-0, peer-1} 且互不相同
        // （共享单 session 模型只会产出同一个标记，且可能串投）。
        let mut markers = vec![ma.as_str(), mb.as_str()];
        markers.sort_unstable();
        assert_eq!(markers, vec!["peer-0", "peer-1"], "each peer must get its own session marker");
    }

    /// 每次 dispatch 都立刻关闭响应流 ⇒ relay 建完即因 `recv_packet` 返回
    /// `Ok(None)` 退出（#131 的触发条件）。
    #[derive(Debug)]
    struct CloseImmediatelyUdpDispatch {
        dispatches: Arc<std::sync::atomic::AtomicU32>,
    }

    impl xray_app_dispatcher::DispatchHandler for CloseImmediatelyUdpDispatch {
        fn tag(&self) -> &str {
            "close-immediately-udp-dispatch"
        }

        fn dispatch(
            &self,
            _dest: &Destination,
            link: Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            self.dispatches.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Box::pin(async move { drop(link) })
        }
    }

    /// #131：peer 会话 task 退出后，同一 peer 的后续包必须就地重建 relay。
    /// 旧实现里 tx 已关的条目只记一行日志并丢包，要等 60s 空闲清扫才恢复。
    #[tokio::test]
    async fn dokodemo_udp_recreates_peer_relay_after_session_exits() {
        let hub =
            xray_transport::udp::hub::UdpHub::listen("127.0.0.1:0".parse().unwrap(), &[], None)
                .await
                .unwrap();
        let local = hub.local_addr().unwrap();
        let dispatches = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let handler: Arc<dyn xray_app_dispatcher::DispatchHandler> =
            Arc::new(CloseImmediatelyUdpDispatch { dispatches: Arc::clone(&dispatches) });
        let dest =
            Destination::udp(Address::IPv4(std::net::Ipv4Addr::new(8, 8, 8, 8)), Port::new(53));
        tokio::spawn(async move {
            let _ = serve_dokodemo_udp_on(hub, handler, Some(dest), 0, test_plugin_ctx("dokodemo"))
                .await;
        });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // 一次会话只建立一条 dispatch link ⇒ 计数到 2 只可能来自重建。
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while dispatches.load(std::sync::atomic::Ordering::Relaxed) < 2
            && std::time::Instant::now() < deadline
        {
            client.send_to(b"ping", local).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let seen = dispatches.load(std::sync::atomic::Ordering::Relaxed);
        assert!(seen >= 2, "peer relay must be recreated after its task exits, dispatches={seen}");
    }

    fn tcp_opts() -> super::DokodemoTcpOptions {
        super::DokodemoTcpOptions {
            dest: Some(Destination::tcp(
                Address::IPv4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                Port::new(80),
            )),
            port_map: HashMap::new(),
            follow_redirect: false,
            tls: None,
            user_level: 0,
        }
    }

    #[test]
    fn resolve_dokodemo_port_map_rewrites_host_and_port() {
        let mut opts = tcp_opts();
        opts.port_map.insert("80".to_string(), "192.168.99.1:9090".to_string());
        let dest = super::resolve_dokodemo_tcp_dest(&opts, None, Some(80), None, None).unwrap();
        assert_eq!(dest.port().value(), 9090);
        match dest.address() {
            Address::IPv4(v4) => assert_eq!(v4.octets(), [192, 168, 99, 1]),
            other => panic!("expected mapped IPv4, got {other:?}"),
        }
    }

    #[test]
    fn resolve_dokodemo_port_map_port_only_keeps_address() {
        let mut opts = tcp_opts();
        opts.port_map.insert("80".to_string(), ":5353".to_string());
        let dest = super::resolve_dokodemo_tcp_dest(&opts, None, Some(80), None, None).unwrap();
        assert_eq!(dest.port().value(), 5353);
        match dest.address() {
            Address::IPv4(v4) => assert_eq!(v4.octets(), [10, 0, 0, 1]),
            other => panic!("expected predefined IPv4, got {other:?}"),
        }
    }

    #[test]
    fn resolve_dokodemo_port_map_domain_host() {
        let mut opts = tcp_opts();
        opts.port_map.insert("80".to_string(), "example.org:".to_string());
        let dest = super::resolve_dokodemo_tcp_dest(&opts, None, Some(80), None, None).unwrap();
        assert_eq!(dest.port().value(), 80);
        match dest.address() {
            Address::Domain(d) => assert_eq!(d, "example.org"),
            other => panic!("expected Domain, got {other:?}"),
        }
    }

    #[test]
    fn resolve_dokodemo_port_map_no_match_uses_predefined() {
        let mut opts = tcp_opts();
        opts.port_map.insert("443".to_string(), "192.168.99.1:9090".to_string());
        let dest = super::resolve_dokodemo_tcp_dest(&opts, None, Some(80), None, None).unwrap();
        assert_eq!(dest.port().value(), 80);
        match dest.address() {
            Address::IPv4(v4) => assert_eq!(v4.octets(), [10, 0, 0, 1]),
            other => panic!("expected predefined IPv4, got {other:?}"),
        }
    }

    #[test]
    fn resolve_dokodemo_sni_overrides_address_keeps_port() {
        let mut opts = tcp_opts();
        opts.follow_redirect = true;
        let dest =
            super::resolve_dokodemo_tcp_dest(&opts, None, Some(80), None, Some("sni.example.com"))
                .unwrap();
        assert_eq!(dest.port().value(), 80, "SNI 只覆盖 address，port 保持");
        match dest.address() {
            Address::Domain(d) => assert_eq!(d, "sni.example.com"),
            other => panic!("expected SNI domain, got {other:?}"),
        }
    }

    #[test]
    fn resolve_dokodemo_original_dst_wins_over_sni() {
        let mut opts = tcp_opts();
        opts.follow_redirect = true;
        let orig: SocketAddr = "203.0.113.7:4433".parse().unwrap();
        let dest = super::resolve_dokodemo_tcp_dest(
            &opts,
            None,
            Some(80),
            Some(orig),
            Some("sni.example.com"),
        )
        .unwrap();
        assert_eq!(dest.port().value(), 4433);
        match dest.address() {
            Address::IPv4(v4) => assert_eq!(v4.octets(), [203, 0, 113, 7]),
            other => panic!("expected original dst IPv4, got {other:?}"),
        }
    }

    #[test]
    fn resolve_dokodemo_follow_redirect_rejects_without_original_dst() {
        // 非 Linux / 非 REDIRECT 连接：无 original_dst、无 SNI → 拒连
        // （对齐 Go dokodemo.go:137 unable to get destination；不回落 predefined）。
        let mut opts = tcp_opts();
        opts.follow_redirect = true;
        assert!(
            super::resolve_dokodemo_tcp_dest(&opts, None, Some(80), None, None).is_none(),
            "followRedirect 拿不到原始目标必须拒连，不得回落 predefined dest"
        );
    }

    #[test]
    fn resolve_dokodemo_follow_redirect_skips_port_map_and_rejects() {
        // Go：portMap 分支在 !FollowRedirect 内（互斥）；无 original dst/SNI → 拒连。
        let mut opts = tcp_opts();
        opts.follow_redirect = true;
        opts.port_map.insert("80".to_string(), "192.168.99.1:9090".to_string());
        assert!(super::resolve_dokodemo_tcp_dest(&opts, None, Some(80), None, None).is_none());
    }

    /// dokodemo settings：address/port 可选（Go rewriteAddress/rewritePort 独立可选）。
    #[test]
    fn parse_dokodemo_settings_address_port_optional() {
        // 全缺 → dest None（followRedirect 透明代理形态）
        let s = super::parse_dokodemo_settings(br#"{"followRedirect":true}"#).unwrap();
        assert!(s.dest.is_none(), "no address/port → dest None");
        assert!(s.follow_redirect);
        // 只给 address → port=0（serve 侧回填本地端口）
        let s = super::parse_dokodemo_settings(br#"{"address":"10.1.2.3"}"#).unwrap();
        let d = s.dest.expect("address-only should build dest");
        assert_eq!(d.port().value(), 0);
        // address+port 齐全（既有形态不回归）
        let s = super::parse_dokodemo_settings(br#"{"address":"example.com","port":443}"#).unwrap();
        let d = s.dest.expect("full form should build dest");
        assert_eq!(d.port().value(), 443);
        assert!(matches!(d.address(), Address::Domain(_)));
    }

    /// 非 follow_redirect 且无 predefined：回填本机回环 + 本地端口（Go dokodemo.go:86-100）。
    #[test]
    fn resolve_dokodemo_backfills_loopback_when_no_predefined() {
        let mut opts = tcp_opts();
        opts.dest = None;
        let dest = super::resolve_dokodemo_tcp_dest(
            &opts,
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            Some(1080),
            None,
            None,
        )
        .unwrap();
        assert_eq!(dest.port().value(), 1080, "port 回填本地监听端口");
        match dest.address() {
            Address::IPv4(v4) => assert_eq!(v4.octets(), [127, 0, 0, 1]),
            other => panic!("expected loopback IPv4, got {other:?}"),
        }
        // v6 监听 → ::1
        let dest = super::resolve_dokodemo_tcp_dest(
            &opts,
            Some(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)),
            Some(1080),
            None,
            None,
        )
        .unwrap();
        assert!(matches!(dest.address(), Address::IPv6(_)));
    }

    /// follow_redirect 且 original/SNI/rewrite 皆缺 → None（无有效目标，跳过 dispatch）。
    #[test]
    fn resolve_dokodemo_follow_redirect_without_any_target_returns_none() {
        let mut opts = tcp_opts();
        opts.dest = None;
        opts.follow_redirect = true;
        assert!(super::resolve_dokodemo_tcp_dest(&opts, None, Some(80), None, None).is_none());
    }

    #[test]
    fn parse_dokodemo_settings_port_map() {
        let settings = serde_json::json!({
            "address": "1.2.3.4", "port": 80,
            "portMap": { "80": "192.168.99.1:9090", "443": ":8443" }
        });
        let data = serde_json::to_vec(&settings).unwrap();
        let s = super::parse_dokodemo_settings(&data).unwrap();
        assert_eq!(s.port_map.len(), 2);
        assert_eq!(s.port_map.get("80").unwrap(), "192.168.99.1:9090");
    }

    #[test]
    fn parse_dokodemo_settings_invalid_port_map_value() {
        // Go infra/conf 校验 SplitHostPort 失败 → 配置错误
        let settings = serde_json::json!({
            "address": "1.2.3.4", "port": 80,
            "portMap": { "80": "no-colon-here" }
        });
        let data = serde_json::to_vec(&settings).unwrap();
        let err = super::parse_dokodemo_settings(&data).unwrap_err();
        assert!(err.to_string().contains("portMap"), "got: {err}");
    }

    /// i09：捕获 dispatch 收到的 dest（TCP），并回写标记确认链路。
    #[derive(Debug)]
    struct DestCaptureDispatch {
        dest: parking_lot::Mutex<Option<Destination>>,
    }

    impl xray_app_dispatcher::DispatchHandler for DestCaptureDispatch {
        fn tag(&self) -> &str {
            "dest-capture"
        }

        fn dispatch(
            &self,
            dest: &Destination,
            link: Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            *self.dest.lock() = Some(dest.clone());
            Box::pin(async move {
                let Link { mut writer, mut reader } = link;
                let marker = b"ok".to_vec();
                let mut mb = xray_buf::multi::MultiBuffer::new();
                mb.merge_bytes(&marker);
                let _ = writer.write_multi_buffer(mb).await;
                // drain 入站：socket 带未读数据关闭会触发 RST，客户端读标记前连接被重置
                loop {
                    match reader.read_multi_buffer().await {
                        Ok(mb) if mb.is_empty() => break,
                        Ok(_) => continue,
                        Err(_) => break,
                    }
                }
            })
        }
    }

    /// dokodemo 专用 capture：先等上行 payload 真正落到服务端（≥expect 字节或流
    /// 提前结束）再回 `ok`。dokodemo 无握手、accept 即 dispatch；若不等 payload，
    /// `ok` 会在客户端 sudoku 桥接任务（wrap_conn_client 的 spawn+duplex）落盘前
    /// 回到客户端，wire_sent 断言读到空——高负载下的确定性竞态。因果保证：服务端
    /// socket 收到字节 ⇒ 同一批字节必已经过客户端 tap 的 poll_write（先记账后落
    /// socket），wire 断言因此有 happens-before，不靠 sleep。
    #[derive(Debug)]
    struct PayloadGateDispatch {
        expect: usize,
    }

    impl xray_app_dispatcher::DispatchHandler for PayloadGateDispatch {
        fn tag(&self) -> &str {
            "payload-gate"
        }

        fn dispatch(
            &self,
            _dest: &Destination,
            link: Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            let expect = self.expect;
            Box::pin(async move {
                let Link { mut writer, mut reader } = link;
                let mut seen = 0usize;
                while seen < expect {
                    match reader.read_multi_buffer().await {
                        // EOF：照旧回写标记，让 wire 断言失败可见而非挂死
                        Ok(mb) if mb.is_empty() => break,
                        Ok(mb) => seen += mb.len(),
                        Err(_) => break,
                    }
                }
                let marker = b"ok".to_vec();
                let mut mb = xray_buf::multi::MultiBuffer::new();
                mb.merge_bytes(&marker);
                let _ = writer.write_multi_buffer(mb).await;
                // drain 入站：socket 带未读数据关闭会触发 RST，客户端读标记前连接被重置
                loop {
                    match reader.read_multi_buffer().await {
                        Ok(mb) if mb.is_empty() => break,
                        Ok(_) => continue,
                        Err(_) => break,
                    }
                }
            })
        }
    }

    /// userLevel 生效：policy_for_level(UserLevel).timeout.handshake → serve_http
    /// 首请求超时断开。对应 Go proxy/http/server.go:47-51 policy() +
    /// :112 SetReadDeadline(Timeouts.Handshake)。
    #[tokio::test]
    async fn serve_http_handshake_timeout_from_user_level_policy() {
        use tokio::io::AsyncReadExt;

        struct FixedHandshakePolicy(std::time::Duration);
        impl xray_features::policy::PolicyManager for FixedHandshakePolicy {
            fn policy_for_level(&self, _level: u32) -> xray_features::policy::Policy {
                let mut p = xray_features::policy::Policy::default();
                p.timeout.handshake = self.0;
                p
            }

            fn for_system(&self) -> xray_features::policy::SystemStats {
                xray_features::policy::SystemStats::default()
            }
        }

        let ohm = Arc::new(SimpleOhm::new());
        let bridge = Arc::new(DestCaptureDispatch { dest: parking_lot::Mutex::new(None) })
            as Arc<dyn xray_app_dispatcher::DispatchHandler>;
        ohm.set_default(bridge);

        let listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let addr = listener.local_addr().unwrap();
        let config = HttpServerConfig { user_level: 3, ..Default::default() };
        let pm: Arc<dyn xray_features::policy::PolicyManager> =
            Arc::new(FixedHandshakePolicy(std::time::Duration::from_millis(120)));
        let handshake_timeout = Some(pm.policy_for_level(config.user_level).timeout.handshake);
        tokio::spawn(serve_http(
            listener,
            ohm,
            Arc::new(config),
            handshake_timeout,
            test_plugin_ctx("http"),
        ));

        // 客户端连接后保持静默：超时到期 → 服务端断开 → 客户端读到 EOF。
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let t0 = std::time::Instant::now();
        let mut buf = [0u8; 16];
        let n = client.read(&mut buf).await.unwrap();
        let elapsed = t0.elapsed();
        assert_eq!(n, 0, "expected EOF after handshake timeout");
        assert!(
            elapsed >= std::time::Duration::from_millis(100),
            "disconnect should come from timeout, not immediate: {elapsed:?}"
        );
        assert!(elapsed < std::time::Duration::from_secs(2), "timeout too slow: {elapsed:?}");
    }

    /// socks 握手限时行为测试：客户端连上后保持静默，handshake_timeout 到期
    /// → 服务端断开 → 客户端读到 EOF（Go proxy/socks SetReadDeadline 语义）。
    /// None 时不限时由既有握手 e2e 覆盖。
    #[tokio::test]
    async fn socks_inbound_handshake_timeout_disconnects_silent_client() {
        use tokio::io::AsyncReadExt;

        let ohm = Arc::new(SimpleOhm::new());
        let bridge = Arc::new(DestCaptureDispatch { dest: parking_lot::Mutex::new(None) })
            as Arc<dyn xray_app_dispatcher::DispatchHandler>;
        ohm.set_default(bridge);

        let listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let addr = listener.local_addr().unwrap();
        let config = Arc::new(parse_socks_server_config(b"{}").unwrap());
        tokio::spawn(serve_mixed(
            listener,
            ohm,
            config,
            Arc::new(HttpServerConfig::default()),
            Some(std::time::Duration::from_millis(120)),
            std::time::Duration::from_secs(300),
            test_plugin_ctx("socks"),
        ));

        // 客户端连接后不发任何字节：超时到期 → 服务端断开 → EOF。
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let t0 = std::time::Instant::now();
        let mut buf = [0u8; 16];
        let n = client.read(&mut buf).await.unwrap();
        let elapsed = t0.elapsed();
        assert_eq!(n, 0, "expected EOF after socks handshake timeout");
        assert!(
            elapsed >= std::time::Duration::from_millis(100),
            "disconnect should come from timeout, not immediate: {elapsed:?}"
        );
        assert!(elapsed < std::time::Duration::from_secs(2), "timeout too slow: {elapsed:?}");
    }

    /// i09 e2e：dokodemo TCP port_map——按监听端口改写 dest（Go dokodemo.go:101-109）。
    #[tokio::test]
    async fn dokodemo_tcp_port_map_dispatch_e2e() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let ohm = Arc::new(SimpleOhm::new());
        let capture = Arc::new(DestCaptureDispatch { dest: parking_lot::Mutex::new(None) });
        ohm.set_default(capture.clone() as Arc<dyn DispatchHandler>);

        let listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let port = listener.local_addr().unwrap().port();
        let opts = DokodemoTcpOptions {
            dest: Some(Destination::tcp(
                Address::IPv4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                Port::new(80),
            )),
            port_map: [(port.to_string(), "192.168.99.1:9090".to_string())].into_iter().collect(),
            follow_redirect: false,
            tls: None,
            user_level: 0,
        };
        tokio::spawn(async move {
            let _ = serve_dokodemo(listener, ohm, opts, test_plugin_ctx("dokodemo")).await;
        });

        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 2];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");

        let dest = capture.dest.lock().clone().expect("dest captured");
        assert_eq!(dest.port().value(), 9090, "port should be port_map-mapped");
        match dest.address() {
            Address::IPv4(v4) => assert_eq!(v4.octets(), [192, 168, 99, 1]),
            other => panic!("expected mapped IPv4, got {other:?}"),
        }
    }

    /// bd 307tw：settings.userLevel 必须随 dispatch 抵达 access.level——dispatcher
    /// 据此 `policy_for_level(level)` 取会话策略（Go dokodemo.go:142
    /// `inbound.User.Level = config.UserLevel`）。
    #[tokio::test]
    async fn dokodemo_tcp_user_level_reaches_dispatch() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        #[derive(Debug)]
        struct LevelCapture {
            level: parking_lot::Mutex<Option<u32>>,
        }

        impl xray_app_dispatcher::DispatchHandler for LevelCapture {
            fn tag(&self) -> &str {
                "level-capture"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                _link: Link,
            ) -> xray_app_dispatcher::default::PinFuture<()> {
                // 旧路径（无 access）不得再被 dokodemo 走：捕获不到即测试红。
                Box::pin(std::future::ready(()))
            }

            fn dispatch_with_access(
                &self,
                _dest: &Destination,
                link: Link,
                access: xray_app_dispatcher::AccessContext,
            ) -> xray_app_dispatcher::default::PinFuture<()> {
                *self.level.lock() = Some(access.level);
                Box::pin(async move {
                    let Link { mut writer, mut reader } = link;
                    let mut mb = xray_buf::multi::MultiBuffer::new();
                    mb.merge_bytes(b"ok");
                    let _ = writer.write_multi_buffer(mb).await;
                    // drain 入站：socket 带未读数据关闭会触发 RST
                    loop {
                        match reader.read_multi_buffer().await {
                            Ok(mb) if mb.is_empty() => break,
                            Ok(_) => continue,
                            Err(_) => break,
                        }
                    }
                })
            }
        }

        let ohm = Arc::new(SimpleOhm::new());
        let capture = Arc::new(LevelCapture { level: parking_lot::Mutex::new(None) });
        ohm.set_default(Arc::clone(&capture) as Arc<dyn DispatchHandler>);

        let listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut opts = tcp_opts();
        opts.user_level = 7;
        tokio::spawn(async move {
            let _ = serve_dokodemo(listener, ohm, opts, test_plugin_ctx("dokodemo")).await;
        });

        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 2];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
        assert_eq!(*capture.level.lock(), Some(7), "userLevel 必须进 dispatch access.level");
    }

    /// 捕获 dispatch_with_access 的完整 AccessContext（GH #583）。
    #[derive(Debug)]
    struct AccessCtxCapture {
        seen: parking_lot::Mutex<Option<xray_app_dispatcher::AccessContext>>,
    }

    impl xray_app_dispatcher::DispatchHandler for AccessCtxCapture {
        fn tag(&self) -> &str {
            "access-ctx-capture"
        }

        fn dispatch(
            &self,
            _dest: &Destination,
            _link: Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            // 旧路径不得再被 dokodemo TCP 走：漏 access 即测试红。
            Box::pin(async move {
                panic!("dokodemo tcp must dispatch via dispatch_with_access");
            })
        }

        fn dispatch_with_access(
            &self,
            _dest: &Destination,
            link: Link,
            access: xray_app_dispatcher::AccessContext,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            *self.seen.lock() = Some(access);
            Box::pin(async move {
                let Link { mut writer, mut reader } = link;
                let mut mb = xray_buf::multi::MultiBuffer::new();
                mb.merge_bytes(b"ok");
                let _ = writer.write_multi_buffer(mb).await;
                // bd lqvkk：link.writer 可能是入站响应写端 AggWriter（socks/
                // mixed/dokodemo into_link_io wrap，32KiB 攒批）——"ok" 进积压
                // 不推，bench read_exact 挂死（dokodemo_tcp_* 实锤）。推净。
                let _ = writer.flush_pending().await;
                // drain 入站：socket 带未读数据关闭会触发 RST
                loop {
                    match reader.read_multi_buffer().await {
                        Ok(mb) if mb.is_empty() => break,
                        Ok(_) => continue,
                        Err(_) => break,
                    }
                }
            })
        }
    }

    /// 对 capture 回 "ok" 并断言 access 上下文（裸 TCP / TLS 两个用例共用）。
    async fn assert_dokodemo_peer_source(capture: &Arc<AccessCtxCapture>, port: u16) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let client_port = client.local_addr().unwrap().port();
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 2];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            {
                let snapshot = capture.seen.lock();
                if let Some(access) = snapshot.as_ref() {
                    assert_eq!(
                        access.from,
                        format!("127.0.0.1:{client_port}"),
                        "TCP dokodemo 必须携带 accept 的对端源地址（GH #583）"
                    );
                    assert_eq!(access.level, 5, "userLevel 必须随 access 下传");
                    assert_eq!(access.inbound_name, "dokodemo-door");
                    return;
                }
            }
            assert!(std::time::Instant::now() < deadline, "dispatch 未在 5s 内携带 access 上下文");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    /// GH #583 回归（裸 TCP）：accept 的对端源地址必须进 AccessContext.from
    /// （Go dokodemo.go access msg `From: conn.RemoteAddr()`；UDP 路径此前
    /// 已带，TCP 缺失导致透明代理场景丢源）。
    #[tokio::test]
    async fn dokodemo_tcp_peer_source_reaches_dispatch() {
        let ohm = Arc::new(SimpleOhm::new());
        let capture = Arc::new(AccessCtxCapture { seen: parking_lot::Mutex::new(None) });
        ohm.set_default(Arc::clone(&capture) as Arc<dyn DispatchHandler>);

        let listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut opts = tcp_opts();
        opts.user_level = 5;
        tokio::spawn(async move {
            let _ = serve_dokodemo(listener, ohm, opts, test_plugin_ctx("dokodemo")).await;
        });

        assert_dokodemo_peer_source(&capture, port).await;
    }

    /// GH #583 回归（TLS 包装 TCP）：TLS 分支与裸流分支同源 access——源地址
    /// 与 userLevel 不得在 TLS 握手包装处丢失。
    #[tokio::test]
    async fn dokodemo_tls_peer_source_reaches_dispatch() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        static PROVIDER_TLS_SRC: std::sync::Once = std::sync::Once::new();
        PROVIDER_TLS_SRC.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });

        #[derive(Debug)]
        struct NoVerify;
        impl rustls::client::danger::ServerCertVerifier for NoVerify {
            fn verify_server_cert(
                &self,
                _end_entity: &rustls::pki_types::CertificateDer<'_>,
                _intermediates: &[rustls::pki_types::CertificateDer<'_>],
                _server_name: &rustls::pki_types::ServerName<'_>,
                _ocsp_response: &[u8],
                _now: rustls::pki_types::UnixTime,
            ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }

            fn verify_tls12_signature(
                &self,
                message: &[u8],
                cert: &rustls::pki_types::CertificateDer<'_>,
                dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                rustls::crypto::verify_tls12_signature(
                    message,
                    cert,
                    dss,
                    &rustls::crypto::ring::default_provider().signature_verification_algorithms,
                )
            }

            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &rustls::pki_types::CertificateDer<'_>,
                dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                rustls::crypto::verify_tls13_signature(
                    message,
                    cert,
                    dss,
                    &rustls::crypto::ring::default_provider().signature_verification_algorithms,
                )
            }

            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                rustls::crypto::ring::default_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            }
        }

        let ohm = Arc::new(SimpleOhm::new());
        let capture = Arc::new(AccessCtxCapture { seen: parking_lot::Mutex::new(None) });
        ohm.set_default(Arc::clone(&capture) as Arc<dyn DispatchHandler>);

        let key_pair = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let stream_settings = serde_json::json!({
            "security": "tls",
            "tlsSettings": { "cert": cert.pem(), "key": key_pair.serialize_pem() }
        });
        let tls = super::build_tls_acceptor(Some(&stream_settings)).unwrap().expect("tls acceptor");

        let listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut opts = tcp_opts();
        opts.user_level = 5;
        opts.tls = Some(tls);
        tokio::spawn(async move {
            let _ = serve_dokodemo(listener, ohm, opts, test_plugin_ctx("dokodemo")).await;
        });

        let client_cfg = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut tls_client = connector
            .connect("localhost".to_string().try_into().expect("dns name"), tcp)
            .await
            .expect("tls handshake");
        let client_port = tls_client.get_ref().0.local_addr().unwrap().port();
        tls_client.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 2];
        tls_client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            {
                let snapshot = capture.seen.lock();
                if let Some(access) = snapshot.as_ref() {
                    assert_eq!(
                        access.from,
                        format!("127.0.0.1:{client_port}"),
                        "TLS 分支必须保留 accept 的对端源地址（GH #583）"
                    );
                    assert_eq!(access.level, 5, "TLS 分支 userLevel 必须随 access 下传");
                    return;
                }
            }
            assert!(
                std::time::Instant::now() < deadline,
                "TLS dispatch 未在 5s 内携带 access 上下文"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    /// i09 e2e：dokodemo + TLS + followRedirect——客户端 SNI 覆盖 dest.address
    /// （Go dokodemo.go:122-132）。
    #[tokio::test]
    async fn dokodemo_tls_sni_override_e2e() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        static PROVIDER: std::sync::Once = std::sync::Once::new();
        PROVIDER.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });

        #[derive(Debug)]
        struct NoVerify;
        impl rustls::client::danger::ServerCertVerifier for NoVerify {
            fn verify_server_cert(
                &self,
                _end_entity: &rustls::pki_types::CertificateDer<'_>,
                _intermediates: &[rustls::pki_types::CertificateDer<'_>],
                _server_name: &rustls::pki_types::ServerName<'_>,
                _ocsp_response: &[u8],
                _now: rustls::pki_types::UnixTime,
            ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }

            fn verify_tls12_signature(
                &self,
                message: &[u8],
                cert: &rustls::pki_types::CertificateDer<'_>,
                dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                rustls::crypto::verify_tls12_signature(
                    message,
                    cert,
                    dss,
                    &rustls::crypto::ring::default_provider().signature_verification_algorithms,
                )
            }

            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &rustls::pki_types::CertificateDer<'_>,
                dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                rustls::crypto::verify_tls13_signature(
                    message,
                    cert,
                    dss,
                    &rustls::crypto::ring::default_provider().signature_verification_algorithms,
                )
            }

            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                rustls::crypto::ring::default_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            }
        }

        // 1. 证书 SAN = 期望 SNI 域名
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["sni.example.com".to_string()]).unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let stream_settings = serde_json::json!({
            "security": "tls",
            "tlsSettings": { "cert": cert.pem(), "key": key_pair.serialize_pem() }
        });
        let tls = super::build_tls_acceptor(Some(&stream_settings)).unwrap().expect("tls acceptor");

        // 2. serve_dokodemo：predefined dest 1.2.3.4:80 + follow_redirect（SNI 门控）
        let ohm = Arc::new(SimpleOhm::new());
        let capture = Arc::new(DestCaptureDispatch { dest: parking_lot::Mutex::new(None) });
        ohm.set_default(capture.clone() as Arc<dyn DispatchHandler>);
        let listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let port = listener.local_addr().unwrap().port();
        let opts = DokodemoTcpOptions {
            dest: Some(Destination::tcp(
                Address::IPv4(std::net::Ipv4Addr::new(1, 2, 3, 4)),
                Port::new(80),
            )),
            port_map: HashMap::new(),
            follow_redirect: true,
            tls: Some(tls),
            user_level: 0,
        };
        tokio::spawn(async move {
            let _ = serve_dokodemo(listener, ohm, opts, test_plugin_ctx("dokodemo")).await;
        });

        // 3. 客户端 TLS 握手带 SNI sni.example.com
        let client_cfg = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
        let sock = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let server_name =
            rustls::pki_types::ServerName::try_from("sni.example.com").unwrap().to_owned();
        let mut tls_client = connector.connect(server_name, sock).await.unwrap();

        tls_client.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 2];
        tls_client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");

        // 4. dispatch dest.address 应为 SNI 域名（port 保持 predefined）
        let dest = capture.dest.lock().clone().expect("dest captured");
        assert_eq!(dest.port().value(), 80, "SNI 只覆盖 address");
        match dest.address() {
            Address::Domain(d) => assert_eq!(d, "sni.example.com"),
            other => panic!("expected SNI domain, got {other:?}"),
        }
    }

    /// i09 e2e：followRedirect 但无 NAT/非 Linux——拿不到原始目标 → 拒连
    /// （Go dokodemo.go:137 unable to get destination；不回落 predefined dest）。
    #[tokio::test]
    async fn dokodemo_follow_redirect_rejects_without_original_dst_e2e() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let ohm = Arc::new(SimpleOhm::new());
        let capture = Arc::new(DestCaptureDispatch { dest: parking_lot::Mutex::new(None) });
        ohm.set_default(capture.clone() as Arc<dyn DispatchHandler>);
        let listener = InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let port = listener.local_addr().unwrap().port();
        let opts = DokodemoTcpOptions {
            dest: Some(Destination::tcp(
                Address::IPv4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                Port::new(443),
            )),
            port_map: HashMap::new(),
            follow_redirect: true,
            tls: None,
            user_level: 0,
        };
        tokio::spawn(async move {
            let _ = serve_dokodemo(listener, ohm, opts, test_plugin_ctx("dokodemo")).await;
        });

        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(b"ping").await.unwrap();

        // 直连（无 iptables REDIRECT）：拿不到原始目标 → 拒连——dest 永不 dispatch，
        // 连接被关闭（EOF），而非静默转发 predefined dest。
        for _ in 0..50 {
            if capture.dest.lock().is_some() {
                panic!("followRedirect 无原始目标时不得 dispatch 到任何 dest");
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let mut buf = [0u8; 2];
        let n = client.read(&mut buf).await.unwrap_or(0);
        assert_eq!(n, 0, "连接应被关闭（EOF），而非转发 predefined dest");
        assert!(capture.dest.lock().is_none());
    }

    #[test]
    fn build_vless_validator_parses_clients_json() {
        let uuid = "66ad4540-b58c-4ad2-9926-ea63445a9b57";
        let settings = serde_json::json!({
            "clients": [{ "id": uuid, "email": "alice@example.com", "level": 0 },
                          { "id": "11111111-2222-3333-4444-555555555555", "email": "bob" }],
            "decryption": "none",
        });
        let data = serde_json::to_vec(&settings).unwrap();
        let validator = super::build_vless_validator(&data).unwrap();
        // get_count from Validator trait
        use xray_proxy_vless::Validator as VlessValidatorTrait;
        assert_eq!(VlessValidatorTrait::get_count(&*validator), 2);
        // 用户可被取出（按 UUID lookup）
        let parsed_uuid = xray_common::uuid::UUID::parse(uuid).expect("uuid");
        let user =
            VlessValidatorTrait::get(&*validator, &parsed_uuid).expect("user should be registered");
        assert_eq!(user.email, "alice@example.com");
    }

    /// FieldAudit P1 回归：users 形态（生产 xr.json 全族形态）必须可达——
    /// Go vless.go:46-48 users 为 clients 合法别名，只读 clients = 0 用户全拒。
    #[test]
    fn build_vless_validator_accepts_users_alias() {
        let uuid = "66ad4540-b58c-4ad2-9926-ea63445a9b57";
        let settings =
            serde_json::json!({ "users": [{ "id": uuid, "email": "alice@example.com" }] });
        let data = serde_json::to_vec(&settings).unwrap();
        let validator = super::build_vless_validator(&data).unwrap();
        use xray_proxy_vless::Validator as VlessValidatorTrait;
        assert_eq!(VlessValidatorTrait::get_uuid_count(&*validator), 1);
    }

    /// clients+users 同场：Go 覆盖语义 = clients 完全取代 users（vless.go:46-48）。
    #[test]
    fn build_vless_validator_clients_override_users_when_both_present() {
        let ua = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let ub = "66ad4540-b58c-4ad2-9926-ea63445a9b57";
        let uc = "d342d11e-d424-4583-b36e-524ab1f0afa4";
        let settings = serde_json::json!({
            "users": [{ "id": ua }, { "id": ub }],
            "clients": [{ "id": uc }],
        });
        let data = serde_json::to_vec(&settings).unwrap();
        let validator = super::build_vless_validator(&data).unwrap();
        use xray_proxy_vless::Validator as VlessValidatorTrait;
        assert_eq!(VlessValidatorTrait::get_uuid_count(&*validator), 1, "clients wins");
        let uc_uuid = xray_common::uuid::UUID::parse(uc).unwrap();
        assert!(VlessValidatorTrait::get(&*validator, &uc_uuid).is_some(), "client registered");
        let ua_uuid = xray_common::uuid::UUID::parse(ua).unwrap();
        assert!(VlessValidatorTrait::get(&*validator, &ua_uuid).is_none(), "users dropped");
    }

    /// `"clients": null` 不覆盖 users（Go JSON null → nil slice，不触发覆盖分支）。
    #[test]
    fn build_vless_validator_null_clients_falls_back_to_users() {
        let uuid = "66ad4540-b58c-4ad2-9926-ea63445a9b57";
        let settings = serde_json::json!({ "clients": null, "users": [{ "id": uuid }], });
        let data = serde_json::to_vec(&settings).unwrap();
        let validator = super::build_vless_validator(&data).unwrap();
        use xray_proxy_vless::Validator as VlessValidatorTrait;
        assert_eq!(VlessValidatorTrait::get_uuid_count(&*validator), 1);
    }

    #[test]
    fn build_vless_validator_empty_clients() {
        let settings = serde_json::json!({ "decryption": "none" });
        let data = serde_json::to_vec(&settings).unwrap();
        let validator = super::build_vless_validator(&data).unwrap();
        use xray_proxy_vless::Validator as VlessValidatorTrait;
        assert_eq!(VlessValidatorTrait::get_count(&*validator), 0);
    }

    #[test]
    fn build_vless_validator_email_less_clients_counted_and_auth_enforced() {
        // 生产最小配置形态：client 无 email（users=0 复现形态）。
        let ua = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let ub = "66ad4540-b58c-4ad2-9926-ea63445a9b57";
        let settings = serde_json::json!({
            "clients": [{ "id": ua, "level": 0 }, { "id": ub }],
            "decryption": "none",
        });
        let data = serde_json::to_vec(&settings).unwrap();
        let validator = super::build_vless_validator(&data).unwrap();
        use xray_proxy_vless::Validator as VlessValidatorTrait;
        // 启动日志口径：UUID 可认证用户数 = 2（get_count 只数 email 表 → 0）
        assert_eq!(VlessValidatorTrait::get_uuid_count(&*validator), 2);
        assert_eq!(VlessValidatorTrait::get_count(&*validator), 0);
        // 合法 UUID 均可解析出用户；未注册 UUID 拒绝（认证语义）
        let a = xray_common::uuid::UUID::parse(ua).expect("uuid a");
        let b = xray_common::uuid::UUID::parse(ub).expect("uuid b");
        assert!(VlessValidatorTrait::get(&*validator, &a).is_some());
        assert!(VlessValidatorTrait::get(&*validator, &b).is_some());
        let bad = xray_common::uuid::UUID::parse("d342d11e-d424-4583-b36e-524ab1f0afa4")
            .expect("uuid bad");
        assert!(VlessValidatorTrait::get(&*validator, &bad).is_none());
    }

    /// 8i4c：testseed 两级流转（Go vless.go:80-82）——user 级 ≥4 个生效；
    /// 不足 4 个（含缺省）时 settings 级覆盖；两侧都缺 → 空（运行时兜底默认）。
    #[test]
    fn build_vless_validator_testseed_user_over_settings_fallback() {
        let ua = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let ub = "66ad4540-b58c-4ad2-9926-ea63445a9b57";
        let uc = "d342d11e-d424-4583-b36e-524ab1f0afa4";
        let settings = serde_json::json!({
            "clients": [
                { "id": ua, "testseed": [1, 2, 3, 4, 5] },   // user 级 ≥4 → 原样
                { "id": ub, "testseed": [9] },               // user 级 <4 → settings 级覆盖
                { "id": uc },                                 // user 级缺省 → settings 级覆盖
            ],
            "testseed": [7, 8, 9, 10],
            "decryption": "none",
        });
        let data = serde_json::to_vec(&settings).unwrap();
        let validator = super::build_vless_validator(&data).unwrap();
        use xray_proxy_vless::Validator as VlessValidatorTrait;
        let seed_of = |id: &str| {
            let uuid = xray_common::uuid::UUID::parse(id).unwrap();
            VlessValidatorTrait::get(&*validator, &uuid)
                .expect("user registered")
                .account
                .testseed
                .clone()
        };
        assert_eq!(seed_of(ua), vec![1, 2, 3, 4, 5], "user-level seed wins when >= 4");
        assert_eq!(seed_of(ub), vec![7, 8, 9, 10], "short user seed overridden by settings");
        assert_eq!(seed_of(uc), vec![7, 8, 9, 10], "missing user seed falls back to settings");
    }

    #[test]
    fn build_vless_validator_invalid_json() {
        let bad = b"not a json";
        let err = super::build_vless_validator(bad);
        assert!(err.is_err(), "invalid JSON should error");
    }

    /// 3hsv①：decryption 缺省/空串拒启（Go vless.go:155-157），不再
    /// unwrap_or("none") 静默兜底。
    #[test]
    fn vless_decryption_missing_or_empty_rejected() {
        for json in [br#"{}"#.as_slice(), br#"{"decryption":""}"#] {
            let err = super::build_vless_decryption(json, test_plugin_ctx("vless"))
                .err()
                .expect("must reject");
            assert!(
                err.to_string().contains("please add/set"),
                "expected empty-decryption hard error, got: {err}"
            );
        }
    }

    /// 3hsv①：decryption="none" 与 fallbacks 共存合法；ENC 解密启用时与
    /// fallbacks 互斥（Go vless.go:161-163）。
    #[tokio::test]
    async fn vless_decryption_fallbacks_mutual_exclusion() {
        use base64::Engine as _;
        let keys = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);
        let enc = format!(r#"{{"decryption":"mlkem768x25519plus.native.1000s.{keys}"}}"#);
        // ENC + 无 fallbacks → 合法（初始化成功）。
        assert!(super::build_vless_decryption(enc.as_bytes(), test_plugin_ctx("vless")).is_ok());
        // ENC + fallbacks 在场 → 拒启。
        let enc_fb =
            format!(r#"{{"decryption":"mlkem768x25519plus.native.1000s.{keys}","fallbacks":[]}}"#);
        let err = super::build_vless_decryption(enc_fb.as_bytes(), test_plugin_ctx("vless"))
            .err()
            .expect("must reject");
        assert!(
            err.to_string().contains("can not be used together"),
            "expected mutual-exclusion hard error, got: {err}"
        );
        // none + fallbacks → 合法。
        let ok = br#"{"decryption":"none","fallbacks":[]}"#;
        assert!(super::build_vless_decryption(ok, test_plugin_ctx("vless")).is_ok());
    }

    /// 3hsv②：settings.flow 非法值拒启（Go vless.go:57-66）。
    #[test]
    fn vless_settings_flow_invalid_rejected() {
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let json = format!(r#"{{"clients":[{{"id":"{uuid}"}}],"flow":"xtls-rprx-vision-44"}}"#);
        let err = super::build_vless_validator(json.as_bytes()).err().expect("must reject");
        assert!(
            err.to_string().contains("settings.flow"),
            "expected settings.flow hard error, got: {err}"
        );
    }

    /// 3hsv②：client flow 为空时继承 settings.flow；非空非法拒启
    /// （Go vless.go:71-78）。
    #[test]
    fn vless_client_flow_inherits_settings_and_validates() {
        use xray_proxy_vless::Validator as VlessValidatorTrait;
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        // 空 client flow + settings.flow=vision → 继承 vision。
        let json = format!(
            r#"{{"clients":[{{"id":"{uuid}"}}],"flow":"xtls-rprx-vision","decryption":"none"}}"#
        );
        let validator = super::build_vless_validator(json.as_bytes()).unwrap();
        let u = xray_common::uuid::UUID::parse(uuid).unwrap();
        let user = VlessValidatorTrait::get(&*validator, &u).expect("user registered");
        assert_eq!(user.account.flow, "xtls-rprx-vision", "client inherits settings.flow");
        // client flow 非法 → 拒启。
        let bad = format!(r#"{{"clients":[{{"id":"{uuid}","flow":"xtls-rprx-direct"}}]}}"#);
        let err = super::build_vless_validator(bad.as_bytes()).err().expect("must reject");
        assert!(
            err.to_string().contains("\"flow\" doesn't support"),
            "expected client flow hard error, got: {err}"
        );
    }

    /// 3hsv③：fallbacks 数字 dest → localhost:N（Go vless.go:177-179）。
    #[test]
    fn vless_fallbacks_numeric_dest_maps_to_localhost() {
        let json = br#"{"decryption":"none","fallbacks":[{"dest":8080}]}"#;
        let policy = super::build_vless_fallbacks(json).unwrap().expect("policy built");
        let d = policy.find("", "", "").expect("default entry");
        assert_eq!(d.dest, "localhost:8080");
        assert_eq!(d.xver, 0);
    }

    /// 3hsv③：dest 缺失/无法推导 type → 拒启（Go vless.go:206-208）；
    /// 合法 host:port 通过。
    #[test]
    fn vless_fallbacks_missing_dest_rejected_valid_tcp_ok() {
        let bad = br#"{"decryption":"none","fallbacks":[{"alpn":"h2"}]}"#;
        #[allow(clippy::err_expect)] // 存量清零批次
        let err = super::build_vless_fallbacks(bad).err().expect("must reject");
        assert!(
            err.to_string().contains("please fill in a valid value"),
            "expected missing-dest hard error, got: {err}"
        );
        let ok = br#"{"decryption":"none","fallbacks":[{"dest":"127.0.0.1:80","xver":1}]}"#;
        let policy = super::build_vless_fallbacks(ok).unwrap().expect("policy built");
        let d = policy.find("", "", "").unwrap();
        assert_eq!(d.dest, "127.0.0.1:80");
        assert_eq!(d.xver, 1);
    }

    /// 3hsv③：xver 非法值/负数/非整数一律拒启不钳制（Go vless.go:209-211 +
    /// uint64 解码期硬错）。
    #[test]
    fn vless_fallbacks_xver_invalid_rejected() {
        let cases: Vec<serde_json::Value> = vec![
            serde_json::json!({"dest":"127.0.0.1:80","xver":3}),
            serde_json::json!({"dest":"127.0.0.1:80","xver":-1}),
            serde_json::json!({"dest":"127.0.0.1:80","xver":"1"}),
        ];
        for fb in cases {
            let json = serde_json::json!({"decryption":"none","fallbacks":[fb]});
            let data = serde_json::to_vec(&json).unwrap();
            #[allow(clippy::err_expect)] // 存量清零批次
            let err = super::build_vless_fallbacks(&data).err().expect("must reject");
            assert!(err.to_string().contains("xver"), "expected xver hard error, got: {err}");
        }
    }

    /// 3hsv③ / bd p9gyj：unix / serve（serve-ws-none）目标本构建运行面未实现 →
    /// 显式拒启（此前静默放过、运行期 TcpStream 拨号必炸）。文案必须**点名类型**
    /// （运维要一眼看出是 `unix` 还是 `serve` 被拒）。
    #[test]
    fn vless_fallbacks_unsupported_type_rejected() {
        let cases = [
            (r#"{"decryption":"none","fallbacks":[{"dest":"/run/xray.sock"}]}"#, "unix"),
            (r#"{"decryption":"none","fallbacks":[{"dest":"serve-ws-none"}]}"#, "serve"),
        ];
        for (json, ty) in cases {
            #[allow(clippy::err_expect)] // 存量清零批次
            let err = super::build_vless_fallbacks(json.as_bytes()).err().expect("must reject");
            let msg = err.to_string();
            assert!(
                msg.contains("not supported"),
                "expected unsupported-type hard error, got: {msg}"
            );
            assert!(
                msg.contains(&format!("\"{ty}\"")),
                "拒启文案必须点名 fallback 类型 {ty}，实际 {msg}"
            );
        }
    }

    /// REALITY 同型：xver >2/负数拒启不钳制（Go transport_security.go:84-86）。
    #[test]
    fn parse_reality_config_rejects_bad_xver_and_port_dest() {
        use base64::Engine as _;
        let key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);
        let mk = |extra: serde_json::Value| {
            let mut json = serde_json::json!({
                "privateKey": key_b64,
                "serverNames": ["a.com"],
                "shortIds": ["01"],
            });
            if let (Some(o), Some(e)) = (json.as_object_mut(), extra.as_object()) {
                o.extend(e.clone());
            }
            xray_transport::dialer::StreamSettings {
                security: "reality".to_string(),
                security_json: Some(json),
                ..Default::default()
            }
        };
        for extra in [
            serde_json::json!({"xver": 3}),
            serde_json::json!({"xver": -1}),
            serde_json::json!({"dest": 70_000}),
        ] {
            #[allow(clippy::err_expect)] // 存量清零批次
            let err = super::parse_reality_config(&mk(extra)).err().expect("must reject");
            assert!(
                err.to_string().contains("xver") || err.to_string().contains("target"),
                "expected xver/target hard error, got: {err}"
            );
        }
    }

    /// uasr③：accounts 在场覆盖 users（Go socks.go:54-56），旧实现优先级
    /// 相反。
    #[test]
    fn parse_socks_server_config_accounts_override_users() {
        let json =
            br#"{"users":[{"user":"alice","pass":"p1"}],"accounts":[{"user":"bob","pass":"p2"}]}"#;
        let cfg = super::parse_socks_server_config(json).unwrap();
        assert!(cfg.has_account("bob", "p2"), "accounts must win");
        assert!(!cfg.has_account("alice", "p1"), "users must be overridden");
    }

    #[test]
    fn build_trojan_users_parses_clients_json() {
        let settings = serde_json::json!({
            "clients": [{ "password": "secret", "email": "alice" },
                          { "password": "another", "email": "bob" }],
        });
        let data = serde_json::to_vec(&settings).unwrap();
        let users = super::build_trojan_users(&data).unwrap();
        assert_eq!(users.len(), 2, "should parse 2 trojan users");
        // 手动构造同样的 account 验证 key_hash 一致
        let expected_account = TrojanMemoryAccount::new("secret");
        let expected_user = TrojanMemoryUser::new("alice", 0, expected_account);
        assert!(users.contains_key(&expected_user.key_hash()));
    }

    #[test]
    fn build_trojan_users_rejects_flow() {
        // Go trojan.go:134-136：flow 非空 → `PrintRemovedFeatureError` 整配置拒启。
        // 入站/出站/插件三路同一语义（曾为 warn+忽略，与出站路相反）。
        let settings = serde_json::json!({
            "clients": [{ "password": "secret", "email": "alice", "flow": "xtls-rprx-vision" }],
        });
        let data = serde_json::to_vec(&settings).unwrap();
        let err = super::build_trojan_users(&data).expect_err("trojan flow must reject");
        assert!(err.to_string().contains("Flow for Trojan"), "实际: {err}");
    }
    #[test]
    fn build_trojan_users_empty_clients() {
        let settings = serde_json::json!({});
        let data = serde_json::to_vec(&settings).unwrap();
        let users = super::build_trojan_users(&data).unwrap();
        assert!(users.is_empty());
    }

    /// Go infra/conf/trojan.go:115-116 + 124-126：`users` 与 `clients` 是 alias。
    /// 本测验证：当 JSON 只提供 `users`（无 `clients`）时也能解析。
    #[test]
    fn build_trojan_users_parses_users_alias() {
        let settings = serde_json::json!({
            "users": [{ "password": "secret", "email": "alice", "level": 2 }],
        });
        let data = serde_json::to_vec(&settings).unwrap();
        let users = super::build_trojan_users(&data).unwrap();
        assert_eq!(users.len(), 1);
        let expected_account = TrojanMemoryAccount::new("secret");
        let expected_user = TrojanMemoryUser::new("alice", 2, expected_account);
        assert!(users.contains_key(&expected_user.key_hash()));
    }

    /// GH #581：present 但类型错误的 users/clients 容器拒启（不得当空表）。
    #[test]
    fn build_trojan_users_rejects_malformed_containers() {
        for settings in [
            serde_json::json!({"clients": "bad"}),
            serde_json::json!({"clients": {}}),
            serde_json::json!({"clients": [null]}),
            serde_json::json!({"clients": ["bad"]}),
            serde_json::json!({"users": "bad"}),
            serde_json::json!({"users": [null]}),
            serde_json::json!({"clients": null, "users": "bad"}),
        ] {
            let data = serde_json::to_vec(&settings).unwrap();
            let err = super::build_trojan_users(&data)
                .expect_err(&format!("malformed settings must reject: {settings}"));
            assert!(err.to_string().contains("trojan"), "实得: {err}");
        }
    }

    /// GH #581：非字符串 password/email/flow 与非法/越界 level 拒启。
    #[test]
    fn build_trojan_users_rejects_malformed_fields() {
        for settings in [
            serde_json::json!({"clients": [{"password": 123}]}),
            serde_json::json!({"clients": [{"password": ["p"]}]}),
            serde_json::json!({"clients": [{"password": {"v": "p"}}]}),
            serde_json::json!({"clients": [{"password": "p", "email": 1}]}),
            serde_json::json!({"clients": [{"password": "p", "email": false}]}),
            serde_json::json!({"clients": [{"password": "p", "level": -1}]}),
            serde_json::json!({"clients": [{"password": "p", "level": 1.5}]}),
            serde_json::json!({"clients": [{"password": "p", "level": "3"}]}),
            serde_json::json!({"clients": [{"password": "p", "level": 256}]}),
            serde_json::json!({"clients": [{"password": "p", "level": u64::MAX}]}),
            serde_json::json!({"clients": [{"password": "p", "level": []}]}),
            serde_json::json!({"clients": [{"password": "p", "flow": 1}]}),
            serde_json::json!({"clients": [{"password": "p", "flow": []}]}),
        ] {
            let data = serde_json::to_vec(&settings).unwrap();
            let err = super::build_trojan_users(&data)
                .expect_err(&format!("malformed field must reject: {settings}"));
            assert!(err.to_string().contains("trojan"), "实得: {err}");
        }
    }

    /// GH #581：level 0 / 255 合法且保留；null 按 Go 默认 0。
    #[test]
    fn build_trojan_users_preserves_level_boundaries() {
        let settings = serde_json::json!({
            "clients": [
                {"password": "p0", "email": "l0", "level": 0},
                {"password": "p255", "email": "l255", "level": 255},
                {"password": "pnull", "email": "lnull", "level": null}
            ]
        });
        let data = serde_json::to_vec(&settings).unwrap();
        let users = super::build_trojan_users(&data).unwrap();
        assert_eq!(users.len(), 3);
        let level_of = |email: &str| {
            users
                .values()
                .find(|u| u.email == email)
                .unwrap_or_else(|| panic!("missing user {email}"))
                .level
        };
        assert_eq!(level_of("l0"), 0);
        assert_eq!(level_of("l255"), 255);
        assert_eq!(level_of("lnull"), 0);
    }

    /// Go trojan.go:154-155 + 188-190：dest 数字 N → "localhost:N"，type 缺省推导 tcp。
    #[test]
    fn build_trojan_fallbacks_numeric_dest_becomes_localhost() {
        let settings = serde_json::json!({
            "fallbacks": [{ "dest": 8080 }]
        });
        let data = serde_json::to_vec(&settings).unwrap();
        let policy = super::build_trojan_fallbacks(&data).unwrap().expect("one fallback");
        let fb = policy.decide("", "", "").expect("wildcard fallback");
        assert_eq!(fb.dest, "localhost:8080");
        assert_eq!(fb.r#type, "tcp");
    }

    /// Go trojan.go:196-198：dest 缺失且 type 缺省 → 报错（不再回退 127.0.0.1:80）。
    #[test]
    fn build_trojan_fallbacks_missing_dest_is_error() {
        let settings = serde_json::json!({ "fallbacks": [{ "name": "sni" }] });
        let data = serde_json::to_vec(&settings).unwrap();
        let err = super::build_trojan_fallbacks(&data).unwrap_err();
        assert!(err.to_string().contains("dest"), "error should mention dest: {err}");
    }

    /// Go trojan.go:191-193：host:port 字符串 → type tcp；既有行为不回归。
    #[test]
    fn build_trojan_fallbacks_host_port_dest_derives_tcp() {
        let settings = serde_json::json!({
            "fallbacks": [{ "dest": "127.0.0.1:8080", "xver": 1 }]
        });
        let data = serde_json::to_vec(&settings).unwrap();
        let policy = super::build_trojan_fallbacks(&data).unwrap().expect("one fallback");
        let fb = policy.decide("", "", "").expect("wildcard fallback");
        assert_eq!(fb.dest, "127.0.0.1:8080");
        assert_eq!(fb.r#type, "tcp");
        assert_eq!(fb.xver, 1);
    }

    /// GH #580：fallback `path` 必须空或以 `/` 开头；`xver` 仅 0/1/2
    /// （Go `infra/conf/trojan.go:175,200`），畸形配置 Err 点名。
    #[test]
    fn build_trojan_fallbacks_validates_path_and_xver() {
        for xver in [0u64, 1, 2] {
            let settings = serde_json::json!({ "fallbacks": [{ "dest": 8080, "xver": xver }] });
            let data = serde_json::to_vec(&settings).unwrap();
            let policy = super::build_trojan_fallbacks(&data).unwrap().expect("fallback");
            assert_eq!(policy.decide("", "", "").unwrap().xver, xver as u8);
        }
        let settings = serde_json::json!({ "fallbacks": [{ "dest": 8080, "path": "/ws" }] });
        let data = serde_json::to_vec(&settings).unwrap();
        let policy = super::build_trojan_fallbacks(&data).unwrap().expect("fallback");
        assert_eq!(policy.decide("", "", "/ws").unwrap().path, "/ws");

        for path in ["ws", "foo", " ws"] {
            let settings = serde_json::json!({ "fallbacks": [{ "dest": 8080, "path": path }] });
            let data = serde_json::to_vec(&settings).unwrap();
            let err = super::build_trojan_fallbacks(&data).unwrap_err();
            assert!(err.to_string().contains(r#""path" must be empty or start with "/""#), "{err}");
        }
        for xver in [3u64, 255, 256, u64::MAX] {
            let settings = serde_json::json!({ "fallbacks": [{ "dest": 8080, "xver": xver }] });
            let data = serde_json::to_vec(&settings).unwrap();
            let err = super::build_trojan_fallbacks(&data).unwrap_err();
            assert!(err.to_string().contains(r#""xver" only accepts 0, 1, 2"#), "{err}");
        }
        let settings = serde_json::json!({ "fallbacks": [{ "dest": 8080, "xver": "1" }] });
        let data = serde_json::to_vec(&settings).unwrap();
        assert!(super::build_trojan_fallbacks(&data).is_err());
    }

    /// Go trojan.go:180-186：`@@` 前缀 + type 缺省 → unix + 抽象套接字 padding。
    #[test]
    fn build_trojan_fallbacks_abstract_unix_dest_derives_unix() {
        let settings = serde_json::json!({
            "fallbacks": [{ "dest": "@@haproxy" }]
        });
        let data = serde_json::to_vec(&settings).unwrap();
        let policy = super::build_trojan_fallbacks(&data).unwrap().expect("one fallback");
        let fb = policy.decide("", "", "").expect("wildcard fallback");
        assert_eq!(fb.r#type, "unix");
        #[cfg(unix)]
        assert!(fb.dest.starts_with('\0'), "abstract socket should be NUL-padded");
    }

    /// Go infra/conf/trojan.go:182-186：fallback.dest 以 `@@` 开头（unix）→ 108 字节 NUL padding。
    /// 非 unix 平台（包括 Windows）→ 原样返回。
    #[test]
    fn apply_unix_abstract_padding_double_at_prefix() {
        let got = super::apply_unix_abstract_padding("@@my-abstract-socket");
        #[cfg(unix)]
        {
            // 首字节必须是 NUL（Linux abstract namespace 标识），后续紧跟 "@my-abstract-socket"
            // — Go copy(fullAddr, fb.Dest[1:]) 跳过了首个 '@'。
            assert_eq!(got.as_bytes()[0], 0, "first byte should be NUL");
            assert!(got.starts_with("\0@my-abstract-socket"), "expected NUL+@my-... got {got:?}");
            assert_eq!(got.len(), 108, "must pad to 108 bytes (syscall.RawSockaddrUnix.Path)");
        }
        #[cfg(not(unix))]
        {
            assert_eq!(got, "@@my-abstract-socket", "non-unix should passthrough");
        }
    }

    /// 单 `@` 开头（普通 unix 路径）→ 不做 padding，原样返回。
    #[test]
    fn apply_unix_abstract_padding_single_at_passthrough() {
        let got = super::apply_unix_abstract_padding("@/tmp/sock");
        assert_eq!(got, "@/tmp/sock", "single @ is not abstract namespace");
    }

    /// 普通 host:port → 不做 padding，原样返回。
    #[test]
    fn apply_unix_abstract_padding_plain_dest_passthrough() {
        let got = super::apply_unix_abstract_padding("127.0.0.1:8080");
        assert_eq!(got, "127.0.0.1:8080");
    }
    #[test]
    fn build_vmess_validator_parses_clients_json() {
        let uuid = "66ad4540-b58c-4ad2-9926-ea63445a9b57";
        let settings = serde_json::json!({
            "clients": [{ "id": uuid, "email": "alice", "level": 0 },
                          { "id": "11111111-2222-3333-4444-555555555555", "email": "bob" }],
        });
        let data = serde_json::to_vec(&settings).unwrap();
        let validator = super::build_vmess_validator(&data).unwrap();
        use xray_proxy_vmess::Validator as VmessValidatorTrait;
        assert_eq!(VmessValidatorTrait::count(&*validator), 2);
    }

    /// GH #552：重名 email 拒绝整入站构建（Go `AddUser` → `New` 返回错误）。
    #[test]
    fn build_vmess_validator_duplicate_email_rejected() {
        let settings = serde_json::json!({
            "clients": [
                { "id": "66ad4540-b58c-4ad2-9926-ea63445a9b57", "email": "a@example.com" },
                { "id": "11111111-2222-3333-4444-555555555555", "email": "A@Example.com" }
            ],
        });
        let data = serde_json::to_vec(&settings).unwrap();
        let err = match super::build_vmess_validator(&data) {
            Ok(_) => panic!("duplicate email must reject the inbound"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("already exists"), "{err}");
    }

    #[test]
    fn build_vmess_validator_invalid_uuid() {
        // "not-a-uuid"（10 字节）在 Go ParseString 语义下派生 v5，合法。
        // >30 字节非标准格式才是非法。
        let settings =
            serde_json::json!({ "clients": [{ "id": "this-id-is-longer-than-thirty-bytes!!" }] });
        let data = serde_json::to_vec(&settings).unwrap();
        assert!(super::build_vmess_validator(&data).is_err());
    }

    /// bd fpmj8：`alterId` 是 Go 侧根本不存在的键（`infra/conf/vmess.go:20-24` 的
    /// VMessAccount 无该字段 ⇒ json 忽略未知键），配置照常启动、用户照常入表。
    /// 旧断言钉住的是「整入站拒启」，与 Go 相反。
    #[test]
    fn build_vmess_validator_alter_id_nonzero_ignored() {
        let settings = serde_json::json!({
            "clients": [{ "id": "66ad4540-b58c-4ad2-9926-ea63445a9b57", "alterId": 64 }]
        });
        let data = serde_json::to_vec(&settings).unwrap();
        let validator = super::build_vmess_validator(&data).unwrap();
        use xray_proxy_vmess::Validator as VmessValidatorTrait;
        assert_eq!(VmessValidatorTrait::count(&*validator), 1);
    }

    /// 字符串形式 alterId（老配置生成器输出）同样只 warn 不拒启。
    #[test]
    fn build_vmess_validator_alter_id_string_ignored() {
        let settings = serde_json::json!({
            "clients": [{ "id": "66ad4540-b58c-4ad2-9926-ea63445a9b57", "alterId": "64" }]
        });
        let data = serde_json::to_vec(&settings).unwrap();
        let validator = super::build_vmess_validator(&data).unwrap();
        use xray_proxy_vmess::Validator as VmessValidatorTrait;
        assert_eq!(VmessValidatorTrait::count(&*validator), 1);
    }

    /// alterId==0 走现有 AEAD 路径，validator 正常构建。
    #[test]
    fn build_vmess_validator_alter_id_zero_ok() {
        let settings = serde_json::json!({
            "clients": [{ "id": "66ad4540-b58c-4ad2-9926-ea63445a9b57", "alterId": 0 }]
        });
        let data = serde_json::to_vec(&settings).unwrap();
        let validator = super::build_vmess_validator(&data).unwrap();
        use xray_proxy_vmess::Validator as VmessValidatorTrait;
        assert_eq!(VmessValidatorTrait::count(&*validator), 1);
    }

    /// GH #545：`default.level` 是 Go `byte`（≤255），user `level` 是 `uint32`；
    /// 越界即拒启（此前 `as u32` 把 4294967296 静默折成 0、256 被接受）。
    #[test]
    fn build_vmess_validator_level_bounds_match_go() {
        let build = |settings: serde_json::Value| {
            super::build_vmess_validator(&serde_json::to_vec(&settings).expect("encode"))
        };
        let uuid = "66ad4540-b58c-4ad2-9926-ea63445a9b57";
        assert!(
            build(serde_json::json!({
                "default": { "level": 255 },
                "clients": [{ "id": uuid, "level": u32::MAX }]
            }))
            .is_ok(),
            "255 / u32::MAX 必须接受"
        );
        assert!(
            build(serde_json::json!({ "default": { "level": 256 } })).is_err(),
            "default.level=256 必须拒启（Go byte）"
        );
        for bad in [u64::from(u32::MAX) + 1, 4294967296] {
            assert!(
                build(serde_json::json!({ "clients": [{ "id": uuid, "level": bad }] })).is_err(),
                "level={bad} 必须拒启（不得回绕）"
            );
        }
    }

    /// GH #551：畸形 users/clients/default/用户字段形状必须拒启（Go typed JSON
    /// decoding 语义），不得静默退化为空 validator / 默认 level 0。
    #[test]
    fn build_vmess_validator_rejects_malformed_shapes() {
        let build = |settings: serde_json::Value| {
            super::build_vmess_validator(&serde_json::to_vec(&settings).expect("encode"))
        };
        let uuid = "66ad4540-b58c-4ad2-9926-ea63445a9b57";
        let rejected = [
            ("users as string", serde_json::json!({ "users": "not-an-array" })),
            ("users as object", serde_json::json!({ "users": { "id": uuid } })),
            ("users as number", serde_json::json!({ "users": 1 })),
            ("clients as string", serde_json::json!({ "clients": "not-an-array" })),
            ("clients as object", serde_json::json!({ "clients": { "id": uuid } })),
            ("clients as number", serde_json::json!({ "clients": 1 })),
            ("default as string", serde_json::json!({ "default": "3" })),
            ("default as array", serde_json::json!({ "default": [] })),
            ("default as number", serde_json::json!({ "default": 3 })),
            ("default.level string", serde_json::json!({ "default": { "level": "1" } })),
            ("user element not object", serde_json::json!({ "clients": ["bad"] })),
            ("user id wrong type", serde_json::json!({ "clients": [{ "id": 1 }] })),
            (
                "user email wrong type",
                serde_json::json!({ "clients": [{ "id": uuid, "email": 1 }] }),
            ),
            (
                "user security wrong type",
                serde_json::json!({ "clients": [{ "id": uuid, "security": 1 }] }),
            ),
            (
                "user account wrong type",
                serde_json::json!({ "clients": [{ "id": uuid, "account": "bad" }] }),
            ),
            (
                "user experiments wrong type",
                serde_json::json!({ "clients": [{ "id": uuid, "experiments": 1 }] }),
            ),
            (
                "user level wrong type",
                serde_json::json!({ "clients": [{ "id": uuid, "level": "1" }] }),
            ),
            (
                "users malformed even with clients",
                serde_json::json!({ "clients": [{ "id": uuid }], "users": "bad" }),
            ),
        ];
        for (case, settings) in rejected {
            assert!(build(settings).is_err(), "GH #551: `{case}` 必须拒启");
        }
        assert!(
            super::build_vmess_validator(br#""not-an-object""#).is_err(),
            "GH #551: settings 顶层非对象必须拒启"
        );
    }

    /// GH #551：缺省 / null / 空数组的 Go 语义必须保留（clients 非 null 覆盖 users）。
    #[test]
    fn build_vmess_validator_preserves_absent_null_empty_semantics() {
        use xray_proxy_vmess::Validator as VmessValidatorTrait;
        let build = |settings: serde_json::Value| {
            super::build_vmess_validator(&serde_json::to_vec(&settings).expect("encode"))
        };
        let uuid = "66ad4540-b58c-4ad2-9926-ea63445a9b57";
        for settings in [
            serde_json::json!({}),
            serde_json::json!({ "users": null }),
            serde_json::json!({ "clients": null }),
            serde_json::json!({ "default": null }),
            serde_json::json!({ "clients": null, "users": null }),
        ] {
            let validator = build(settings.clone()).unwrap_or_else(|e| panic!("{settings}: {e}"));
            assert_eq!(VmessValidatorTrait::count(&*validator), 0, "{settings}");
        }
        // clients: [] 覆盖 users（Go non-nil empty slice）
        let empty_override = build(serde_json::json!({
            "clients": [], "users": [{ "id": uuid }]
        }))
        .expect("clients:[] must be accepted");
        assert_eq!(VmessValidatorTrait::count(&*empty_override), 0, "clients:[] overrides users");
        // clients: null 回落 users
        let fallback = build(serde_json::json!({
            "clients": null, "users": [{ "id": uuid }]
        }))
        .expect("clients:null falls back to users");
        assert_eq!(VmessValidatorTrait::count(&*fallback), 1, "clients:null falls back to users");
        // 字符串/数值字段 null 同 Go no-op
        let null_fields = build(serde_json::json!({
            "clients": [{
                "id": uuid, "email": null, "security": null,
                "experiments": null, "level": null
            }]
        }))
        .expect("null per-user fields are Go no-ops");
        assert_eq!(VmessValidatorTrait::count(&*null_fields), 1);
    }

    /// k873k G-11：入站 user 的 `experiments` 必须落进账户（Go
    /// `infra/conf/vmess.go:18-22` → `tests_enabled`；运行期 `inbound.go:217` 消费
    /// `NoTerminationSignal`）。validator 只按 auth_id 查（无按 UUID 取值面），
    /// 故这里验「账户构造语义」+「该用户确实入表」两段。
    #[test]
    fn build_vmess_validator_parses_experiments_flags() {
        let uuid = "66ad4540-b58c-4ad2-9926-ea63445a9b57";
        // 1) 账户语义：`tests_enabled` → 两个开关（与 Go account.go:54-67 同规）。
        let account = VmessMemoryAccount::from_proto(&xray_proto::xray::proxy::vmess::Account {
            id: uuid.to_string(),
            security_settings: None,
            tests_enabled: "AuthenticatedLength|NoTerminationSignal".to_string(),
        })
        .expect("account");
        assert!(account.no_termination_signal, "NoTerminationSignal 必须落进账户");
        assert!(account.authenticated_length_experiment, "AuthenticatedLength 必须落进账户");

        // 2) 接线：带 `experiments` 的入站配置照常入表（此前该键被整段丢弃）。
        let settings = serde_json::json!({
            "clients": [{ "id": uuid, "email": "exp@x",
                          "experiments": "AuthenticatedLength|NoTerminationSignal" }]
        });
        let data = serde_json::to_vec(&settings).unwrap();
        let validator = super::build_vmess_validator(&data).unwrap();
        use xray_proxy_vmess::Validator as VmessValidatorTrait;
        assert_eq!(VmessValidatorTrait::count(&*validator), 1);
        assert!(VmessValidatorTrait::remove(&*validator, "exp@x"), "user 必须入表");
    }

    #[test]
    fn parse_http_config_extracts_accounts() {
        let settings = serde_json::json!({
            "accounts": [{ "user": "u1", "pass": "p1" }, { "user": "u2", "pass": "p2" }]
        });
        let data = serde_json::to_vec(&settings).unwrap();
        let cfg = super::parse_http_config(&data).unwrap();
        assert_eq!(cfg.accounts.get("u1").unwrap(), "p1");
        assert_eq!(cfg.accounts.get("u2").unwrap(), "p2");
    }

    #[test]
    fn parse_http_config_empty_returns_default() {
        let data = b"{}";
        let cfg = super::parse_http_config(data).unwrap();
        assert!(cfg.accounts.is_empty());
    }

    /// `users` 主键（Go http.go:26）+ `accounts` 旧名回退 + 双键并存 users 优先。
    #[test]
    fn parse_http_config_users_alias_and_priority() {
        let data = serde_json::json!({
            "users": [{ "user": "alice", "pass": "p1" }]
        });
        let cfg = super::parse_http_config(&serde_json::to_vec(&data).unwrap()).unwrap();
        assert!(cfg.has_account("alice", "p1"), "users[] should populate accounts");

        // clients…不对，http 的旧键是 accounts：只给 accounts 仍解析（兼容）
        let data = serde_json::json!({
            "accounts": [{ "user": "bob", "pass": "p2" }]
        });
        // http 的旧键是 accounts：只给 accounts 仍解析（兼容）
        let cfg = super::parse_http_config(&serde_json::to_vec(&data).unwrap()).unwrap();
        assert!(cfg.has_account("bob", "p2"), "accounts[] fallback should still work");

        // 双键并存：users 优先（任务规定模式；Go 单键场景不受影响）
        let data = serde_json::json!({
            "users": [{ "user": "winner", "pass": "wp" }],
            "accounts": [{ "user": "loser", "pass": "lp" }]
        });
        let cfg = super::parse_http_config(&serde_json::to_vec(&data).unwrap()).unwrap();
        assert!(cfg.has_account("winner", "wp"), "users takes priority");
        assert!(!cfg.has_account("loser", "lp"), "accounts ignored when users present");
    }

    #[test]
    fn parse_http_config_transparent_and_user_level() {
        // 键名/零值默认对齐 Go infra/conf/http.go:28-29（Transparent
        // json:"allowTransparent"、UserLevel json:"userLevel"）。
        let settings = serde_json::json!({
            "allowTransparent": true,
            "userLevel": 7
        });
        let data = serde_json::to_vec(&settings).unwrap();
        let cfg = super::parse_http_config(&data).unwrap();
        assert!(cfg.allow_transparent);
        assert_eq!(cfg.user_level, 7);
    }

    #[test]
    fn parse_http_config_transparent_defaults_off() {
        // Go Build() 直接透传，缺省即零值（false/0）。
        let cfg = super::parse_http_config(br#"{"userLevel":0}"#).unwrap();
        assert!(!cfg.allow_transparent);
        assert_eq!(cfg.user_level, 0);
    }

    #[test]
    fn parse_dokodemo_dest_ipv4() {
        let settings = serde_json::json!({ "address": "192.168.1.1", "port": 8080 });
        let data = serde_json::to_vec(&settings).unwrap();
        let dest = super::parse_dokodemo_settings(&data).unwrap().dest.unwrap();
        assert!(matches!(dest.address(), Address::IPv4(_)));
        assert_eq!(dest.port().value(), 8080);
    }

    #[test]
    fn parse_dokodemo_dest_domain() {
        let settings = serde_json::json!({ "address": "example.com", "port": 443 });
        let data = serde_json::to_vec(&settings).unwrap();
        let dest = super::parse_dokodemo_settings(&data).unwrap().dest.unwrap();
        assert!(matches!(dest.address(), Address::Domain(_)));
        assert_eq!(dest.port().value(), 443);
    }

    /// Go parity：只给 port（缺 address）→ dest None（rewrite 缺省回填在 serve 侧）。
    #[test]
    fn parse_dokodemo_port_only_dest_none() {
        let settings = serde_json::json!({ "port": 80 });
        let data = serde_json::to_vec(&settings).unwrap();
        let s = super::parse_dokodemo_settings(&data).unwrap();
        assert!(s.dest.is_none());
    }

    /// Go parity：只给 address → dest Some 且 port=0（serve 侧回填本地端口）。
    #[test]
    fn parse_dokodemo_address_only_port_zero() {
        let settings = serde_json::json!({ "address": "1.2.3.4" });
        let data = serde_json::to_vec(&settings).unwrap();
        let s = super::parse_dokodemo_settings(&data).unwrap();
        let d = s.dest.expect("address-only should build dest");
        assert_eq!(d.port().value(), 0);
    }

    #[test]
    fn parse_dokodemo_settings_tcp_only() {
        let settings = serde_json::json!({ "address": "1.2.3.4", "port": 80, "network": "tcp" });
        let data = serde_json::to_vec(&settings).unwrap();
        let s = super::parse_dokodemo_settings(&data).unwrap();
        assert!(s.allow_tcp);
        assert!(!s.allow_udp);
        assert!(!s.follow_redirect);
        assert!(s.dest.as_ref().unwrap().is_tcp());
    }

    /// k873k G-7 + bd p9gyj：SS 入站 `network` 决定是否 bind UDP（Go
    /// `proxy/shadowsocks/server.go:81-87` `Server.Network()`）——legacy **缺省 =
    /// TCP-only**（Go 空列表兜底 `[TCP]`），旧实现"缺省双栈"是本仓独有偏差，已对齐。
    /// SS-2022 全部形态（单/多/中继）对齐 `NewServer`/`NewMultiServer`/`NewRelayServer`
    /// **缺省 = TCP+UDP**（GH #525）；显式 `network` 仍在场必胜。
    #[test]
    fn ss_udp_listen_allowed_follows_network() {
        let allowed = |json: serde_json::Value, ss2022: bool| {
            super::ss_udp_listen_allowed(&serde_json::to_vec(&json).unwrap(), ss2022).unwrap()
        };
        let legacy_cfg = serde_json::json!({"method": "aes-128-gcm", "password": "p"});
        // 缺省（无 network 键）= TCP-only，与 Go legacy 一致。
        assert!(!allowed(legacy_cfg.clone(), false));
        assert!(!allowed(serde_json::json!({"network": ""}), false));
        assert!(!allowed(serde_json::json!({"network": []}), false));
        assert!(allowed(serde_json::json!({"network": "tcp,udp"}), false));
        assert!(allowed(serde_json::json!({"network": ["udp"]}), false));
        assert!(!allowed(serde_json::json!({"network": "tcp"}), false));
        assert!(!allowed(serde_json::json!({"network": ["tcp"]}), false));
        // SS-2022 面：缺省 = TCP+UDP（Go NewServer/NewMultiServer/NewRelayServer
        // 默认双栈，GH #525）；显式 network 缺 udp → 仍 TCP-only（显式配置必胜）。
        assert!(allowed(legacy_cfg, true));
        assert!(allowed(serde_json::json!({"network": ""}), true));
        assert!(allowed(serde_json::json!({"network": []}), true));
        assert!(!allowed(serde_json::json!({"network": "tcp"}), true));
        assert!(allowed(serde_json::json!({"network": ["tcp", "udp"]}), true));
    }

    /// GH #525：SS-2022 入站缺省 `network` = TCP+UDP（Go `NewServer`/
    /// `NewMultiServer`/`NewRelayServer`）——装配期即绑 UDP（bd zhjhv），不再
    /// 「配置接受但 UDP 静默缺失」。变异 = `ss2022_face` 判错（回到仅 relay）⇒
    /// 端口只剩 TCP，下面的 UDP bind 会成功。
    #[tokio::test]
    async fn ss2022_inbound_default_network_binds_udp() {
        use base64::Engine as _;
        let psk = base64::engine::general_purpose::STANDARD.encode([0x11u8; 16]);
        let settings = format!(r#"{{"method":"2022-blake3-aes-128-gcm","password":"{psk}"}}"#);
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(Arc::new(MarkerUdpDispatch { marker: b"ss2022-default-udp" })
            as Arc<dyn xray_app_dispatcher::DispatchHandler>);
        let (port, handle) = spawn_one_inbound_retrying(
            |port| BuiltInbound {
                entry: xray_conf::BuiltEntry {
                    kind: "shadowsocks".into(),
                    data: settings.clone().into_bytes(),
                },
                tag: "ss2022-default-udp".into(),
                ports: vec![port],
                listen: Some("127.0.0.1".into()),
                stream_settings_json: None,
                sniffing_json: None,
            },
            ohm,
        )
        .await;
        let second = tokio::net::UdpSocket::bind(("127.0.0.1", port)).await;
        assert!(
            second.is_err(),
            "SS-2022 缺省网络必须绑 UDP 监听（GH #525）；port {port} 仍可 bind"
        );
        handle.abort();
    }

    #[test]
    fn parse_dokodemo_settings_udp_only() {
        let settings = serde_json::json!({ "address": "1.2.3.4", "port": 53, "network": "udp" });
        let data = serde_json::to_vec(&settings).unwrap();
        let s = super::parse_dokodemo_settings(&data).unwrap();
        assert!(!s.allow_tcp);
        assert!(s.allow_udp);
        assert!(s.dest.as_ref().unwrap().is_udp());
    }

    #[test]
    fn parse_dokodemo_settings_tcp_udp() {
        let settings =
            serde_json::json!({ "address": "1.2.3.4", "port": 53, "network": "tcp,udp" });
        let data = serde_json::to_vec(&settings).unwrap();
        let s = super::parse_dokodemo_settings(&data).unwrap();
        assert!(s.allow_tcp);
        assert!(s.allow_udp);
    }

    /// Go `infra/conf/dokodemo.go:23-25`：`allowedNetwork` 是独立键，缺 `network` 时生效。
    /// 修复前只读 `network` ⇒ 此配置静默退化成 TCP-only（服务端真断点）。
    #[test]
    fn parse_dokodemo_settings_allowed_network_only() {
        let settings = serde_json::json!({ "address": "1.2.3.4", "port": 53,
            "allowedNetwork": "udp" });
        let data = serde_json::to_vec(&settings).unwrap();
        let s = super::parse_dokodemo_settings(&data).unwrap();
        assert!(!s.allow_tcp, "allowedNetwork=udp 不得再放行 TCP");
        assert!(s.allow_udp, "allowedNetwork=udp 必须放行 UDP");
        assert!(s.dest.as_ref().unwrap().is_udp());
    }

    /// Go 同源语义：`network` 在场**覆盖** `allowedNetwork`（不是并集）。
    #[test]
    fn parse_dokodemo_settings_network_overrides_allowed_network() {
        let settings = serde_json::json!({ "address": "1.2.3.4", "port": 80,
            "network": "tcp", "allowedNetwork": "udp" });
        let data = serde_json::to_vec(&settings).unwrap();
        let s = super::parse_dokodemo_settings(&data).unwrap();
        assert!(s.allow_tcp);
        assert!(!s.allow_udp, "network 覆盖 allowedNetwork：UDP 必须关闭");
    }

    /// 值语法同 Go `NetworkList`：字符串数组形态也收（common.go:91-109）。
    #[test]
    fn parse_dokodemo_settings_allowed_network_array() {
        let settings = serde_json::json!({ "address": "1.2.3.4", "port": 53,
            "allowedNetwork": ["udp"] });
        let data = serde_json::to_vec(&settings).unwrap();
        let s = super::parse_dokodemo_settings(&data).unwrap();
        assert!(!s.allow_tcp);
        assert!(s.allow_udp);
    }

    #[test]
    fn parse_dokodemo_settings_follow_redirect() {
        let settings =
            serde_json::json!({ "address": "1.2.3.4", "port": 80, "followRedirect": true });
        let data = serde_json::to_vec(&settings).unwrap();
        let s = super::parse_dokodemo_settings(&data).unwrap();
        assert!(s.follow_redirect);
    }

    #[test]
    fn parse_dokodemo_settings_default_network_is_tcp() {
        let settings = serde_json::json!({ "address": "1.2.3.4", "port": 80 });
        let data = serde_json::to_vec(&settings).unwrap();
        let s = super::parse_dokodemo_settings(&data).unwrap();
        assert!(s.allow_tcp);
        assert!(!s.allow_udp);
    }

    /// bd 307tw：Go `infra/conf/dokodemo.go` `UserLevel uint32`——解析产物必须带
    /// 该字段（旧产物无字段 ⇒ 按 level 配的会话策略永远落 0 档）。
    #[test]
    fn parse_dokodemo_settings_user_level() {
        let settings = serde_json::json!({ "address": "1.2.3.4", "port": 80, "userLevel": 2 });
        let data = serde_json::to_vec(&settings).unwrap();
        let s = super::parse_dokodemo_settings(&data).unwrap();
        assert_eq!(s.user_level, 2);
        // 缺省 = 0（Go uint32 零值）
        let s = super::parse_dokodemo_settings(br#"{"address":"1.2.3.4"}"#).unwrap();
        assert_eq!(s.user_level, 0);
        // 超 u32（Go 解 uint32 同样报错）→ 显式硬错
        let err = super::parse_dokodemo_settings(br#"{"userLevel": 4294967296}"#).unwrap_err();
        assert!(err.to_string().contains("userLevel"), "got: {err}");
    }

    #[test]
    fn is_mux_destination_detects_mux_cool() {
        let dest = Destination::new(
            Address::Domain("v1.mux.cool".to_string()),
            Port::new(9527),
            Network::TCP,
        );
        assert!(super::is_mux_destination(&dest));
    }

    #[test]
    fn is_mux_destination_rejects_normal_domain() {
        let dest = Destination::new(
            Address::Domain("example.com".to_string()),
            Port::new(443),
            Network::TCP,
        );
        assert!(!super::is_mux_destination(&dest));
    }

    #[test]
    fn is_mux_destination_rejects_wrong_port() {
        let dest = Destination::new(
            Address::Domain("v1.mux.cool".to_string()),
            Port::new(80), // 不是 9527
            Network::TCP,
        );
        assert!(!super::is_mux_destination(&dest));
    }

    #[test]
    fn is_mux_destination_rejects_ipv4() {
        let dest = Destination::new(
            Address::IPv4(std::net::Ipv4Addr::new(1, 2, 3, 4)),
            Port::new(9527),
            Network::TCP,
        );
        assert!(!super::is_mux_destination(&dest));
    }

    /// bd aogsj：mux carrier 拆除必须等 monitor done 分支关闭活跃子会话，让子会话
    /// outbound dispatch 结束并归还共享调度许可；不能 `worker.close()` 后立即
    /// `abort()`（旧实现跳过 `session_manager.close()` → 子会话与
    /// `DispatchLinkBudget` 许可泄漏 → 预算耗尽后新 dispatch 被拒）。
    #[tokio::test]
    async fn mux_carrier_teardown_releases_active_session_dispatch_permits() {
        use xray_app_dispatcher::{
            AccessContext, DefaultDispatcher, DispatchLinkBudget, default::SniffingRequest,
        };
        use xray_buf::{buffer::Buffer, multi::MultiBuffer};
        use xray_mux::frame::FrameMetadata;

        /// 空闲出站：阻塞在 downlink 读端（模拟静默长连接），只在子会话关闭
        /// （output 写端 shutdown → pipe EOF）时返回并 drop future（归还许可）。
        #[derive(Debug)]
        struct IdleOutbound {
            active: Arc<std::sync::atomic::AtomicUsize>,
        }

        impl DispatchHandler for IdleOutbound {
            fn tag(&self) -> &str {
                "direct"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                mut link: Link,
            ) -> xray_app_dispatcher::default::PinFuture<()> {
                let active = Arc::clone(&self.active);
                Box::pin(async move {
                    active.fetch_add(1, Ordering::SeqCst);
                    let _ = link.reader.read_multi_buffer().await;
                    active.fetch_sub(1, Ordering::SeqCst);
                })
            }
        }

        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(Arc::new(IdleOutbound { active: Arc::clone(&active) }));
        let ohm: Arc<dyn OutboundHandlerManager> = ohm;

        let mut dispatcher = DefaultDispatcher::new();
        // 2 条上限：两条活跃子会话即占满，拆除后第 3 条必须能重新获批。
        let budget = DispatchLinkBudget::new(2, usize::MAX);
        dispatcher.set_link_budget(Arc::clone(&budget));
        dispatcher.init(
            &xray_app_dispatcher::Config::default(),
            ohm,
            None,
            xray_features::policy::Policy::default(),
            None,
        );
        let dispatcher = Arc::new(dispatcher);
        let handler: Arc<dyn DispatchHandler> =
            Arc::new(crate::wiring::InboundDispatchHandler::new(
                Arc::clone(&dispatcher),
                SniffingRequest::default(),
                "mux-in",
            ));

        // carrier link：服务端读 client_write、写另一对 pipe 的写端。
        let (carrier_read, mut client_write) = xray_buf::pipe::new();
        let (_client_read, carrier_write) = xray_buf::pipe::new();
        let carrier = tokio::spawn(handle_mux_inbound_link(
            Link::new(Box::new(carrier_read), Box::new(carrier_write)),
            handler,
            None,
            None,
            None,
        ));

        let dest = Destination::new(
            Address::Domain("example.com".to_string()),
            Port::new(443),
            Network::TCP,
        );
        for id in [1u16, 2u16] {
            let mut frame = FrameMetadata::new_session(id, dest.clone())
                .to_bytes()
                .expect("encode mux New frame");
            // new_session 带 OPTION_DATA：线格式后接 2B data length（0 字节载荷）。
            frame.extend_from_slice(&[0, 0]);
            client_write
                .write_multi_buffer(MultiBuffer::from_buffer(Buffer::from_vec(frame)))
                .await
                .expect("write mux New frame");
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while (budget.active_links() != 2 || active.load(Ordering::SeqCst) != 2)
            && std::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(budget.active_links(), 2, "两条活跃子会话各占一条许可");
        assert_eq!(active.load(Ordering::SeqCst), 2, "两条出站 dispatch 都在途");

        // carrier EOF（干净关闭）：触发 worker.close + monitor 清理路径。
        client_write.close().expect("close carrier write side");
        tokio::time::timeout(std::time::Duration::from_secs(15), carrier)
            .await
            .expect("carrier task must finish teardown within bounded time")
            .expect("carrier task join");

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while (budget.active_links() != 0 || active.load(Ordering::SeqCst) != 0)
            && std::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(budget.active_links(), 0, "carrier 拆除后活跃子会话的 dispatch 许可必须归还");
        assert_eq!(active.load(Ordering::SeqCst), 0, "子会话 outbound dispatch 必须结束");

        // 预算重新可用：拆除后新 dispatch 必须获批（旧实现预算已被 2 条泄漏占满）。
        let (r, w) = xray_buf::pipe::new();
        dispatcher
            .dispatch_link(
                &dest,
                Link::new(Box::new(r), Box::new(w)),
                &SniffingRequest::default(),
                Some(AccessContext { inbound_tag: "mux-in".to_string(), ..Default::default() }),
                None,
            )
            .expect("dispatch must succeed after teardown released permits");
    }

    /// FieldAudit P1 回归：users 形态（生产 xr.json 全族形态）必须可达——
    /// Go vmess.go:73-75 users 为 clients 合法别名。
    #[test]
    fn build_vmess_validator_accepts_users_alias() {
        let uuid = "66ad4540-b58c-4ad2-9926-ea63445a9b57";
        let settings = serde_json::json!({ "users": [{ "id": uuid, "email": "alice" }] });
        let data = serde_json::to_vec(&settings).unwrap();
        let validator = super::build_vmess_validator(&data).unwrap();
        use xray_proxy_vmess::Validator as VmessValidatorTrait;
        assert_eq!(VmessValidatorTrait::count(&*validator), 1);
    }

    /// clients+users 同场：Go 覆盖语义 = clients 完全取代 users（vmess.go:73-75）。
    #[test]
    fn build_vmess_validator_clients_override_users_when_both_present() {
        let ua = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let ub = "66ad4540-b58c-4ad2-9926-ea63445a9b57";
        let uc = "d342d11e-d424-4583-b36e-524ab1f0afa4";
        let settings = serde_json::json!({
            "users": [{ "id": ua }, { "id": ub }],
            "clients": [{ "id": uc }],
        });
        let data = serde_json::to_vec(&settings).unwrap();
        let validator = super::build_vmess_validator(&data).unwrap();
        use xray_proxy_vmess::Validator as VmessValidatorTrait;
        assert_eq!(VmessValidatorTrait::count(&*validator), 1, "clients wins");
    }

    /// `"clients": null` 不覆盖 users（Go JSON null → nil slice，不触发覆盖分支）。
    #[test]
    fn build_vmess_validator_null_clients_falls_back_to_users() {
        let uuid = "66ad4540-b58c-4ad2-9926-ea63445a9b57";
        let settings = serde_json::json!({ "clients": null, "users": [{ "id": uuid }] });
        let data = serde_json::to_vec(&settings).unwrap();
        let validator = super::build_vmess_validator(&data).unwrap();
        use xray_proxy_vmess::Validator as VmessValidatorTrait;
        assert_eq!(VmessValidatorTrait::count(&*validator), 1);
    }

    #[test]
    fn build_vmess_validator_empty_clients() {
        let settings = serde_json::json!({});
        let data = serde_json::to_vec(&settings).unwrap();
        let validator = super::build_vmess_validator(&data).unwrap();
        use xray_proxy_vmess::Validator as VmessValidatorTrait;
        assert_eq!(VmessValidatorTrait::count(&*validator), 0);
    }

    const TUIC_INBOUND_TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

    fn tuic_inbound_json(extra: &str) -> String {
        format!(r#"{{"uuid":"{TUIC_INBOUND_TEST_UUID}","password":"pw"{extra}}}"#)
    }

    /// listen 地址归一化：Go anyip 语义（listen="::"/空 → 双栈 any）+ 裸 IP 补端口。
    #[test]
    fn parse_listen_addr_normalizes_go_semantics() {
        let p = |a: &str| super::parse_listen_addr(a, 18923).map(|sa| sa.to_string());
        assert_eq!(p("").unwrap(), "[::]:18923");
        assert_eq!(p("  ").unwrap(), "[::]:18923");
        assert_eq!(p("::").unwrap(), "[::]:18923");
        assert_eq!(p("0.0.0.0").unwrap(), "0.0.0.0:18923");
        // 已含端口直用（port 参数忽略）
        assert_eq!(p("127.0.0.1:1").unwrap(), "127.0.0.1:1");
        assert_eq!(p("[::]:1").unwrap(), "[::]:1");
        // 裸 IP 补端口：IPv6 须加方括号（裸拼接 "::1:18923" 无法解析）
        assert_eq!(p("::1").unwrap(), "[::1]:18923");
        assert_eq!(p("127.0.0.1").unwrap(), "127.0.0.1:18923");
        // 域名/非法串报错且错误信息保留原文
        assert!(p("example.com").is_err());
        let err = super::parse_listen_addr("bad addr!", 1).unwrap_err();
        assert!(err.to_string().contains("bad addr!"), "err: {err}");
    }

    /// 票 7ykg：官方 tuic-server 缺省 congestion_control="cubic"（服务端形态，
    /// 对称 outbound 侧官方 tuic-client 缺省 bbr）。
    #[test]
    fn parse_tuic_inbound_settings_defaults_official_server() {
        let s =
            super::parse_tuic_inbound_settings(tuic_inbound_json("").as_bytes(), "127.0.0.1:8443")
                .unwrap();
        assert_eq!(s.congestion_control, Some(xray_proxy_tuic::CongestionControl::Cubic));
        assert_eq!(s.brutal_up_bps, 0);
        assert_eq!(s.server_name, "tuic");
    }

    #[test]
    fn parse_tuic_inbound_settings_invalid_cc_rejected() {
        let json = tuic_inbound_json(r#","congestion_control":"bbrv3""#);
        assert!(super::parse_tuic_inbound_settings(json.as_bytes(), "127.0.0.1:8443").is_err());
    }

    /// 票 7ykg：hysteria 变体解析；brutal 必须显式带 brutal_up_bps（对称 s8ti outbound）。
    #[test]
    fn parse_tuic_inbound_settings_hysteria_cc_variants() {
        let json = tuic_inbound_json(r#","congestion_control":"hysteria_bbr""#);
        let s = super::parse_tuic_inbound_settings(json.as_bytes(), "127.0.0.1:8443").unwrap();
        assert_eq!(s.congestion_control, Some(xray_proxy_tuic::CongestionControl::HysteriaBbr));
        assert_eq!(s.brutal_up_bps, 0);

        let json = tuic_inbound_json(
            r#","congestion_control":"hysteria_brutal","brutal_up_bps":10485760"#,
        );
        let s = super::parse_tuic_inbound_settings(json.as_bytes(), "127.0.0.1:8443").unwrap();
        assert_eq!(s.congestion_control, Some(xray_proxy_tuic::CongestionControl::HysteriaBrutal));
        assert_eq!(s.brutal_up_bps, 10_485_760);

        // hysteria_brutal 无带宽 → 解析期拒绝（crate 层的 0 回落 BBR 只保护编程构造路径）。
        let json = tuic_inbound_json(r#","congestion_control":"hysteria_brutal""#);
        assert!(super::parse_tuic_inbound_settings(json.as_bytes(), "127.0.0.1:8443").is_err());
        // 既有三臂不受 brutal_up_bps 影响（配了也忽略）。
        let json = tuic_inbound_json(r#","congestion_control":"bbr","brutal_up_bps":10485760"#);
        let s = super::parse_tuic_inbound_settings(json.as_bytes(), "127.0.0.1:8443").unwrap();
        assert_eq!(s.congestion_control, Some(xray_proxy_tuic::CongestionControl::Bbr));
    }

    /// 票 ieik⑥：certificate/certificateKey PEM → TuicInboundConfig cert/key DER。
    /// rcgen 生成自签证书 → 解析出的 DER 能被 rustls 接受（build_server_config 路径）。
    #[test]
    fn tuic_inbound_pem_cert_key_parse() {
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["tuic.test".to_string()]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(rcgen::DnType::CommonName, "tuic.test");
        let cert = params.self_signed(&key_pair).unwrap();
        let cert_pem = cert.pem();
        let key_pem = key_pair.serialize_pem();

        let cert_der = super::tuic_pem_first_cert_der(&cert_pem).unwrap();
        let key_der = super::tuic_pem_key_der(&key_pem).unwrap();
        assert!(!cert_der.is_empty());
        assert!(!key_der.is_empty());
        // DER 能被 rustls 证书/私钥构造接受（TuicInboundConfig.build_server_config 用法）
        let _ = rustls::pki_types::CertificateDer::from(cert_der);
        let _ = rustls::pki_types::PrivatePkcs8KeyDer::from(key_der);

        // 坏输入显式报错（不静默回落自签）
        assert!(super::tuic_pem_first_cert_der("not a pem").is_err());
        assert!(super::tuic_pem_key_der("not a pem").is_err());
    }

    // ===== bd dppv 余项：finalmask.tcp 覆盖 socks/mixed/http/dokodemo/dns 裸 TCP 入站 =====

    use std::sync::Mutex;

    use xray_transport::finalmask::{AsyncIo, TcpmaskManager};

    /// sudoku mask（padding 缺省 0 ⇒ 上行 wire 恒为 4 hint 字节/明文字节）。
    fn sudoku_mask() -> Arc<TcpmaskManager> {
        Arc::new(
            xray_transport::finalmask::build_tcpmask_manager_from_json(Some(&serde_json::json!({
                "tcp": [{ "type": "sudoku", "settings": {} }]
            })))
            .expect("sudoku mask 构建"),
        )
    }

    /// wire 抓包层：记录真正落到 socket 的字节（发送/接收两向）。
    ///
    /// 断言「mask 头是否在 wire 最外层」只能看 socket 字节——协议层的读写都已被
    /// mask 链解过一层。
    struct WireTap {
        inner: tokio::net::TcpStream,
        sent: Arc<Mutex<Vec<u8>>>,
        recv: Arc<Mutex<Vec<u8>>>,
    }

    impl AsyncRead for WireTap {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let this = self.get_mut();
            let before = buf.filled().len();
            let poll = std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
            if let std::task::Poll::Ready(Ok(())) = &poll {
                this.recv.lock().unwrap().extend_from_slice(&buf.filled()[before..]);
            }
            poll
        }
    }

    impl AsyncWrite for WireTap {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            let this = self.get_mut();
            let poll = std::pin::Pin::new(&mut this.inner).poll_write(cx, buf);
            if let std::task::Poll::Ready(Ok(n)) = &poll {
                this.sent.lock().unwrap().extend_from_slice(&buf[..*n]);
            }
            poll
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    /// 入站测试客户端：`mask` Some 时套客户端同一条 mask 链（等价真实客户端）。
    struct MaskClient {
        io: Box<dyn AsyncIo>,
        sent: Arc<Mutex<Vec<u8>>>,
        recv: Arc<Mutex<Vec<u8>>>,
    }

    impl MaskClient {
        async fn write(&mut self, data: &[u8]) {
            self.io.write_all(data).await.expect("client write");
        }

        async fn read_exact(&mut self, buf: &mut [u8]) {
            tokio::time::timeout(std::time::Duration::from_secs(5), self.io.read_exact(buf))
                .await
                .expect("client read 超时（mask 或协议握手卡住）")
                .expect("client read");
        }

        async fn read_some(&mut self, buf: &mut [u8]) -> usize {
            tokio::time::timeout(std::time::Duration::from_secs(5), self.io.read(buf))
                .await
                .expect("client read 超时（mask 或协议握手卡住）")
                .expect("client read")
        }

        fn wire_sent(&self) -> Vec<u8> {
            self.sent.lock().unwrap().clone()
        }

        fn wire_recv(&self) -> Vec<u8> {
            self.recv.lock().unwrap().clone()
        }
    }

    async fn connect_tapped(addr: SocketAddr, mask: Option<Arc<TcpmaskManager>>) -> MaskClient {
        let raw = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let sent = Arc::new(Mutex::new(Vec::new()));
        let recv = Arc::new(Mutex::new(Vec::new()));
        let addrs = xray_transport::finalmask::ConnAddrs {
            local: raw.local_addr().ok(),
            remote: raw.peer_addr().ok(),
        };
        let tap = WireTap { inner: raw, sent: Arc::clone(&sent), recv: Arc::clone(&recv) };
        let io: Box<dyn AsyncIo> = match &mask {
            Some(m) => m.wrap_conn_client(Box::new(tap), addrs).expect("client mask"),
            None => Box::new(tap),
        };
        MaskClient { io, sent, recv }
    }

    /// 断言 wire 首部：配 mask → 不是原协议头且被编码扩张；未配 → 逐字节等于协议头。
    fn assert_wire(wire: &[u8], plain: &[u8], masked: bool, what: &str) {
        assert!(wire.len() >= plain.len(), "{what}: wire 太短 {wire:02x?}");
        if masked {
            assert_ne!(
                &wire[..plain.len()],
                plain,
                "{what}: 配 mask 时 wire 首字节必须是 mask 头（实际 {wire:02x?}）"
            );
            assert!(
                wire.len() > plain.len(),
                "{what}: sudoku 必须扩张 wire 字节（4 hint/byte），实际 {wire:02x?}"
            );
        } else {
            assert_eq!(&wire[..plain.len()], plain, "{what}: 未配 mask 时 wire 必须是原协议头");
        }
    }

    fn capture_ohm() -> Arc<SimpleOhm> {
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(Arc::new(DestCaptureDispatch { dest: parking_lot::Mutex::new(None) })
            as Arc<dyn xray_app_dispatcher::DispatchHandler>);
        ohm
    }

    async fn masked_listener(masked: bool, mask: &Arc<TcpmaskManager>) -> InboundTcpListener {
        InboundTcpListener::bind("127.0.0.1:0", xray_transport::sockopt::SocketOptions::default())
            .await
            .expect("bind")
            .with_tcpmask_manager(masked.then(|| Arc::clone(mask)))
    }

    /// socks 入站：配 mask → 客户端 mask 解包后握手成功，wire 首字节是 mask 头；
    /// 不配 mask → wire 首字节就是 0x05 协议头（行为逐字节不变）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn socks_inbound_wears_finalmask() {
        let mask = sudoku_mask();
        for masked in [false, true] {
            let listener = masked_listener(masked, &mask).await;
            let addr = listener.local_addr().unwrap();
            tokio::spawn(serve_mixed(
                listener,
                capture_ohm(),
                Arc::new(ServerConfig::default()),
                Arc::new(HttpServerConfig::default()),
                Some(std::time::Duration::from_secs(5)),
                std::time::Duration::from_secs(5),
                test_plugin_ctx("socks"),
            ));

            let mut client = connect_tapped(addr, masked.then(|| Arc::clone(&mask))).await;
            let greeting = [0x05u8, 0x01, 0x00];
            client.write(&greeting).await;
            let mut resp = [0u8; 2];
            client.read_exact(&mut resp).await;
            assert_eq!(resp, [0x05, 0x00], "socks5 方法协商必须成功（masked={masked}）");
            assert_wire(&client.wire_sent(), &greeting, masked, "socks 入站");
            // 回程同样走 mask（sudoku 服务端为 packed 编码，长度非固定倍率）
            let wire_recv = client.wire_recv();
            assert!(!wire_recv.is_empty(), "服务端必须有回程字节");
            if masked {
                assert_ne!(&wire_recv[..2], &resp, "回程 wire 首字节也必须是 mask 头");
            } else {
                assert_eq!(wire_recv, resp.to_vec(), "未配 mask 时回程就是原协议字节");
            }
        }
    }

    /// mixed 入站（peek 首字节分流）：mask 在嗅探之前，明文首字节经 PeekAhead
    /// 回放给握手——配 mask 握手成功且 wire 首字节是 mask 头。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mixed_inbound_wears_finalmask() {
        let mask = sudoku_mask();
        for masked in [false, true] {
            let listener = masked_listener(masked, &mask).await;
            let addr = listener.local_addr().unwrap();
            tokio::spawn(serve_mixed(
                listener,
                capture_ohm(),
                Arc::new(ServerConfig::default()),
                Arc::new(HttpServerConfig::default()),
                Some(std::time::Duration::from_secs(5)),
                std::time::Duration::from_secs(5),
                test_plugin_ctx("mixed"),
            ));

            let mut client = connect_tapped(addr, masked.then(|| Arc::clone(&mask))).await;
            let greeting = [0x05u8, 0x01, 0x00];
            client.write(&greeting).await;
            let mut resp = [0u8; 2];
            client.read_exact(&mut resp).await;
            assert_eq!(resp, [0x05, 0x00], "mixed socks 分支必须成功（masked={masked}）");
            assert_wire(&client.wire_sent(), &greeting, masked, "mixed 入站");
        }
    }

    /// http 入站：配 mask → CONNECT 握手成功且 wire 首字节是 mask 头（'C' 不再是
    /// wire 首字节）；不配 → wire 直接是 `CONNECT ...`。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn http_inbound_wears_finalmask() {
        let mask = sudoku_mask();
        for masked in [false, true] {
            let listener = masked_listener(masked, &mask).await;
            let addr = listener.local_addr().unwrap();
            tokio::spawn(serve_http(
                listener,
                capture_ohm(),
                Arc::new(HttpServerConfig::default()),
                Some(std::time::Duration::from_secs(5)),
                test_plugin_ctx("http"),
            ));

            let mut client = connect_tapped(addr, masked.then(|| Arc::clone(&mask))).await;
            let req = b"CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: h\r\n\r\n";
            client.write(req).await;
            let mut resp = [0u8; 64];
            let n = client.read_some(&mut resp).await;
            assert!(
                resp[..n].starts_with(b"HTTP/1.1 200"),
                "CONNECT 必须回 200（masked={masked}）：{:?}",
                String::from_utf8_lossy(&resp[..n])
            );
            assert_wire(&client.wire_sent(), req, masked, "http 入站");
        }
    }

    /// dokodemo 入站（无握手协议，直接 dispatch）：配 mask → dispatch 收到的
    /// 明文原样，wire 首字节是 mask 头。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn dokodemo_inbound_wears_finalmask() {
        let mask = sudoku_mask();
        for masked in [false, true] {
            let listener = masked_listener(masked, &mask).await;
            let addr = listener.local_addr().unwrap();
            let ohm = Arc::new(SimpleOhm::new());
            ohm.set_default(Arc::new(PayloadGateDispatch { expect: b"hi".len() })
                as Arc<dyn xray_app_dispatcher::DispatchHandler>);
            tokio::spawn(serve_dokodemo(
                listener,
                ohm,
                DokodemoTcpOptions {
                    dest: Some(Destination::tcp(
                        Address::Domain("example.com".into()),
                        Port::new(80),
                    )),
                    port_map: HashMap::new(),
                    follow_redirect: false,
                    tls: None,
                    user_level: 0,
                },
                test_plugin_ctx("dokodemo"),
            ));

            let mut client = connect_tapped(addr, masked.then(|| Arc::clone(&mask))).await;
            client.write(b"hi").await;
            let mut resp = [0u8; 2];
            client.read_exact(&mut resp).await;
            assert_eq!(&resp, b"ok", "dispatch 链路必须通（masked={masked}）");
            assert_wire(&client.wire_sent(), b"hi", masked, "dokodemo 入站");
        }
    }

    /// dns 入站 TCP：配 mask → 2B 长度前缀帧循环照常工作（Return 规则应答），
    /// wire 首字节是 mask 头。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn dns_inbound_wears_finalmask() {
        let mask = sudoku_mask();
        let mut query = vec![0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        for label in ["example", "com"] {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.push(0);
        query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        let mut frame = vec![(query.len() >> 8) as u8, query.len() as u8];
        frame.extend_from_slice(&query);

        for masked in [false, true] {
            let cfg = DnsConfig {
                rule: vec![xray_proxy_dns::DnsRuleConfig {
                    action: xray_proxy_dns::RuleAction::Return,
                    q_type: vec![1],
                    ..Default::default()
                }],
                ..Default::default()
            };
            let handler = DnsHandler::init(&cfg, std::time::Duration::from_secs(5));
            let outbound = DnsOutbound::new_with_servers(
                "unused",
                &[(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 5353)],
            )
            .expect("dns outbound");
            let inbound = Arc::new(DnsInbound::new("dns-mask", handler, outbound));
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let listener = masked_listener(masked, &mask).await;
            let addr = listener.local_addr().unwrap();
            tokio::spawn(serve_dns(udp, listener, inbound, test_plugin_ctx("dns")));

            let mut client = connect_tapped(addr, masked.then(|| Arc::clone(&mask))).await;
            client.write(&frame).await;
            let mut len_buf = [0u8; 2];
            client.read_exact(&mut len_buf).await;
            let mut resp = vec![0u8; u16::from_be_bytes(len_buf) as usize];
            client.read_exact(&mut resp).await;
            assert_eq!(&resp[..2], &[0xAB, 0xCD], "响应 ID 必须与查询一致（masked={masked}）");
            assert_wire(&client.wire_sent(), &frame, masked, "dns 入站");
        }
    }

    /// bd z6mdr：dns inbound 的 `servers` 解析必须 fail-visible。
    ///
    /// ① IPv6 字面量上游必须可用（旧实现 `rsplit_once(':')` 把
    /// `[2001:db8::1]:53` 切成 `("[2001:db8:", "1]:53")` ⇒ 全部 IPv6 上游被丢弃）；
    /// ② 单条非法只丢弃该条，其余照常生效；③ 全部非法必须硬错拒启——否则
    /// 静默回落系统解析器 = 明文 DNS + 绕过用户配置的 DoH/DoT 意图。
    #[test]
    fn dns_inbound_servers_are_fail_visible() {
        let idle = std::time::Duration::from_secs(5);
        // ① IPv6 上游可解析
        assert!(
            parse_dns_inbound_config(br#"{"servers":["[2001:db8::1]:53"]}"#, "dns-v6", idle)
                .is_ok(),
            "IPv6 上游不得被丢弃"
        );
        // ② 混合：非法条目跳过，合法条目生效
        assert!(
            parse_dns_inbound_config(
                br#"{"servers":["8.8.8.8:53","not-an-address","[::1]:5353"]}"#,
                "dns-mixed",
                idle,
            )
            .is_ok(),
            "部分非法不得让整个 inbound 失败"
        );
        // ③ 全非法 ⇒ 拒启
        let all_bad = parse_dns_inbound_config(br#"{"servers":["dns.google"]}"#, "dns-bad", idle);
        let Err(err) = all_bad else {
            panic!("全部上游非法必须拒启（不得静默回落系统解析器）")
        };
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        // 未配置 servers ⇒ 系统解析器（Go 语义：空列表不算失败）
        assert!(parse_dns_inbound_config(b"{}", "dns-empty", idle).is_ok());
    }

    /// TOCTOU 加固：bind(:0)→drop→spawn_one_inbound 之间端口可能被并行测试/
    /// 其他进程抢占（Windows 10048 / Unix EADDRINUSE）——占用时换端口重试至
    /// 多 5 次。返回实际绑定端口与 serve 句柄。
    async fn spawn_one_inbound_retrying(
        build: impl Fn(u16) -> BuiltInbound,
        ohm: Arc<SimpleOhm>,
    ) -> (u16, tokio::task::JoinHandle<()>) {
        for _ in 0..5 {
            let port = xray_common::testing::pick_free_ports(1).await[0];
            match spawn_one_inbound(
                &build(port),
                Arc::clone(&ohm),
                None,
                CancellationToken::new(),
                None,
            )
            .await
            {
                Ok(mut handles) if handles.len() == 1 => return (port, handles.remove(0)),
                Ok(_) => panic!("inbound spawn returned no/unexpected listener"),
                Err(e) if xray_common::testing::is_addr_in_use_err(&e) => continue,
                Err(e) => panic!("inbound spawn: {e}"),
            }
        }
        panic!("inbound spawn: EADDRINUSE persisted across 5 port retries");
    }

    /// bd 7wor：ss 入站 finalmask 端到端（装配注入 → accept 解伪装 → ss 握手 →
    /// dispatch）。接线前 masked 腿：服务端把 sudoku 编码字节当 ss AEAD 解，
    /// 握手永不成 → 客户端超时（红）；接线后双腿全通（绿）。masked 腿 wire
    /// 字节数必须大于明文腿（同逻辑流 sudoku 恒扩张），证 mask 真在 wire 上。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ss_inbound_wears_finalmask() {
        use xray_proxy_ss::{client::Client, config::MemoryAccount as SsAccount};
        use xray_transport::finalmask::AsyncIo;

        let mask = sudoku_mask();
        let users_json =
            br#"{"users":[{"method":"aes-128-gcm","password":"ss-fm-pass"}]}"#.to_vec();
        let stream_json = serde_json::json!({
            "network": "tcp",
            "finalmask": { "tcp": [ { "type": "sudoku", "settings": {} } ] }
        });

        let mut wire_lens = [0usize; 2];
        for (i, masked) in [false, true].into_iter().enumerate() {
            // 每腿独立空闲端口（serve_ss 会顺手绑同端口 UDP relay，旧腿的
            // detached UDP task 退出前不释放，复用端口会撞 bind）。
            // TOCTOU 加固：占用时换端口重试。
            let ohm = Arc::new(SimpleOhm::new());
            let capture = Arc::new(DestCaptureDispatch { dest: parking_lot::Mutex::new(None) });
            ohm.set_default(Arc::clone(&capture) as Arc<dyn xray_app_dispatcher::DispatchHandler>);

            let (port, handle) = spawn_one_inbound_retrying(
                |port| BuiltInbound {
                    entry: xray_conf::BuiltEntry {
                        kind: "shadowsocks".into(),
                        data: users_json.clone(),
                    },
                    tag: "ss-fm".into(),
                    ports: vec![port],
                    listen: Some("127.0.0.1".into()),
                    stream_settings_json: masked.then(|| stream_json.clone()),
                    sniffing_json: None,
                },
                ohm,
            )
            .await;

            // 客户端：tap 在 mask 链内层记 wire 字节；客户端按配置套同一条 mask。
            let raw = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let sent = Arc::new(Mutex::new(Vec::new()));
            let recv = Arc::new(Mutex::new(Vec::new()));
            let addrs = xray_transport::finalmask::ConnAddrs {
                local: raw.local_addr().ok(),
                remote: raw.peer_addr().ok(),
            };
            let tap = WireTap { inner: raw, sent: Arc::clone(&sent), recv: Arc::clone(&recv) };
            let io: Box<dyn AsyncIo> = match masked.then(|| Arc::clone(&mask)) {
                Some(m) => m.wrap_conn_client(Box::new(tap), addrs).expect("client mask"),
                None => Box::new(tap),
            };

            let account = SsAccount::from_proto(&xray_proto::xray::proxy::shadowsocks::Account {
                password: "ss-fm-pass".into(),
                cipher_type: SsCipherType::Aes128Gcm.as_i32(),
                iv_check: false,
            })
            .unwrap();
            let client = Client::new(account, "127.0.0.1".into(), port);

            // 整段限时：红形态 = 服务端解不开 mask → 无响应 → 此处超时。
            let run = async {
                let mut ss = client
                    .dial_target_for_proxy_on(io, &Address::Domain("example.com".into()), 80)
                    .await
                    .expect("ss dial_target");
                ss.write_chunk(b"hi").await.expect("write body");
                let resp = ss.read_chunk().await.expect("read resp").expect("resp chunk");
                assert_eq!(&resp, b"ok", "dispatch 回写必须原样到达（masked={masked}）");
            };
            tokio::time::timeout(std::time::Duration::from_secs(10), run)
                .await
                .expect("ss+finalmask 链路超时（mask 未接线或服务端未解伪装）");

            let dest = capture.dest.lock().clone().expect("dispatch dest captured");
            assert!(
                matches!(dest.address(), Address::Domain(d) if d == "example.com"),
                "dispatch dest 必须是明文目标（masked={masked}）：{dest:?}"
            );
            wire_lens[i] = sent.lock().unwrap().len();
            handle.abort();
        }
        assert!(
            wire_lens[1] > wire_lens[0],
            "masked wire（{}B）必须大于明文 wire（{}B）：sudoku 恒扩张",
            wire_lens[1],
            wire_lens[0]
        );
    }

    /// bd 05js：ss UDP relay 入站 finalmask 端到端（装配注入 → 同端口 UDP socket
    /// WrapPacketConnServer → recv decode → dispatch → 回包 encode → 客户端
    /// wrap_packet_conn_client decode）。接线前 masked 腿：服务端把 mkcp-legacy
    /// 帧当 ss AEAD 解，decode 恒败 → 无回包（红 = timeout）；接线后双腿全通。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ss_inbound_udp_wears_finalmask() {
        use xray_common::net::address::Address;
        use xray_proxy_ss::{
            config::MemoryAccount as SsAccount,
            protocol::{decode_udp_packet, encode_udp_packet},
            validator::{MemoryUser, Validator},
        };
        use xray_transport::finalmask::{UdpIo, build_udpmask_manager_from_json};

        // bd p9gyj：ss 入站缺省 = TCP-only（Go `Server.Network()` 空列表兜底 `[TCP]`）
        // ⇒ 要 UDP relay 必须显式声明 network。
        let users_json =
            br#"{"users":[{"method":"aes-128-gcm","password":"ss-fm-pass"}],"network":"tcp,udp"}"#
                .to_vec();
        let stream_json = serde_json::json!({
            "network": "tcp",
            "finalmask": { "udp": [ { "type": "mkcp-legacy", "settings": {} } ] }
        });
        let account = SsAccount::from_proto(&xray_proto::xray::proxy::shadowsocks::Account {
            password: "ss-fm-pass".into(),
            cipher_type: SsCipherType::Aes128Gcm.as_i32(),
            iv_check: false,
        })
        .unwrap();

        for masked in [false, true] {
            // 每腿独立空闲端口（serve_ss 同端口绑 UDP relay，旧腿 detached task
            // 退出前不释放，复用端口会撞 bind）。TOCTOU 加固：占用时换端口重试。
            let ohm = Arc::new(SimpleOhm::new());
            ohm.set_default(Arc::new(MarkerUdpDispatch { marker: b"ss-udp-fm" })
                as Arc<dyn xray_app_dispatcher::DispatchHandler>);

            let (port, handle) = spawn_one_inbound_retrying(
                |port| BuiltInbound {
                    entry: xray_conf::BuiltEntry {
                        kind: "shadowsocks".into(),
                        data: users_json.clone(),
                    },
                    tag: "ss-udp-fm".into(),
                    ports: vec![port],
                    listen: Some("127.0.0.1".into()),
                    stream_settings_json: masked.then(|| stream_json.clone()),
                    sniffing_json: None,
                },
                ohm,
            )
            .await;
            // 不等 relay「就绪」：同端口 UDP socket 在装配期已绑定——`spawn_one_inbound`
            // 返回前，`build_shadowsocks_inbound` 的 `bind_ss_udp(..).await?` 已先于
            // `spawn_inbound_serve` 完成（bd zhjhv）⇒ 此刻发出的数据报由内核排队，等
            // relay 任务首次 recv。固定 sleep 只会把本腿窗口拉宽 200ms，正好被派发序在
            // 后、把进程级 UDP 会话上限写成 1 的 memory_budget 用例追上（bd cnv1n）。

            // 客户端：masked 腿按同配置 wrap（send encode / recv decode 对称）
            let raw = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let relay = std::net::SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                port,
            );
            let client_io: Box<dyn UdpIo> = if masked {
                build_udpmask_manager_from_json(stream_json.get("finalmask"))
                    .expect("udp manager")
                    .wrap_packet_conn_client(Box::new(raw))
                    .expect("client mask")
            } else {
                Box::new(raw)
            };

            let packet = encode_udp_packet(
                &account,
                &Address::IPv4(std::net::Ipv4Addr::LOCALHOST),
                53,
                b"ping",
            )
            .expect("encode udp packet");
            client_io.send_to(&packet, relay).await.expect("send to ss udp relay");

            // 整段限时：红形态 = 服务端解不开 mask → 无 dispatch 无回包 → 超时。
            let mut rbuf = vec![0u8; 2048];
            let recv = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                client_io.recv_from(&mut rbuf),
            )
            .await;
            let (n, _from) = recv
                .unwrap_or_else(|_| {
                    panic!(
                        "ss udp finalmask 链路超时（mask 未接线或服务端未解伪装），masked={masked}"
                    )
                })
                .expect("recv from ss udp relay");

            let validator = Validator::new();
            validator.add(MemoryUser::new("u@ss.fm", account.clone())).expect("add user");
            let (_header, data) = decode_udp_packet(&validator, &rbuf[..n]).expect("decode resp");
            assert_eq!(data, b"ss-udp-fm", "dispatch 回写必须原样到达（masked={masked}）");
            handle.abort();
        }
    }

    /// bd 05js：dokodemo UDP 入站 finalmask 端到端（装配注入 → UdpHub::listen
    /// WrapPacketConnServer，Go udp/hub.go:61-62 FinalMask.ListenPacket）。接线前
    /// masked 腿：hub recv 循环把 mkcp-legacy 帧当明文 payload 转发错乱 → 无回包
    /// （红 = timeout）；接线后双腿全通。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn dokodemo_inbound_udp_wears_finalmask() {
        use xray_transport::finalmask::{UdpIo, build_udpmask_manager_from_json};

        let stream_json = serde_json::json!({
            "network": "tcp",
            "finalmask": { "udp": [ { "type": "mkcp-legacy", "settings": {} } ] }
        });

        for masked in [false, true] {
            // TOCTOU 加固：占用时换端口重试。
            let ohm = Arc::new(SimpleOhm::new());
            ohm.set_default(Arc::new(MarkerUdpDispatch { marker: b"dokodemo-udp-fm" })
                as Arc<dyn xray_app_dispatcher::DispatchHandler>);

            let (port, handle) = spawn_one_inbound_retrying(
                |port| BuiltInbound {
                    entry: xray_conf::BuiltEntry {
                        kind: "dokodemo".into(),
                        // network:"udp" → 仅 UDP relay（dispatch dest 固定 8.8.8.8:53，
                        // marker handler 不打真实包）
                        data: br#"{"address":"8.8.8.8","port":53,"network":"udp"}"#.to_vec(),
                    },
                    tag: "dok-udp-fm".into(),
                    ports: vec![port],
                    listen: Some("127.0.0.1".into()),
                    stream_settings_json: masked.then(|| stream_json.clone()),
                    sniffing_json: None,
                },
                ohm,
            )
            .await;

            let raw = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let relay = std::net::SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                port,
            );
            let client_io: Box<dyn UdpIo> = if masked {
                build_udpmask_manager_from_json(stream_json.get("finalmask"))
                    .expect("udp manager")
                    .wrap_packet_conn_client(Box::new(raw))
                    .expect("client mask")
            } else {
                Box::new(raw)
            };

            client_io.send_to(b"query", relay).await.expect("send to dokodemo udp");

            let mut rbuf = vec![0u8; 2048];
            // 30s：Linux CI 高负载下 spawn 最重的 inbound 测试，10s 有调度饥饿误报。
            let recv = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                client_io.recv_from(&mut rbuf),
            )
            .await;
            // serve 任务可能在无 tracing subscriber 的测试环境里静默死亡（bind/
            // 装配失败只见 tracing::error）——裸 timeout 会把这种死亡伪装成链路
            // 超时。超时时先验尸再报错。
            let recv = match recv {
                Ok(r) => r,
                Err(_) if handle.is_finished() => panic!(
                    "dokodemo inbound serve task 提前退出（bind/装配失败，Linux CI 资源受限典型），masked={masked}"
                ),
                Err(_) => panic!(
                    "dokodemo udp finalmask 链路超时（mask 未接线或服务端未解伪装），masked={masked}"
                ),
            };
            let (n, _from) = recv.expect("recv from dokodemo udp");
            assert_eq!(
                &rbuf[..n],
                b"dokodemo-udp-fm",
                "dispatch 回写必须原样到达（masked={masked}）"
            );
            handle.abort();
        }
    }

    /// bd 99kd：REALITY inbound 配置 Debug 不得泄露 server_private_key。
    #[test]
    fn reality_inbound_config_debug_redacts_private_key() {
        let cfg = RealityInboundConfig {
            server_private_key: [0xAB; 32],
            server_names: vec!["example.com".to_string()],
            short_ids: vec![[1u8; 8]],
            max_diff: 0,
            fallback_dest: "example.com:443".to_string(),
            xver: 0,
            min_client_ver: Vec::new(),
            max_client_ver: Vec::new(),
            max_useless_records: xray_reality::MaxUselessRecordsSetting::Disabled,
            server_acceptor: xray_reality::ServerAcceptorSetting::Rustls,
            mldsa65_seed: None,
        };
        let s = format!("{cfg:?}");
        assert!(!s.contains("171"), "private key bytes leaked: {s}");
        assert!(s.contains("server_private_key: \"[REDACTED]\""), "must be redacted: {s}");
        assert!(s.contains("example.com:443"), "non-secret fields must stay readable: {s}");
    }

    /// bd wsiq 同类失效兜底：serve future panic → 该 future 持有的 listener 随
    /// drop 释放 → 端口不再 listen 而进程存活（原始 panic 行之外无结构化痕迹）。
    /// 监控包裹后：panic 被转成 error! 留痕，且外层句柄正常结束（不挂死）。
    #[tokio::test]
    async fn spawn_inbound_serve_survives_panicking_future() {
        let token = CancellationToken::new();
        let handle = spawn_inbound_serve(
            &test_plugin_ctx("panic-probe"),
            "panic-probe".to_string(),
            token,
            async {
                panic!("simulated panic inside inbound serve");
            },
        )
        .expect("unbounded test ctx admits serve task");
        let joined = tokio::time::timeout(std::time::Duration::from_secs(5), handle).await;
        assert!(joined.is_ok(), "serve 句柄不应挂死（panic 后必须收敛）");
    }

    /// bd ry67f：arm scope 准入拒发（闸已关 / 容量触限）必须 fail-visible 上抛，
    /// 不得返回一个「看似已 serving」的 JoinHandle（否则零监听却报 serving）。
    #[tokio::test]
    async fn inbound_serve_spawn_rejection_is_fail_visible_error() {
        let ctx = test_plugin_ctx("closed-probe");
        ctx.arm_scope().cancel();
        let err = spawn_inbound_serve(
            &ctx,
            "closed-probe".to_string(),
            CancellationToken::new(),
            std::future::pending(),
        )
        .expect_err("closed arm scope must reject serve spawn");
        let msg = err.to_string();
        assert!(msg.contains("serve task spawn rejected"), "错误须点名拒发面: {msg}");
        assert!(msg.contains("closed"), "错误须保留 typed 准入原因: {msg}");
    }

    /// bd lh4az E1：serve 死亡必须**可观测**（计数 + `(tag, 原因)` 快照），
    /// 而正常停机（token cancel）不计失败。
    #[tokio::test]
    async fn inbound_serve_death_is_observable() {
        // ① panic → 计数 +1，快照含 panic 原因。
        let before = inbound_serve_failures();
        let handle = spawn_inbound_serve(
            &test_plugin_ctx("death-probe"),
            "death-probe".to_string(),
            CancellationToken::new(),
            async { panic!("simulated panic inside inbound serve") },
        )
        .expect("unbounded test ctx admits serve task");
        tokio::time::timeout(std::time::Duration::from_secs(5), handle)
            .await
            .expect("panic 后句柄必须收敛")
            .expect("外层监视壳自身不得 panic");
        assert!(
            inbound_serve_failures() > before,
            "panic 必须进失败计数（改前只有一行日志，无法程序化判定）"
        );
        assert!(
            dead_inbound_serves().iter().any(|(t, r)| t == "death-probe" && r.contains("panicked")),
            "快照必须记录死亡 tag + 原因"
        );

        // ② serve 提前返回 Err（listener 死亡）→ 同样入账。
        let before_err = inbound_serve_failures();
        let handle = spawn_inbound_serve(
            &test_plugin_ctx("err-probe"),
            "err-probe".to_string(),
            CancellationToken::new(),
            async { Err(std::io::Error::other("listener died")) },
        )
        .expect("unbounded test ctx admits serve task");
        tokio::time::timeout(std::time::Duration::from_secs(5), handle)
            .await
            .expect("Err 终局后句柄必须收敛")
            .expect("外层监视壳自身不得 panic");
        assert!(inbound_serve_failures() > before_err, "serve Err 必须进失败计数");
        assert!(dead_inbound_serves().iter().any(|(t, _)| t == "err-probe"));

        // ③ 正常停机 ≠ 失败：token cancel 路径不入账。
        let token = CancellationToken::new();
        let handle = spawn_inbound_serve(
            &test_plugin_ctx("graceful-probe"),
            "graceful-probe".to_string(),
            token.clone(),
            std::future::pending(),
        )
        .expect("unbounded test ctx admits serve task");
        token.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(5), handle)
            .await
            .expect("停机后句柄必须收敛")
            .expect("外层监视壳自身不得 panic");
        // 计数是进程级量（其他并发测试也会加），故按 tag 判定本测试的入站未入账。
        assert!(
            !dead_inbound_serves().iter().any(|(t, _)| t == "graceful-probe"),
            "graceful shutdown 不得记入 serve 死亡台账"
        );
    }

    /// W4 面 6 验收（方案 §6 G6 的 xray-core 半）：连接级 scope 的两条消费契约。
    /// ①`spawn_ss_pump` 同款 Arc 锚——泵任务持 scope 克隆，宿主函数返回（局部
    /// `Arc` 释放）后任务不得被提前 close 掉；②一个连接 scope 关闭不杀 sibling。
    #[tokio::test]
    async fn conn_scope_anchor_survives_host_return_and_spares_siblings() {
        let arm = test_plugin_ctx("w4-conn-scope");
        // ①锚语义：scope 局部句柄 drop 后任务仍在跑。
        let scope = std::sync::Arc::new(arm.conn_scope());
        let anchor = std::sync::Arc::clone(&scope);
        let anchored = scope
            .spawn(async move {
                let _anchor = anchor;
                std::future::pending::<()>().await;
            })
            .expect("连接 scope 可 spawn");
        drop(scope);
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        assert!(!anchored.is_finished(), "宿主返回后泵任务不得被提前 close");

        // ②sibling 隔离：关掉 A 的连接 scope，B 的任务不受影响。
        let conn_a = arm.conn_scope();
        let conn_b = arm.conn_scope();
        let a = conn_a.spawn(std::future::pending::<()>()).expect("连接 scope 可 spawn");
        let b = conn_b.spawn(std::future::pending::<()>()).expect("连接 scope 可 spawn");
        conn_a.cancel();
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        assert!(a.is_finished(), "本连接结束 → 本连接任务结束");
        assert!(!b.is_finished(), "sibling 连接任务不得被连坐");
        conn_b.cancel();
    }

    // ── xiuvr-3a 阶段 2：影子注册表双跑对照（零行为改变；阶段 4 删影子）──

    fn xiuvr3a_runtime() -> InboundRuntime {
        InboundRuntime::new(
            Arc::new(SimpleOhm::new()),
            None,
            CancellationToken::new(),
            Arc::new(xray_frame::ArmScopeRegistry::new()),
        )
    }

    fn xiuvr3a_inbound(kind: &str, tag: &str, settings: serde_json::Value) -> BuiltInbound {
        BuiltInbound {
            entry: xray_conf::BuiltEntry {
                kind: kind.to_string(),
                data: serde_json::to_vec(&settings).expect("settings serialize"),
            },
            tag: tag.to_string(),
            ports: vec![0],
            listen: Some("127.0.0.1".to_string()),
            stream_settings_json: None,
            sniffing_json: None,
        }
    }

    /// bd zmpxy：dokodemo UDP 会话准入门的容量语义——表满时**新 peer 被拒**、
    /// **既有 peer 仍放行**（不被连坐），且槽位被空闲 TTL 清掉后立刻可再准入
    /// （"计数归还"）。
    #[test]
    fn dokodemo_udp_admission_respects_cap_and_returns_slot() {
        // 未满：新 peer 放行。
        assert!(dokodemo_udp_admits(0, true));
        assert!(dokodemo_udp_admits(DOKODEMO_UDP_MAX_SESSIONS - 1, true));
        // 恰好满：新 peer 被拒，既有 peer 仍放行。
        assert!(!dokodemo_udp_admits(DOKODEMO_UDP_MAX_SESSIONS, true));
        assert!(dokodemo_udp_admits(DOKODEMO_UDP_MAX_SESSIONS, false));
        // 伪造源地址洪泛（远超上限）：仍然只拒新 peer。
        assert!(!dokodemo_udp_admits(DOKODEMO_UDP_MAX_SESSIONS * 8, true));
        // 计数归还：清扫掉一个会话后（len → cap-1）新 peer 立刻可准入。
        assert!(dokodemo_udp_admits(DOKODEMO_UDP_MAX_SESSIONS - 1, true));
        // 每 peer 队列深度确实压到 16（票据「缓冲按需」面）。
        assert_eq!(DOKODEMO_UDP_PEER_QUEUE, 16);
    }

    /// C1（audit 2026-11-15）：SS UDP 会话表容量门——伪造源地址洪泛不建新会话
    /// （包被丢），既有合法会话不受影响，表规模恒 ≤ 上限。
    ///
    /// 真跑 4096 个 relay 任务代价过大，这里按主循环的准入序列复刻（同 dokodemo
    /// 容量门的既有做法）：先占一个合法槽，再灌 2×上限 个伪造地址。
    #[test]
    fn ss_udp_session_table_respects_cap() {
        let mut table: std::collections::HashSet<std::net::SocketAddr> = Default::default();
        let mut dropped = 0usize;
        let admit = |addr: std::net::SocketAddr,
                     table: &mut std::collections::HashSet<std::net::SocketAddr>,
                     dropped: &mut usize| {
            if ss_udp_admits(table.len(), !table.contains(&addr)) {
                table.insert(addr);
                true
            } else {
                *dropped += 1;
                false
            }
        };

        // 合法会话（先到）必被准入。
        let legit: std::net::SocketAddr = "127.0.0.1:50000".parse().unwrap();
        assert!(admit(legit, &mut table, &mut dropped));

        // 伪造源地址洪泛 2×上限：表恒 ≤ 上限，多余包被丢。
        for i in 0..(SS_UDP_MAX_SESSIONS * 2) {
            let forged = std::net::SocketAddr::from((
                [198, 51, 100, (i % 254) as u8],
                20_000 + (i % 40_000) as u16,
            ));
            admit(forged, &mut table, &mut dropped);
        }
        assert_eq!(table.len(), SS_UDP_MAX_SESSIONS, "会话数不得超门");
        assert!(dropped > 0, "超限包必须被丢");

        // 既有合法会话不受影响（仍在表内，再来包仍准入且不新建会话）。
        assert!(table.contains(&legit));
        assert!(ss_udp_admits(table.len(), !table.contains(&legit)));
        assert!(admit(legit, &mut table, &mut dropped));
        assert_eq!(table.len(), SS_UDP_MAX_SESSIONS);
    }

    /// bd ym0z8：同 tag **并发** `start_inbound` —— 20 个并发只有一个成功，其余
    /// 全是 `AlreadyExists`，且不留孤儿 slot（`list()` 恰好 1 条）。
    ///
    /// 旧实现 `contains()` 与 `insert` 分属两把锁且 udf `insert` 对重复键静默覆盖：
    /// 赢家 slot 被后到者覆盖、失败分支再把赢家 slot 摘掉 → 孤儿监听 + 后续
    /// RemoveInbound 找不到 tag（API 假成功）。
    #[tokio::test]
    async fn start_inbound_same_tag_concurrent_only_one_wins() {
        let rt = Arc::new(xiuvr3a_runtime());
        let tag = "t-concurrent";
        // 20 个并发：都拿同一份配置（blackhole 会真的 bind 一个 listener）。
        let mut tasks = Vec::new();
        for _ in 0..20 {
            let rt = Arc::clone(&rt);
            let ib = xiuvr3a_inbound("blackhole", tag, serde_json::json!({}));
            tasks.push(tokio::spawn(async move { rt.start_inbound(&ib).await }));
        }
        let mut ok = 0usize;
        let mut already = 0usize;
        let mut other = Vec::new();
        for t in tasks {
            match t.await.expect("join") {
                Ok(_) => ok += 1,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => already += 1,
                Err(e) => other.push(e.to_string()),
            }
        }
        assert_eq!(ok, 1, "同 tag 并发只能有一个成功（实际 ok={ok}，already={already}）");
        assert_eq!(already, 19, "输家必须统一 AlreadyExists（other={other:?}）");
        assert!(other.is_empty(), "不应出现其它错误类型：{other:?}");

        // 无孤儿：注册表恰好 1 条，且能被正常摘除（旧实现此处会是 HandlerNotFound）。
        let listed: Vec<String> = rt.list().into_iter().map(|(t, _)| t).collect();
        assert_eq!(listed, vec![tag.to_string()], "slot 不得重复登记/丢失");
        rt.remove_inbound(tag).await.expect("winner slot must be removable");
        assert!(rt.list().is_empty(), "摘除后注册表必须清空（无孤儿 slot）");
    }

    /// GH #363：**入站移除后 arm scope 登记表条目不得永久滞留**。
    ///
    /// 端到端：起一个真实入站（blackhole ⇒ 真 bind 一个 listener）⇒ 登记表
    /// 登记 1 条 ⇒ `RemoveInbound` ⇒ arm scope 关停（监督壳排空）⇒ 条目摘除 ⇒
    /// `registered()` 回落。
    ///
    /// 旧行为：条目只在 `Instance::close` 的 `cancel_all_reverse` 才出清 ⇒ 反复
    /// Add/Remove 的入站条目在实例存活期内**无界增长**。
    #[tokio::test]
    async fn remove_inbound_releases_arm_scope_registration() {
        let rt = Arc::new(xiuvr3a_runtime());
        let tag = "t-registry-release";

        let mut handles = rt
            .start_inbound(&xiuvr3a_inbound("blackhole", tag, serde_json::json!({})))
            .await
            .expect("inbound must start");
        assert_eq!(handles.len(), 1, "blackhole 单端口必须起 1 个 listener");
        // 起入站 ⇒ 登记表有 1 条（arm scope 登记面）。
        assert!(
            rt.arm_scopes().registered() >= 1,
            "起入站后 arm scope 必须登记在宿主关停编排表里（实际 {}）",
            rt.arm_scopes().registered()
        );

        rt.remove_inbound(tag).await.expect("slot must be removable");
        // 监督壳排空 ⇒ arm scope 关停 ⇒ 条目摘除（异步：等排空完成）。
        let mut released = false;
        for _ in 0..250 {
            if rt.arm_scopes().registered() == 0 {
                released = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(released, "入站移除后 arm scope 条目必须摘除（不得永久滞留）");
        handles.clear();
    }

    /// GH #369 Go parity：`InboundRuntime::remove_inbound` 返回前必须已关 listener
    /// （本代 serve 监视壳全部结束 = listener 已 drop + arm scope 已排空）。
    ///
    /// 断言全部**同步立即成立**（无 sleep/重试）：改前去等待的旧行为在这里必红——
    /// 当前线程 runtime 上 remove 返回时 serve 壳还没被调度，端口仍被占。
    #[tokio::test]
    async fn remove_inbound_closes_listener_before_returning_and_allows_immediate_rebind() {
        let rt = xiuvr3a_runtime();
        let tag = "t-close-before-return";
        let mut started = None;
        for _ in 0..5 {
            let port = xray_common::testing::pick_free_ports(1).await[0];
            let mut ib = xiuvr3a_inbound("blackhole", tag, serde_json::json!({}));
            ib.ports = vec![port];
            match rt.start_inbound(&ib).await {
                Ok(handles) => {
                    started = Some((port, handles));
                    break;
                },
                Err(e) if xray_common::testing::is_addr_in_use_err(&e) => continue,
                Err(e) => panic!("blackhole inbound start failed: {e}"),
            }
        }
        let (port, handles) = started.expect("inbound could not bind a free port");
        assert!(rt.arm_scopes().registered() >= 1, "入站必须登记 arm scope");

        rt.remove_inbound(tag).await.expect("remove must succeed");

        // ① 旧 listener 已关闭：同地址**同步立即**重绑成功（无 retry/sleep）。
        let rebound = std::net::TcpListener::bind(("127.0.0.1", port))
            .expect("old listener must be closed before RemoveInbound returns");
        drop(rebound);
        // ② arm scope 已排空并摘除登记（不轮询等回落）。
        assert_eq!(
            rt.arm_scopes().registered(),
            0,
            "RemoveInbound 返回时 arm scope 必须已完成关停排空"
        );
        // ③ 同 tag 同端口立即重加成功（Go 替换监听流程无需等待/重试）。
        let readded = rt
            .start_inbound(&{
                let mut ib = xiuvr3a_inbound("blackhole", tag, serde_json::json!({}));
                ib.ports = vec![port];
                ib
            })
            .await
            .expect("re-add on the same address/tag immediately after remove must succeed");
        assert!(rt.contains(tag), "replacement inbound must be registered");
        assert_eq!(readded.len(), 1, "replacement must listen on the same port");
        rt.remove_inbound(tag).await.expect("cleanup remove must succeed");
        drop(handles);
        drop(readded);
    }

    /// GH #369：serve 监视壳结束前必须等 arm 托管任务排空（对齐 Go 同步
    /// `handler.Close()`）：join 句柄返回时 listener 已 drop、在途任务已收净。
    #[tokio::test]
    async fn inbound_serve_stop_drains_in_flight_arm_tasks_and_releases_listener() {
        let ctx = test_plugin_ctx("stop-drain-probe");
        let token = CancellationToken::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind probe listener");
        let addr = listener.local_addr().expect("probe addr");
        // 模拟在途连接任务（pending 只能靠停机 abort 收口）。
        let _in_flight = ctx.spawn(std::future::pending::<()>()).expect("arm admits task");
        let handle =
            spawn_inbound_serve(&ctx, "stop-drain-probe".to_string(), token.clone(), async move {
                let _listener = listener;
                std::future::pending::<std::io::Result<()>>().await
            })
            .expect("serve spawn admitted");
        assert_eq!(ctx.arm_scope().in_flight(), 2, "serve + 在途任务都记账");

        token.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(5), handle)
            .await
            .expect("stop shell must complete within drain budget")
            .expect("stop shell must not panic");
        assert_eq!(ctx.arm_scope().in_flight(), 0, "返回时 arm 在途任务必须已排空");
        std::net::TcpListener::bind(addr)
            .expect("serve future 持有的 listener 必须在监视壳结束前 drop");
    }

    /// 生命周期全操作回归（xiuvr-3a 切 BoundedRegistry 后）：登记/查询/摘除/
    /// 回滚的派生不变量（start Ok ⇒ contains=true；Err ⇒ contains=false）。
    #[tokio::test]
    async fn xiuvr3a_registry_behaviour_lifecycle() {
        let rt = xiuvr3a_runtime();

        // 空表：三查询全对照（contains/list/user_manager）
        assert!(!rt.contains("nope"));
        assert!(rt.list().is_empty());
        assert!(matches!(rt.user_manager("nope"), Err(ProxymanError::HandlerNotFound(_))));

        // 未支持 kind：**拒启**（bd vdl95；旧行为 warn skip + 槽位留存 → 端口
        // 无监听而管理员无感）。派生一致性：Err ⇒ contains 必 false（回滚）。
        let err = rt
            .start_inbound(&xiuvr3a_inbound("no-such-proto", "t-unsup", serde_json::json!({})))
            .await
            .expect_err("unknown inbound protocol must fail, not warn-skip");
        assert!(
            err.to_string().contains("unknown inbound protocol"),
            "error should name the protocol gate: {err}"
        );
        assert!(!rt.contains("t-unsup"), "failed start must roll back the slot");

        // 摘除 miss 路径对照（HandlerNotFound）
        assert!(matches!(
            rt.remove_inbound("t-unsup").await,
            Err(ProxymanError::HandlerNotFound(_))
        ));

        // 畸形 settings（非法 JSON）经 loopback builder：parse_loopback_config
        // `?` 上抛 → start_inbound Err → 回滚 ⇒ contains 必 false。
        let bad = BuiltInbound {
            entry: xray_conf::BuiltEntry {
                kind: "loopback".to_string(),
                data: b"not json".to_vec(),
            },
            tag: "t-bad".to_string(),
            ports: vec![0],
            listen: Some("127.0.0.1".to_string()),
            stream_settings_json: None,
            sniffing_json: None,
        };
        assert!(rt.start_inbound(&bad).await.is_err(), "malformed settings must fail");
        assert!(!rt.contains("t-bad"), "failed spawn must roll back the slot");
    }

    /// xiuvr-3a：切 BoundedRegistry 后注册表行为回归——全部 19 键 × 3 配置变体
    /// （最小 / 带 streamSettings / 畸形）。
    ///
    /// 独立硬编码期望（防"两路一起错"）：
    /// - 畸形（data = 非法 JSON）逐键硬锚：blackhole 的 response 解析吞错取 默认（Go 兼容语义）→ Ok
    ///   登记；其余 18 键 builder parse `?` 上抛 → Err 回滚。
    /// - 派生不变量（与成败无关恒成立）：start Ok ⇒ contains=true 且可摘除； Err ⇒ contains=false。
    /// - D1 落地回归：list() 恒 tag 升序（BTreeMap 确定序）。
    #[tokio::test]
    async fn xiuvr3a_registry_behaviour_matrix_19kinds_x3variants() {
        /// 阶段 1 权威全集（arm_builders INBOUND_CTORS 19 键；tun 自 bd 7y07s 起
        /// 同样经表分派，条目 `needs_listen_addr=false` 决定入口不做 port/addr 解析）。
        const KINDS: [&str; 19] = [
            "socks",
            "mixed",
            "vless",
            "trojan",
            "vmess",
            "http",
            "dokodemo",
            "shadowsocks",
            "hysteria",
            "hysteria2",
            "anytls",
            "tuic",
            "naive",
            "wireguard",
            "dns",
            "loopback",
            "blackhole",
            "freedom",
            "tun",
        ];
        let rt = xiuvr3a_runtime();

        fn minimal_settings(kind: &str) -> serde_json::Value {
            match kind {
                "dokodemo" => serde_json::json!({"address": "1.2.3.4", "port": 80}),
                "loopback" => serde_json::json!({"inboundTag": "in-main"}),
                _ => serde_json::json!({}),
            }
        }

        /// 启动后按派生不变量断言登记状态，Ok 路径清理。
        async fn assert_start_then_clean(
            rt: &InboundRuntime,
            kind: &str,
            tag: &str,
            ib: &BuiltInbound,
        ) {
            let res = rt.start_inbound(ib).await;
            match res {
                Ok(_) => {
                    assert!(rt.contains(tag), "{kind}: Ok ⇒ slot registered");
                    if let Err(e) = rt.remove_inbound(tag).await {
                        panic!("{kind}: registered tag must remove, got {e}");
                    }
                },
                Err(_) => {
                    assert!(!rt.contains(tag), "{kind}: Err ⇒ slot rolled back");
                },
            }
            assert!(!rt.contains(tag), "{kind}: table must be empty after cleanup");
        }

        // 变体 1：最小配置（成败混合，派生不变量逐键成立）。
        for kind in KINDS {
            let tag = format!("t-min-{kind}");
            let ib = xiuvr3a_inbound(kind, &tag, minimal_settings(kind));
            assert_start_then_clean(&rt, kind, &tag, &ib).await;
        }
        assert!(rt.list().is_empty(), "variant 1 leaves no residue");

        // 变体 2：最小 + streamSettings（registry 语义与协议解析同构对照）。
        for kind in KINDS {
            let tag = format!("t-stream-{kind}");
            let mut ib = xiuvr3a_inbound(kind, &tag, minimal_settings(kind));
            ib.stream_settings_json = Some(serde_json::json!({"network": "tcp"}));
            assert_start_then_clean(&rt, kind, &tag, &ib).await;
        }
        assert!(rt.list().is_empty(), "variant 2 leaves no residue");

        // 变体 3：畸形（非法 JSON）——逐键期望一致：解析期即报错。
        for kind in KINDS {
            let tag = format!("t-bad-{kind}");
            let mut ib = xiuvr3a_inbound(kind, &tag, serde_json::json!({}));
            ib.entry.data = b"not json".to_vec();
            let res = rt.start_inbound(&ib).await;
            // bd 16uis（S2）：blackhole 此前用 `unwrap_or_default()` 静默吞坏 JSON
            // （旧断言「blackhole swallows parse errors (Go-compat default)」），
            // 现在与其余协议一致 —— 非法 JSON 一律解析期报错并回滚槽位。
            assert!(res.is_err(), "{kind}: illegal JSON must err at parse");
            assert!(!rt.contains(&tag), "{kind}: Err ⇒ slot rolled back");
        }
        assert!(rt.list().is_empty(), "variant 3 leaves no residue");

        // D1 落地回归——list() 恒 tag 升序（插 zz 再插 aa，输出 aa,zz）。
        let _ = rt
            .start_inbound(&xiuvr3a_inbound("blackhole", "zz-order", serde_json::json!({})))
            .await
            .expect("blackhole minimal registers");
        let _ = rt
            .start_inbound(&xiuvr3a_inbound("blackhole", "aa-order", serde_json::json!({})))
            .await
            .expect("blackhole minimal registers");
        let tags: Vec<String> = rt.list().into_iter().map(|(tag, _)| tag).collect();
        assert_eq!(tags, vec!["aa-order", "zz-order"], "list() must be tag-ascending (D1)");
        rt.remove_inbound("aa-order").await.expect("cleanup");
        rt.remove_inbound("zz-order").await.expect("cleanup");
        assert!(rt.list().is_empty());
    }

    // ── GH #589：naive 入站 users 配置严格校验（生产入站路径）──

    /// 自签证书（naive 入站 TLS 必配）→ `(streamSettings, 客户端证书 pin)`。
    fn gh589_naive_tls() -> (serde_json::Value, String) {
        let (cert_pem, key_pem) =
            xray_tls::certificate::generate_self_signed_cert(&["localhost"]).unwrap();
        let entry = serde_json::json!({ "certificate": cert_pem, "key": key_pem });
        let (certs, _) = xray_tls::certificate::entry_certs_and_key(&entry).unwrap();
        let pin = xray_tls::pin::generate_cert_hash_hex(certs[0].as_ref());
        let stream = serde_json::json!({
            "network": "tcp",
            "security": "tls",
            "tlsSettings": { "certificates": [{ "certificate": cert_pem, "key": key_pem }] }
        });
        (stream, pin)
    }

    fn gh589_naive_inbound(
        tag: &str,
        port: u16,
        users: serde_json::Value,
        stream: serde_json::Value,
    ) -> BuiltInbound {
        let mut ib = xiuvr3a_inbound("naive", tag, serde_json::json!({ "users": users }));
        ib.ports = vec![port];
        ib.stream_settings_json = Some(stream);
        ib
    }

    /// 带 freedom 默认出站的运行时（naive 入站要求默认 handler）：让启动失败只可能
    /// 来自 users 配置本身，而不是「缺默认出站」。
    fn gh589_runtime() -> InboundRuntime {
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(Arc::new(xray_app_dispatcher::default::DialBridge::new(
            "freedom",
            xray_proxy_freedom::make_freedom_dial_fn(),
        )) as Arc<dyn xray_app_dispatcher::DispatchHandler>);
        InboundRuntime::new(
            Arc::clone(&ohm),
            None,
            CancellationToken::new(),
            Arc::new(xray_frame::ArmScopeRegistry::new()),
        )
    }

    /// [`parse_naive_inbound_settings`]：多用户合法；畸形/重名拒启，错误点名条目与
    /// 字段且不含口令（校验本体在 xray-transport-naive，这里锁生产入口的透传）。
    #[test]
    fn naive_inbound_settings_strict_users_validation_passes_through() {
        let (stream, _pin) = gh589_naive_tls();
        let parse = |users: serde_json::Value| {
            parse_naive_inbound_settings(
                serde_json::to_vec(&serde_json::json!({ "users": users })).unwrap().as_slice(),
                Some(&stream),
            )
            .map(|_| ())
        };
        assert!(
            parse(serde_json::json!([
                { "name": "alice", "pass": "pw-a" },
                { "name": "bob", "pass": "pw-b" }
            ]))
            .is_ok(),
            "多用户配置必须通过生产入口解析"
        );
        for (users, expected) in [
            (serde_json::json!([{ "name": "alice", "pass": "s3cret" }, null]), "users[1]"),
            (
                serde_json::json!([
                    { "name": "alice", "pass": "s3cret" },
                    { "name": "alice", "pass": "pw-b" }
                ]),
                "users[1].name",
            ),
            (serde_json::json!(["s3cret"]), "users[0]"),
        ] {
            let err = parse(users.clone()).expect_err("malformed users must fail");
            let msg = err.to_string();
            assert!(msg.contains(expected), "{users}: error must name {expected:?}, got: {msg}");
            assert!(
                !msg.contains("s3cret") && !msg.contains("alice"),
                "error must not carry credential values: {msg}"
            );
        }
    }

    /// GH #589（端到端，生产入站路径）：users 配置写错 ⇒ `start_inbound` 返回 Err，
    /// 监听未发布、slot 回滚；错误点名条目与字段且不含口令。
    #[tokio::test]
    async fn naive_inbound_bad_users_config_fails_startup_without_listener() {
        let (stream, _pin) = gh589_naive_tls();
        let rt = gh589_runtime();
        let over_limit: Vec<serde_json::Value> = (0..65)
            .map(|i| serde_json::json!({ "name": format!("user-{i}"), "pass": "s3cret" }))
            .collect();
        let cases = [
            (
                "malformed",
                serde_json::json!([{ "name": "alice", "pass": "s3cret" }, null]),
                "users[1]",
            ),
            (
                "duplicate",
                serde_json::json!([
                    { "name": "alice", "pass": "pw-a" },
                    { "name": "alice", "pass": "s3cret" }
                ]),
                "users[1].name",
            ),
            ("over-limit", serde_json::json!(over_limit), "limit of 64"),
        ];
        for (label, users, expected) in cases {
            let tag = format!("t-naive-users-{label}");
            // 监听未发布 = 配置端口连不上。探针端口被并行测试/其他进程抢占（TOCTOU）
            // 时换端口重验，连续占用才判失败。
            let mut unpublished = false;
            for _ in 0..5 {
                let port = xray_common::testing::pick_free_ports(1).await[0];
                let err = rt
                    .start_inbound(&gh589_naive_inbound(&tag, port, users.clone(), stream.clone()))
                    .await
                    .expect_err("bad users config must fail startup");
                let msg = err.to_string();
                assert!(
                    msg.contains(expected),
                    "{label}: error must name {expected:?}, got: {msg}"
                );
                assert!(
                    !msg.contains("s3cret") && !msg.contains("alice") && !msg.contains("user-0"),
                    "{label}: error must not carry credential values: {msg}"
                );
                assert!(!rt.contains(&tag), "{label}: failed start must roll back the slot");
                if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_err() {
                    unpublished = true;
                    break;
                }
            }
            assert!(unpublished, "{label}: a listener answered on the configured port");
        }
    }

    /// GH #589（端到端，生产入站路径）：合法多用户配置下，以 `users[1]` 身份做真实
    /// CONNECT（`Proxy-Authorization: Basic`）→ 握手成功并经 freedom 出站转发到
    /// echo server；错口令仍 407。
    #[tokio::test]
    async fn naive_inbound_second_user_connects_and_relays() {
        let (stream, pin) = gh589_naive_tls();
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = echo.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    },
                }
            }
        });

        let rt = gh589_runtime();
        let tag = "t-naive-users-multi";
        let users = serde_json::json!([
            { "name": "alice", "pass": "pw-a" },
            { "name": "bob", "pass": "pw-b" }
        ]);
        // TOCTOU 加固：探针端口被抢占（10048 / EADDRINUSE）时换端口重试。
        let mut started = None;
        for _ in 0..5 {
            let port = xray_common::testing::pick_free_ports(1).await[0];
            match rt
                .start_inbound(&gh589_naive_inbound(tag, port, users.clone(), stream.clone()))
                .await
            {
                Ok(serve) => {
                    started = Some((port, serve));
                    break;
                },
                Err(e) if xray_common::testing::is_addr_in_use_err(&e) => continue,
                Err(e) => panic!("naive inbound must start: {e}"),
            }
        }
        let (port, _serve) = started
            .expect("naive inbound did not start: EADDRINUSE persisted across 5 port retries");
        assert!(rt.contains(tag), "多用户配置必须启动成功并登记 slot");
        let client = |username: &str, password: &str| {
            xray_transport_naive::NaiveConfig::from_json(&serde_json::json!({
                "server": "127.0.0.1",
                "port": port,
                "sni": "localhost",
                "username": username,
                "password": password,
                "fingerprint": "chrome",
                "pinnedPeerCertSha256": pin.clone(),
            }))
            .unwrap()
        };

        // 错口令仍 407（不因多用户集合而放宽）。
        let err = xray_transport_naive::dial_naive(
            &client("bob", "wrong"),
            "127.0.0.1",
            echo_port,
            &xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .map(|_| ())
        .expect_err("wrong password must be rejected");
        assert!(err.contains("407"), "expected 407 rejection, got: {err}");

        // users[1] 真实 CONNECT + 转发往返（freedom 出站 → echo server）。
        let payload = b"gh589: relayed as users[1]";
        let roundtrip = async {
            let mut conn = xray_transport_naive::dial_naive(
                &client("bob", "pw-b"),
                "127.0.0.1",
                echo_port,
                &xray_transport::sockopt::SocketOptions::default(),
            )
            .await
            .expect("users[1] must authenticate");
            conn.write_all(payload).await.unwrap();
            let mut echoed = vec![0u8; payload.len()];
            conn.read_exact(&mut echoed).await.unwrap();
            echoed
        };
        let echoed = tokio::time::timeout(std::time::Duration::from_secs(20), roundtrip)
            .await
            .expect("users[1] CONNECT roundtrip timed out");
        assert_eq!(
            echoed, payload,
            "must be relayed byte-for-byte via the production dispatch path"
        );

        rt.remove_inbound(tag).await.expect("cleanup");
    }
}

/// bd 9c8k6 ④：`register_user_manager` 不得复活已删 tag。
///
/// 旧实现是 remove+insert（把 slot 摘掉再插回）：与 `RemoveInbound` 交错时会把
/// **已删**的 tag 重新插回注册表 ⇒ 入站"复活"（listener 已停，槽位却回到表内：
/// `ListInbounds` 仍列得出、`RemoveInbound` 再删一次报 HandlerNotFound）。
///
/// 修后就地 `get_mut` 写 `users`（查与写同一把写锁内）：tag 已被摘除 ⇒ 登记
/// 被丢弃；tag 还在 ⇒ 用户管理器就地挂上。
#[cfg(test)]
mod user_manager_resurrection {
    use std::sync::Arc;

    use super::*;

    /// 最小 `ApiUserManager` 替身（只用于登记路径，不参与业务断言）。
    struct StubUserManager;

    impl ApiUserManager for StubUserManager {
        fn add_user(&self, _user: &ProtoUser) -> Result<(), ProxymanError> {
            Ok(())
        }

        fn remove_user(&self, _email: &str) -> Result<(), ProxymanError> {
            Ok(())
        }

        fn get_user(&self, _email: &str) -> Option<ProtoUser> {
            None
        }

        fn list_users(&self) -> Vec<ProtoUser> {
            Vec::new()
        }
    }

    fn runtime() -> InboundRuntime {
        InboundRuntime::new(
            Arc::new(SimpleOhm::new()),
            None,
            CancellationToken::new(),
            Arc::new(xray_frame::ArmScopeRegistry::new()),
        )
    }

    /// 最小可登记的 inbound（blackhole + 端口 0）。
    fn inbound(tag: &str) -> BuiltInbound {
        BuiltInbound {
            entry: xray_conf::BuiltEntry { kind: "blackhole".into(), data: b"{}".to_vec() },
            tag: tag.to_string(),
            ports: vec![0],
            listen: Some("127.0.0.1".to_string()),
            stream_settings_json: None,
            sniffing_json: None,
        }
    }

    /// GH #367 Go parity：多个无 tag 入站并存（Go `ihm.AddHandler` 对 tag==""
    /// 只 append 列表、不查重登记）。修前第二枚必 `AlreadyExists`。
    #[tokio::test]
    async fn start_inbound_allows_multiple_untagged_handlers() {
        let rt = runtime();
        rt.start_inbound(&inbound("")).await.expect("first untagged inbound starts");
        rt.start_inbound(&inbound("")).await.expect("second untagged inbound must coexist");
        assert!(!rt.contains(""), "无 tag 不应占用 tag 注册表槽位（Go 语义）");
        let listed = rt.list();
        assert_eq!(listed.len(), 2, "ListInbounds 必须列出全部 untagged 入站（空 tag）");
        assert!(
            listed.iter().all(|(tag, _)| tag.is_empty()),
            "untagged 条目标签必须为空：{listed:?}"
        );
        assert!(
            matches!(rt.remove_inbound("").await, Err(ProxymanError::HandlerNotFound(_))),
            "空 tag 无身份可寻址，RemoveInbound 必须失败"
        );
    }

    /// GH #367/#363 生产形态（带 dispatcher）：多个 untagged 入站各自占独立的
    /// arm 登记（内部代际键，不随空 tag 互相 upsert 取消），且全部出现在列表里；
    /// 关闭后登记表回落基线。
    #[tokio::test]
    async fn multiple_untagged_inbounds_with_dispatcher_keep_distinct_arm_scopes_and_are_listed() {
        let ohm = Arc::new(SimpleOhm::new());
        let mut d = xray_app_dispatcher::default::DefaultDispatcher::new();
        d.ohm = Some(Arc::clone(&ohm) as Arc<dyn xray_app_dispatcher::OutboundHandlerManager>);
        let shutdown = CancellationToken::new();
        let rt = Arc::new(InboundRuntime::new(
            Arc::clone(&ohm),
            Some(Arc::new(d)),
            shutdown.clone(),
            Arc::new(xray_frame::ArmScopeRegistry::new()),
        ));
        let handles_a = rt.start_inbound(&inbound("")).await.expect("first untagged starts");
        let handles_b = rt.start_inbound(&inbound("")).await.expect("second untagged starts");
        let listed = rt.list();
        assert_eq!(listed.len(), 2, "both untagged inbounds must be listed: {listed:?}");
        assert!(
            listed.iter().all(|(tag, url)| tag.is_empty() && url == "xray.proxy.blackhole.Config"),
            "listed entries must be untagged blackhole inbounds: {listed:?}"
        );
        assert_eq!(
            rt.arm_scopes().registered(),
            4,
            "two untagged inbounds keep distinct inbound + mux arm registrations"
        );
        assert!(
            matches!(rt.remove_inbound("").await, Err(ProxymanError::HandlerNotFound(_))),
            "empty tag is not addressable"
        );
        shutdown.cancel();
        for handle in handles_a.into_iter().chain(handles_b) {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(5), handle).await;
        }
        // Instance::close 的收尾面：cancel_all_reverse 释放仍在册的 mux carrier arm。
        rt.arm_scopes().cancel_all_reverse();
        assert_eq!(
            rt.arm_scopes().registered(),
            0,
            "shutdown/cancel_all_reverse must clear all untagged inbound arm registrations"
        );
    }

    /// GH #363：重复不同 tag 的 Add/Remove 后 ArmScopeRegistry 回到基线（生产形态
    /// 含每入站 mux carrier 登记），条目不随 unique tag 数增长。
    #[tokio::test]
    async fn repeated_unique_tag_add_remove_returns_arm_registry_to_baseline() {
        let ohm = Arc::new(SimpleOhm::new());
        let mut d = xray_app_dispatcher::default::DefaultDispatcher::new();
        d.ohm = Some(Arc::clone(&ohm) as Arc<dyn xray_app_dispatcher::OutboundHandlerManager>);
        let rt = Arc::new(InboundRuntime::new(
            Arc::clone(&ohm),
            Some(Arc::new(d)),
            CancellationToken::new(),
            Arc::new(xray_frame::ArmScopeRegistry::new()),
        ));
        let baseline = rt.arm_scopes().registered();
        for i in 0..4 {
            let tag = format!("t-unique-{i}");
            let handles = rt.start_inbound(&inbound(&tag)).await.expect("start inbound");
            assert!(
                rt.arm_scopes().registered() >= baseline + 2,
                "inbound + mux arm registrations expected while {tag} live"
            );
            rt.remove_inbound(&tag).await.expect("remove inbound");
            assert_eq!(
                rt.arm_scopes().registered(),
                baseline,
                "arm registry must return to baseline after removing {tag}"
            );
            drop(handles);
        }
    }

    /// 确定性用例：**先删后登记** ⇒ 已删 tag 不得复活。
    ///
    /// 旧实现（remove+insert）在此必红：登记把已摘掉的 slot 插回注册表。
    #[tokio::test]
    async fn register_user_manager_after_remove_does_not_resurrect_tag() {
        let rt = runtime();
        let tag = "t-resurrect";
        rt.start_inbound(&inbound(tag)).await.expect("blackhole inbound registers");
        assert!(rt.contains(tag));

        rt.remove_inbound(tag).await.expect("remove must succeed");
        assert!(!rt.contains(tag), "删除后表内不应再有该 tag");

        // 删除之后到达的用户管理器登记（协议侧 accept 循环里的晚到登记）。
        rt.register_user_manager(tag, Arc::new(StubUserManager));

        assert!(!rt.contains(tag), "已删 tag 不得被登记复活");
        assert!(rt.list().is_empty(), "注册表必须仍为空（无孤儿 slot）");
        assert!(
            matches!(rt.remove_inbound(tag).await, Err(ProxymanError::HandlerNotFound(_))),
            "复活的话第二次删除会成功——这里必须报 HandlerNotFound"
        );
        assert!(
            matches!(rt.user_manager(tag), Err(ProxymanError::HandlerNotFound(_))),
            "已删 tag 不得还能取到用户管理器"
        );
    }

    /// 确定性用例：**先登记后删** ⇒ 用户管理器挂上后随入站一起消失。
    #[tokio::test]
    async fn register_user_manager_before_remove_is_dropped_with_inbound() {
        let rt = runtime();
        let tag = "t-register-then-remove";
        rt.start_inbound(&inbound(tag)).await.expect("blackhole inbound registers");
        let generation = rt.slots.read().get(tag).expect("slot").generation;
        INBOUND_START_GENERATION
            .scope(generation, async {
                rt.register_user_manager(tag, Arc::new(StubUserManager));
            })
            .await;
        assert!(rt.user_manager(tag).is_ok(), "在册入站应能取到用户管理器");

        rt.remove_inbound(tag).await.expect("remove must succeed");
        assert!(!rt.contains(tag));
        assert!(rt.list().is_empty(), "注册表必须清空");
        assert!(matches!(rt.user_manager(tag), Err(ProxymanError::HandlerNotFound(_))));
    }

    /// 并发用例：`register_user_manager` ∥ `RemoveInbound` 同 tag ⇒ 终态恒为
    /// 「已删」（不得复活）。两条路径都拿同一把写锁，故**结果与交错顺序无关**：
    /// 登记先落 ⇒ 随删除一起消失；删除先落 ⇒ 登记被丢弃。
    #[tokio::test]
    async fn register_user_manager_parallel_remove_never_resurrects() {
        for round in 0..64 {
            let rt = Arc::new(runtime());
            let tag = format!("t-parallel-{round}");
            rt.start_inbound(&inbound(&tag)).await.expect("blackhole inbound registers");

            let generation = rt.slots.read().get(&tag).expect("slot").generation;
            let registrar = {
                let rt = Arc::clone(&rt);
                let tag = tag.clone();
                std::thread::spawn(move || {
                    INBOUND_START_GENERATION.sync_scope(generation, || {
                        rt.register_user_manager(&tag, Arc::new(StubUserManager));
                    });
                })
            };
            // remove_inbound 现在是 async（等 listener 关闭 + arm 排空）；registrar
            // 仍在独立线程上与它并行争同一把写锁（保持原并发交错意图）。
            rt.remove_inbound(&tag).await.expect("remove must succeed");
            registrar.join().expect("registrar join");

            assert!(!rt.contains(&tag), "round {round}: 已删 tag 不得复活");
            assert!(rt.list().is_empty(), "round {round}: 注册表必须为空");
        }
    }

    /// GH #355：同 tag 旧代迟到登记/回滚不得触及新代 slot。
    #[tokio::test]
    async fn stale_generation_cannot_touch_replacement_slot() {
        let rt = runtime();
        let tag = "t-gen";
        rt.start_inbound(&inbound(tag)).await.expect("old generation registers");
        let old_gen = rt.slots.read().get(tag).expect("old slot").generation;
        rt.remove_inbound(tag).await.expect("remove old generation");

        rt.start_inbound(&inbound(tag)).await.expect("replacement registers");
        let new_gen = rt.slots.read().get(tag).expect("new slot").generation;
        assert!(new_gen > old_gen, "replacement must have a newer generation");

        // 旧代 task-local 用户管理器登记不得挂到新代 slot 上。
        INBOUND_START_GENERATION
            .scope(old_gen, async {
                rt.register_user_manager(tag, Arc::new(StubUserManager));
            })
            .await;
        assert!(
            matches!(rt.user_manager(tag), Err(ProxymanError::NotUserManager)),
            "旧代登记不得挂到新代替换上"
        );

        // 旧代失败回滚（按代摘 slot）不得删掉新代 slot。
        assert!(!rt.remove_slot_if_generation(tag, old_gen), "旧代不得摘新替代");
        assert!(rt.contains(tag), "新代替换必须仍在册");

        // 当前代登记仍正常生效。
        INBOUND_START_GENERATION
            .scope(new_gen, async {
                rt.register_user_manager(tag, Arc::new(StubUserManager));
            })
            .await;
        assert!(rt.user_manager(tag).is_ok(), "当前代登记必须生效");
        rt.remove_inbound(tag).await.expect("cleanup");
    }

    /// 确定性相位闸（GH #355）：首次命中的 `(target_tag, target_phase)` 启动暂停
    /// 并回报 `(tag, generation)`；`add_permits(1)` 放行。
    fn install_phase_gate(
        rt: &InboundRuntime,
        target_tag: &str,
        target_phase: StartPhase,
    ) -> (tokio::sync::mpsc::UnboundedReceiver<(String, u64)>, Arc<tokio::sync::Semaphore>) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let sem = Arc::new(tokio::sync::Semaphore::new(0));
        let target_tag = target_tag.to_string();
        let block_once = Arc::new(AtomicBool::new(true));
        let sem_hook = Arc::clone(&sem);
        *rt.start_hook.lock() = Some(Arc::new(
            move |phase: StartPhase,
                  tag: String,
                  generation: u64|
                  -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>> {
                let hit = phase == target_phase
                    && tag == target_tag
                    && block_once.swap(false, Ordering::SeqCst);
                let tx = tx.clone();
                let sem = Arc::clone(&sem_hook);
                Box::pin(async move {
                    if hit {
                        let _ = tx.send((tag, generation));
                        if let Ok(permit) = sem.acquire().await {
                            permit.forget();
                        }
                    }
                })
            },
        ));
        (rx, sem)
    }

    async fn wait_until_slot_absent(rt: &InboundRuntime, tag: &str) {
        for _ in 0..1000 {
            if !rt.contains(tag) && !rt.slots.read().candidates.contains_key(tag) {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("slot `{tag}` was not removed while removal task was pending");
    }

    fn inbound_on_port(tag: &str, port: u16) -> BuiltInbound {
        let mut ib = inbound(tag);
        ib.ports = vec![port];
        ib
    }

    fn failing_inbound(tag: &str) -> BuiltInbound {
        BuiltInbound {
            entry: xray_conf::BuiltEntry { kind: "no-such-proto".into(), data: b"{}".to_vec() },
            tag: tag.to_string(),
            ports: vec![0],
            listen: Some("127.0.0.1".to_string()),
            stream_settings_json: None,
            sniffing_json: None,
        }
    }

    fn vless_inbound_with(tag: &str, id: &str, email: &str) -> BuiltInbound {
        BuiltInbound {
            entry: xray_conf::BuiltEntry {
                kind: "vless".into(),
                data: serde_json::to_vec(&serde_json::json!({
                    "decryption": "none",
                    "clients": [{"id": id, "email": email, "level": 0}]
                }))
                .expect("settings serialize"),
            },
            tag: tag.to_string(),
            ports: vec![0],
            listen: Some("127.0.0.1".to_string()),
            stream_settings_json: None,
            sniffing_json: None,
        }
    }

    /// GH #355 确定性回归（barrier 序 A 暂停 slot 发布 → Remove A → Add B →
    /// A 迟到失败）：A 的回滚不得删掉 B 的 slot/监听。
    #[tokio::test]
    async fn stale_startup_failure_after_readd_keeps_replacement_slot() {
        let rt = Arc::new(runtime());
        let tag = "t-stale-fail";
        let (mut gate_rx, gate) = install_phase_gate(&rt, tag, StartPhase::AfterSlotInsert);
        let a = {
            let rt = Arc::clone(&rt);
            let ib = failing_inbound(tag);
            tokio::spawn(async move { rt.start_inbound(&ib).await })
        };
        let (_, gen_a) = gate_rx.recv().await.expect("A slot must be published");
        let remove_a = {
            let rt = Arc::clone(&rt);
            tokio::spawn(async move { rt.remove_inbound(tag).await })
        };
        wait_until_slot_absent(&rt, tag).await;

        let _b_handles = rt.start_inbound(&inbound(tag)).await.expect("B replacement must start");
        let gen_b = rt.slots.read().get(tag).expect("B slot").generation;
        assert!(gen_b > gen_a, "replacement generation must be newer");

        gate.add_permits(1);
        a.await.expect("join A").expect_err("stale A must fail (unsupported protocol)");
        remove_a.await.expect("join remove A").expect("remove A must drain after A seals");

        assert!(rt.contains(tag), "stale A rollback must not delete B slot");
        assert_eq!(rt.slots.read().get(tag).expect("B slot").generation, gen_b);
        rt.remove_inbound(tag).await.expect("B must remain removable");
        assert!(!rt.contains(tag));
    }

    /// GH #355 确定性回归：A（vless）迟到登记不得挂到 B（blackhole，无用户管理）
    /// 上——注册表不得出现「live inbound 携带错误协议的用户管理行为」。
    #[tokio::test]
    async fn stale_startup_user_manager_does_not_attach_to_wrong_protocol_replacement() {
        let rt = Arc::new(runtime());
        let tag = "t-stale-um-proto";
        let (mut gate_rx, gate) = install_phase_gate(&rt, tag, StartPhase::AfterSlotInsert);
        let a = {
            let rt = Arc::clone(&rt);
            let ib = vless_inbound_with(tag, "11111111-1111-1111-1111-111111111111", "a@stale");
            tokio::spawn(async move { rt.start_inbound(&ib).await })
        };
        let (_, gen_a) = gate_rx.recv().await.expect("A slot must be published");
        let remove_a = {
            let rt = Arc::clone(&rt);
            tokio::spawn(async move { rt.remove_inbound(tag).await })
        };
        wait_until_slot_absent(&rt, tag).await;

        let _b_handles = rt.start_inbound(&inbound(tag)).await.expect("blackhole B must start");
        let gen_b = rt.slots.read().get(tag).expect("B slot").generation;
        assert!(gen_b > gen_a);

        gate.add_permits(1);
        let a_err = a.await.expect("join A").expect_err("canceled A must not commit");
        assert!(
            a_err.kind() == std::io::ErrorKind::Interrupted
                || a_err.to_string().contains("serve task spawn rejected"),
            "unexpected A error: {a_err}"
        );
        remove_a.await.expect("join remove A").expect("remove A drains");

        assert_eq!(rt.slots.read().get(tag).expect("B slot").generation, gen_b);
        assert!(
            matches!(rt.user_manager(tag), Err(ProxymanError::NotUserManager)),
            "stale vless registration must not attach a user manager to blackhole replacement"
        );
        rt.remove_inbound(tag).await.expect("cleanup B");
    }

    /// GH #355 确定性回归：B（vless 自有用户）在场时，A 的迟到用户管理器登记
    /// 不得替换 B 的既有用户表。
    #[tokio::test]
    async fn stale_startup_user_manager_does_not_replace_replacement_users() {
        let rt = Arc::new(runtime());
        let tag = "t-stale-um-users";
        let (mut gate_rx, gate) = install_phase_gate(&rt, tag, StartPhase::AfterSlotInsert);
        let a = {
            let rt = Arc::clone(&rt);
            let ib = vless_inbound_with(tag, "11111111-1111-1111-1111-111111111111", "a@stale");
            tokio::spawn(async move { rt.start_inbound(&ib).await })
        };
        let _ = gate_rx.recv().await.expect("A slot must be published");
        let remove_a = {
            let rt = Arc::clone(&rt);
            tokio::spawn(async move { rt.remove_inbound(tag).await })
        };
        wait_until_slot_absent(&rt, tag).await;

        let b = vless_inbound_with(tag, "22222222-2222-2222-2222-222222222222", "b@live");
        let _b_handles = rt.start_inbound(&b).await.expect("vless B must start");
        let gen_b = rt.slots.read().get(tag).expect("B slot").generation;

        gate.add_permits(1);
        a.await.expect("join A").expect_err("stale A must not commit");
        remove_a.await.expect("join remove A").expect("remove A drains");

        assert_eq!(rt.slots.read().get(tag).expect("B slot").generation, gen_b);
        let emails: Vec<String> = rt
            .user_manager(tag)
            .expect("B's vless user manager must remain")
            .list_users()
            .into_iter()
            .map(|u| u.email)
            .collect();
        assert_eq!(emails, vec!["b@live".to_string()], "B's user table must be unchanged");
        rt.remove_inbound(tag).await.expect("cleanup B");
    }

    /// GH #355 确定性回归：A 在 spawn 成功后（cancel 检查前）被暂停，Remove A →
    /// Add B → A 迟到观察到取消：B 保持 live、A 自己的 listener/arm 关闭。
    #[tokio::test]
    async fn stale_spawned_startup_after_remove_leaves_replacement_and_closes_own_listener() {
        let rt = Arc::new(runtime());
        let tag = "t-stale-spawn";
        let ports = xray_common::testing::pick_free_ports(2).await;
        let (port_a, port_b) = (ports[0], ports[1]);
        let (mut gate_rx, gate) = install_phase_gate(&rt, tag, StartPhase::AfterSpawnBeforeCommit);
        let a = {
            let rt = Arc::clone(&rt);
            let ib = inbound_on_port(tag, port_a);
            tokio::spawn(async move { rt.start_inbound(&ib).await })
        };
        let (_, gen_a) = gate_rx.recv().await.expect("A spawn must complete");
        let remove_a = {
            let rt = Arc::clone(&rt);
            tokio::spawn(async move { rt.remove_inbound(tag).await })
        };
        wait_until_slot_absent(&rt, tag).await;

        let b = {
            let rt = Arc::clone(&rt);
            let ib = inbound_on_port(tag, port_b);
            tokio::spawn(async move { rt.start_inbound(&ib).await })
        };
        let _b_handles = b.await.expect("join B").expect("B must start while A drains");
        let gen_b = rt.slots.read().get(tag).expect("B slot").generation;
        assert!(gen_b > gen_a);

        gate.add_permits(1);
        let a_err = a.await.expect("join A").expect_err("canceled A must not report success");
        assert_eq!(a_err.kind(), std::io::ErrorKind::Interrupted, "unexpected A error: {a_err}");
        remove_a.await.expect("join remove A").expect("remove A must drain");

        assert_eq!(rt.slots.read().get(tag).expect("B slot").generation, gen_b);
        assert_eq!(
            rt.arm_scopes().registered(),
            1,
            "stale A arm scope must be gone; only B remains"
        );
        let rebind = tokio::net::TcpListener::bind(("127.0.0.1", port_a)).await;
        assert!(rebind.is_ok(), "stale A listener must be closed: {:?}", rebind.err());
        let conn = tokio::net::TcpStream::connect(("127.0.0.1", port_b)).await;
        assert!(conn.is_ok(), "replacement B listener must stay live: {:?}", conn.err());
        drop(conn);
        rt.remove_inbound(tag).await.expect("cleanup B");
        assert_eq!(rt.arm_scopes().registered(), 0);
    }

    /// GH #355 redesign：bind + serving admission + arm registration 成功前，
    /// candidate 不得对外发布（contains / list / user_manager 均不可见）。
    #[tokio::test]
    async fn staged_candidate_is_not_published_until_commit() {
        let rt = Arc::new(runtime());
        let tag = "t-staged-invisible";
        let (mut gate_rx, gate) = install_phase_gate(&rt, tag, StartPhase::AfterSpawnBeforeCommit);
        let a = {
            let rt = Arc::clone(&rt);
            let ib = inbound(tag);
            tokio::spawn(async move { rt.start_inbound(&ib).await })
        };
        let (_, gen_a) = gate_rx.recv().await.expect("A reached pre-commit gate");
        assert!(!rt.contains(tag), "staged candidate must not be exposed as active");
        assert!(rt.list().is_empty(), "ListInbounds must not see staged candidate");
        assert!(
            matches!(rt.user_manager(tag), Err(ProxymanError::HandlerNotFound(_))),
            "UserManager lookup must not see staged candidate"
        );
        {
            let state = rt.slots.read();
            let candidate = state.candidates.get(tag).expect("candidate staged");
            assert_eq!(candidate.generation, gen_a);
            assert!(candidate.admitted, "spawn success marks candidate admitted");
        }
        gate.add_permits(1);
        let handles = a.await.expect("join A").expect("A commits after gate");
        assert_eq!(handles.len(), 1, "one listener handle committed");
        assert!(rt.contains(tag), "active generation published only at commit");
        {
            let state = rt.slots.read();
            assert_eq!(state.get(tag).expect("active slot").generation, gen_a);
            assert!(!state.candidates.contains_key(tag), "candidate entry consumed at commit");
        }
        rt.remove_inbound(tag).await.expect("cleanup");
    }

    /// GH #355 redesign：同 tag 新 candidate 可 staged，但必须等旧代 retired drain
    /// receipt；旧代释放前不能发布 active，释放后提交且旧代不能摘除新代。
    #[tokio::test]
    async fn staged_candidate_waits_for_retired_generation_drain_receipt() {
        let rt = Arc::new(runtime());
        let tag = "t-staged-retired";
        let retired_stop = InboundStopSignal::new();
        rt.slots
            .write()
            .retired
            .entry(tag.to_string())
            .or_default()
            .push(RetiredInboundGeneration { generation: 0, stop: Arc::clone(&retired_stop) });
        let (mut gate_rx, gate) = install_phase_gate(&rt, tag, StartPhase::AfterSpawnBeforeCommit);
        let b = {
            let rt = Arc::clone(&rt);
            let ib = inbound(tag);
            tokio::spawn(async move { rt.start_inbound(&ib).await })
        };
        let (_, gen_b) = gate_rx.recv().await.expect("B reached pre-commit gate");
        assert!(gen_b > 0, "new generation must be newer than retired generation");
        gate.add_permits(1);
        // B enters commit and must wait on the retired generation's drain receipt.
        for _ in 0..1000 {
            if !b.is_finished() && rt.slots.read().candidates.contains_key(tag) {
                break;
            }
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert!(!b.is_finished(), "B must wait for retired generation drain");
        assert!(!rt.contains(tag), "B cannot become active before old resources released");
        assert!(rt.slots.read().candidates.contains_key(tag), "B remains staged");
        // Old generation finishes draining exactly once => B commits.
        retired_stop.seal();
        let handles = tokio::time::timeout(std::time::Duration::from_secs(5), b)
            .await
            .expect("B commit after retired drain")
            .expect("join B")
            .expect("B commits");
        assert_eq!(handles.len(), 1);
        {
            let state = rt.slots.read();
            assert_eq!(state.get(tag).expect("B active").generation, gen_b);
            assert!(!state.candidates.contains_key(tag));
            assert!(!state.retired.contains_key(tag), "drained retired entry cleaned");
        }
        // Stale old-generation rollback/close must not remove B (generation mismatch).
        assert!(!rt.remove_slot_if_generation(tag, 0), "old generation cannot remove B");
        assert!(!rt.remove_candidate_if_generation(tag, 0));
        assert!(rt.contains(tag));
        rt.remove_inbound(tag).await.expect("cleanup B");
    }
}

/// bd hl8q6：配置期起的入站必须注册用户管理器（否则 `api adu/rmu` 恒
/// `proxy is not a UserManager`——Go 八协议全支持，Rust 侧主用协议一度只有
/// legacy ss 有入口）。
///
/// 本模块锁定两件事：
/// 1. **注册面**：arm builder 起了 vless 入站 ⇒ `InboundRuntime` 的该 tag 必须能 取到用户管理器（把
///    `register_vless_user_manager` 调用摘掉 ⇒ 本用例红）；
/// 2. **立即生效面**：经 gRPC 入口的同一套规范化（proto Account → 内部 JSON）
///    加进去的用户，**立刻**出现在与 serve loop 共享的 validator 里（不是
///    「下次重载才生效」）；移除后立刻查不到。
#[cfg(test)]
mod user_manager_wiring {
    use std::sync::Arc;

    use prost::Message as _;
    use xray_proto::xray::common::serial::TypedMessage;

    use super::*;

    /// vless 入站配置（一个 seed 用户）。
    fn vless_inbound(tag: &str) -> BuiltInbound {
        BuiltInbound {
            entry: xray_conf::BuiltEntry {
                kind: "vless".into(),
                data: serde_json::to_vec(&serde_json::json!({
                    "decryption": "none",
                    "clients": [{
                        "id": "27848739-7e62-4138-9fd3-098a63964b6b",
                        "email": "seed@um.test",
                        "level": 0
                    }]
                }))
                .expect("settings serialize"),
            },
            tag: tag.to_string(),
            ports: vec![0],
            listen: Some("127.0.0.1".to_string()),
            stream_settings_json: None,
            sniffing_json: None,
        }
    }

    fn runtime() -> Arc<InboundRuntime> {
        Arc::new(InboundRuntime::new(
            Arc::new(SimpleOhm::new()),
            None,
            CancellationToken::new(),
            Arc::new(xray_frame::ArmScopeRegistry::new()),
        ))
    }

    /// 走 gRPC 入口同一条规范化路径构造用户（proto Account → 内部 JSON 契约）。
    fn hot_user(email: &str, id: &str) -> ProtoUser {
        let settings = serde_json::json!({});
        let entry = serde_json::json!({"id": id, "email": email, "level": 0});
        let account =
            crate::account::account_typed_message_from_config_json("vless", &settings, &entry)
                .expect("encode account");
        let mut user = ProtoUser { level: 0, email: email.to_string(), account: Some(account) };
        crate::account::normalize_user_account(&mut user).expect("normalize account");
        user
    }

    /// 配置期起的 vless 入站 ⇒ 用户管理器已注册（摘掉注册调用即红）。
    #[tokio::test]
    async fn config_time_vless_inbound_registers_user_manager() {
        let rt = runtime();
        let tag = "t-vless-um";
        rt.start_inbound(&vless_inbound(tag)).await.expect("vless inbound starts");
        assert!(
            rt.user_manager(tag).is_ok(),
            "vless 入站必须注册用户管理器（否则 api adu/rmu 恒 NotUserManager）"
        );
    }

    /// 各协议入站（配置期起）都必须注册用户管理器——Go 八协议全支持，Rust 侧
    /// 缺一个就是「该协议不能热更用户」。本表覆盖当前**已注册**的四个协议；
    /// hysteria（bd ctiwx，users[] 形态需出站表 default handler）由下方专属用例
    /// 覆盖；masque 另说（仓内无该 crate）。
    #[tokio::test]
    async fn config_time_all_supported_protocols_register_user_manager() {
        let cases: Vec<(&str, serde_json::Value)> = vec![
            (
                "vless",
                serde_json::json!({
                    "decryption": "none",
                    "clients": [{"id": "27848739-7e62-4138-9fd3-098a63964b6b", "email": "seed@um.test"}]
                }),
            ),
            (
                "vmess",
                serde_json::json!({
                    "clients": [{"id": "27848739-7e62-4138-9fd3-098a63964b6b", "alterId": 0, "email": "seed@um.test"}]
                }),
            ),
            (
                "trojan",
                serde_json::json!({"clients": [{"password": "pw-um", "email": "seed@um.test"}]}),
            ),
            (
                "shadowsocks",
                serde_json::json!({"method": "aes-256-gcm", "password": "pw-um", "email": "seed@um.test"}),
            ),
        ];
        for (kind, settings) in cases {
            let rt = runtime();
            let tag = format!("t-um-{kind}");
            let ib = BuiltInbound {
                entry: xray_conf::BuiltEntry {
                    kind: kind.into(),
                    data: serde_json::to_vec(&settings).expect("settings serialize"),
                },
                tag: tag.clone(),
                ports: vec![0],
                listen: Some("127.0.0.1".to_string()),
                stream_settings_json: None,
                sniffing_json: None,
            };
            rt.start_inbound(&ib).await.expect("inbound starts");
            assert!(
                rt.user_manager(&tag).is_ok(),
                "{kind} 入站必须注册用户管理器（否则 api adu/rmu 恒 NotUserManager）"
            );
        }
    }

    /// 加/删用户**立刻**生效（用户进出现于与 serve loop 共享的 validator）。
    #[tokio::test]
    async fn vless_user_manager_add_remove_takes_effect_immediately() {
        let rt = runtime();
        let tag = "t-vless-um-effect";
        rt.start_inbound(&vless_inbound(tag)).await.expect("vless inbound starts");
        let um = rt.user_manager(tag).expect("user manager registered");

        let hot = hot_user("hot@um.test", "e641f5ad-9397-41e3-bf1a-e8740dfed019");
        um.add_user(&hot).expect("add user");
        let got = um.get_user("hot@um.test").expect("hot user must be visible right away");
        assert_eq!(got.email, "hot@um.test");
        assert_eq!(um.list_users().len(), 2, "seed + hot 两名用户");

        um.remove_user("hot@um.test").expect("remove user");
        assert!(um.get_user("hot@um.test").is_none(), "移除后必须立刻查不到（对后续连接立即生效）");
        assert_eq!(um.list_users().len(), 1);
    }

    /// 载荷形状守卫：进用户管理器的 account 必须是内部 JSON 契约（gRPC 入口的
    /// 规范化产物）；直接塞 proto 字节会被拒（不静默当 JSON 解析）。
    #[tokio::test]
    async fn user_manager_rejects_raw_proto_account_payload() {
        let rt = runtime();
        let tag = "t-vless-um-shape";
        rt.start_inbound(&vless_inbound(tag)).await.expect("vless inbound starts");
        let um = rt.user_manager(tag).expect("user manager registered");

        // 未规范化的 proto Account（gRPC 入口会先规范化；此处直接喂 ⇒ 必须失败）
        let raw = TypedMessage {
            r#type: crate::account::TYPE_VLESS.to_string(),
            value: xray_proto::xray::proxy::vless::Account {
                id: "e641f5ad-9397-41e3-bf1a-e8740dfed019".into(),
                ..Default::default()
            }
            .encode_to_vec(),
        };
        let user = ProtoUser { level: 0, email: "raw@um.test".into(), account: Some(raw) };
        let err = um.add_user(&user).expect_err("raw proto payload must be rejected");
        assert!(err.to_string().contains("not JSON"), "错误应点名载荷形状，实得: {err}");
    }

    // ==================== hysteria（bd ctiwx）====================

    #[derive(Debug)]
    struct NopDispatch;
    impl xray_app_dispatcher::DispatchHandler for NopDispatch {
        fn tag(&self) -> &str {
            "nop"
        }

        fn dispatch(
            &self,
            _dest: &Destination,
            _link: xray_transport::link::Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            Box::pin(std::future::ready(()))
        }
    }

    /// hysteria 臂要求出站表有 default handler（TCP/UDP relay 都经 dispatcher），
    /// 测试 runtime 补一个 no-op。
    fn hysteria_runtime() -> Arc<InboundRuntime> {
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(Arc::new(NopDispatch) as Arc<dyn xray_app_dispatcher::DispatchHandler>);
        Arc::new(InboundRuntime::new(
            ohm,
            None,
            CancellationToken::new(),
            Arc::new(xray_frame::ArmScopeRegistry::new()),
        ))
    }

    fn hysteria_users_inbound(tag: &str) -> BuiltInbound {
        BuiltInbound {
            entry: xray_conf::BuiltEntry {
                kind: "hysteria".into(),
                data: serde_json::to_vec(&serde_json::json!({
                    "version": 2,
                    "users": [{"auth": "seed-token", "email": "seed@um.test", "level": 0}]
                }))
                .expect("settings serialize"),
            },
            tag: tag.to_string(),
            ports: vec![0],
            listen: Some("127.0.0.1".to_string()),
            stream_settings_json: None,
            sniffing_json: None,
        }
    }

    /// 走 gRPC 入口同一条规范化路径构造 hysteria 用户（proto Account → 内部 JSON）。
    fn hysteria_hot_user(email: &str, auth: &str) -> ProtoUser {
        let settings = serde_json::json!({});
        let entry = serde_json::json!({"auth": auth, "email": email, "level": 3});
        let account =
            crate::account::account_typed_message_from_config_json("hysteria", &settings, &entry)
                .expect("encode account");
        let mut user = ProtoUser { level: 3, email: email.to_string(), account: Some(account) };
        crate::account::normalize_user_account(&mut user).expect("normalize account");
        user
    }

    /// 配置期起的 hysteria users[] 入站 ⇒ 用户管理器已注册（摘掉
    /// `register_hysteria_user_manager` 调用即红）；adu/rmu 立即生效。
    #[tokio::test]
    async fn config_time_hysteria_users_inbound_registers_and_hot_updates() {
        let rt = hysteria_runtime();
        let tag = "t-hyst-um";
        rt.start_inbound(&hysteria_users_inbound(tag)).await.expect("hysteria inbound starts");
        let um = rt.user_manager(tag).expect("users[] 入站必须注册用户管理器");
        assert_eq!(um.list_users().len(), 1, "seed user present");

        // adu（gRPC 同一规范化路径）：加入 → 立刻可见（level 回程）。
        um.add_user(&hysteria_hot_user("hot@um.test", "hot-token")).expect("add user");
        let got = um.get_user("hot@um.test").expect("hot user listed");
        assert_eq!(got.level, 3, "level must round-trip through list_users");

        // rmu：移除 → 立刻查不到；重复移除 → 显式错（不是静默成功）。
        um.remove_user("hot@um.test").expect("remove user");
        assert!(um.get_user("hot@um.test").is_none());
        assert!(um.remove_user("hot@um.test").is_err(), "double remove must be an error");
    }

    /// 单 auth 形态：无用户表 ⇒ `api adu/rmu` 显式 `NotUserManager`
    /// （Go 该形态不存在——users[] 是唯一形态，单 auth 是本仓扩展，无用户面）。
    #[tokio::test]
    async fn config_time_hysteria_single_auth_has_no_user_manager() {
        let rt = hysteria_runtime();
        let tag = "t-hyst-single";
        let mut ib = hysteria_users_inbound(tag);
        ib.entry.data = serde_json::to_vec(&serde_json::json!({
            "version": 2, "auth": "single-token"
        }))
        .expect("settings serialize");
        rt.start_inbound(&ib).await.expect("hysteria inbound starts");
        match rt.user_manager(tag) {
            Err(ProxymanError::NotUserManager) => (),
            Err(e) => panic!("expected NotUserManager, got: {e}"),
            Ok(_) => panic!("single-auth must NOT be a UserManager"),
        }
    }

    /// `auth` 与 `users[]` 同时配置 ⇒ 配置期硬错（互斥，不静默选一）。
    #[tokio::test]
    async fn config_time_hysteria_auth_and_users_are_mutually_exclusive() {
        let rt = hysteria_runtime();
        let tag = "t-hyst-both";
        let mut ib = hysteria_users_inbound(tag);
        ib.entry.data = serde_json::to_vec(&serde_json::json!({
            "version": 2,
            "auth": "single-token",
            "users": [{"auth": "t", "email": "u@x"}]
        }))
        .expect("settings serialize");
        let err = rt.start_inbound(&ib).await.expect_err("must be a hard error");
        assert!(err.to_string().contains("mutually exclusive"), "got {err}");
    }
}

/// bd k6hpb（GH #403）：`ReceiverConfig.PortList` 多端口 = 一个 tag / 一个 slot，
/// 每端口一个 listener（Go `AlwaysOnInboundHandler` 语义）；覆盖 gRPC 入口的
/// proto `portList` 解码、末端口 bind 失败整组回滚、RemoveInbound 全关。
#[cfg(test)]
mod port_list_multi {
    use std::sync::Arc;

    use tokio::net::{TcpListener, TcpStream};
    use xray_proto::xray::common::serial::TypedMessage;

    use super::*;

    fn runtime() -> Arc<InboundRuntime> {
        Arc::new(InboundRuntime::new(
            Arc::new(SimpleOhm::new()),
            None,
            CancellationToken::new(),
            Arc::new(xray_frame::ArmScopeRegistry::new()),
        ))
    }

    fn inbound_with_ports(tag: &str, ports: Vec<u16>) -> BuiltInbound {
        BuiltInbound {
            entry: xray_conf::BuiltEntry { kind: "blackhole".into(), data: b"{}".to_vec() },
            tag: tag.to_string(),
            ports,
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: None,
        }
    }

    fn proto_inbound(
        tag: &str,
        receiver: xray_proto::xray::app::proxyman::ReceiverConfig,
    ) -> ProtoInboundConfig {
        use prost::Message as _;
        ProtoInboundConfig {
            tag: tag.to_string(),
            receiver_settings: Some(TypedMessage {
                r#type: "xray.app.proxyman.ReceiverConfig".into(),
                value: receiver.encode_to_vec(),
            }),
            proxy_settings: Some(TypedMessage {
                r#type: "xray.proxy.blackhole.Config".into(),
                value: xray_proto::xray::proxy::blackhole::Config::default().encode_to_vec(),
            }),
        }
    }

    fn listen_localhost() -> xray_proto::xray::common::net::IpOrDomain {
        use xray_proto::xray::common::net::{IpOrDomain, ip_or_domain::Address};
        IpOrDomain { address: Some(Address::Domain("127.0.0.1".into())) }
    }

    /// 端口是否都已释放（可重绑）。
    async fn rebindable(ports: &[u16]) -> bool {
        for p in ports {
            match TcpListener::bind(("127.0.0.1", *p)).await {
                Ok(l) => drop(l),
                Err(_) => return false,
            }
        }
        true
    }

    async fn wait_released(ports: &[u16]) {
        for p in ports {
            let mut released = false;
            for _ in 0..200 {
                match TcpListener::bind(("127.0.0.1", *p)).await {
                    Ok(l) => {
                        drop(l);
                        released = true;
                        break;
                    },
                    Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
                }
            }
            assert!(released, "port {p} must be released");
        }
    }

    async fn all_listening(ports: &[u16]) -> bool {
        for p in ports {
            if TcpStream::connect(("127.0.0.1", *p)).await.is_err() {
                return false;
            }
        }
        true
    }

    /// gRPC 入口同源：proto `portList` 多 range（闭区间）→ 端口集合。
    #[test]
    fn proto_port_list_ranges_decode_to_ports() {
        use xray_proto::xray::common::net::{PortList, PortRange};
        let cfg = proto_inbound(
            "api-multi",
            xray_proto::xray::app::proxyman::ReceiverConfig {
                listen: Some(listen_localhost()),
                port_list: Some(PortList {
                    range: vec![
                        PortRange { from: 10000, to: 10003 },
                        PortRange { from: 10005, to: 10005 },
                    ],
                }),
                ..Default::default()
            },
        );
        let ib = built_inbound_from_proto(&cfg).expect("portList must decode");
        assert_eq!(ib.ports, vec![10000, 10001, 10002, 10003, 10005]);
        assert_eq!(ib.listen.as_deref(), Some("127.0.0.1"));
    }

    /// 显式 JSON 便利方言（`xray.rust.json.` 前缀）：CLI `api add-inbound -c`
    /// 的 config 形态 `port` 范围串仍解成多端口；标准类型名不接受 JSON。
    #[test]
    fn json_convenience_dialect_port_range_string_decodes_to_ports() {
        let cfg = ProtoInboundConfig {
            tag: "api-range".into(),
            receiver_settings: Some(TypedMessage {
                r#type: "xray.rust.json.xray.app.proxyman.ReceiverConfig".into(),
                value: serde_json::to_vec(&serde_json::json!({ "port": "10000-10003" }))
                    .expect("receiver json"),
            }),
            proxy_settings: Some(TypedMessage {
                r#type: "xray.rust.json.xray.proxy.blackhole.Config".into(),
                value: b"{}".to_vec(),
            }),
        };
        let ib = built_inbound_from_proto(&cfg).expect("range string must decode");
        assert_eq!(ib.ports, vec![10000, 10001, 10002, 10003]);
        // 同一 JSON 字节挂在标准 GetMessageType 下必须按 protobuf 解码失败拒绝。
        let standard = ProtoInboundConfig {
            receiver_settings: Some(TypedMessage {
                r#type: "xray.app.proxyman.ReceiverConfig".into(),
                value: b"{\"listen\":\"127.0.0.1\"}".to_vec(),
            }),
            ..cfg
        };
        let err =
            built_inbound_from_proto(&standard).expect_err("JSON under protobuf type rejected");
        assert!(err.to_string().contains("protobuf"), "got {err}");
    }

    /// 非法 range（from > to / 超出 u16）fail-visible，不静默少绑端口。
    #[test]
    fn proto_port_list_rejects_invalid_ranges() {
        use xray_proto::xray::common::net::{PortList, PortRange};
        let reversed = proto_inbound(
            "api-bad",
            xray_proto::xray::app::proxyman::ReceiverConfig {
                port_list: Some(PortList { range: vec![PortRange { from: 10, to: 5 }] }),
                ..Default::default()
            },
        );
        assert!(built_inbound_from_proto(&reversed).is_err(), "from > to must fail");
        let overflow = proto_inbound(
            "api-bad",
            xray_proto::xray::app::proxyman::ReceiverConfig {
                port_list: Some(PortList { range: vec![PortRange { from: 70000, to: 70001 }] }),
                ..Default::default()
            },
        );
        assert!(built_inbound_from_proto(&overflow).is_err(), "port > u16 must fail");
    }

    /// 一个 tag 多端口：每端口一个 listener、只占一个 slot；RemoveInbound 全关。
    #[tokio::test]
    async fn one_tag_multi_port_listeners_start_and_stop() {
        let rt = runtime();
        let mut started = None;
        for _ in 0..5 {
            let ports = xray_common::testing::pick_free_ports(4).await;
            match rt.start_inbound(&inbound_with_ports("t-multi", ports.clone())).await {
                Ok(handles) => {
                    started = Some((ports, handles));
                    break;
                },
                Err(e) if xray_common::testing::is_addr_in_use_err(&e) => continue,
                Err(e) => panic!("multi-port start failed: {e}"),
            }
        }
        let (ports, mut handles) = started.expect("multi-port inbound could not bind free ports");
        assert_eq!(handles.len(), ports.len(), "每端口一个 listener");
        assert_eq!(rt.list().len(), 1, "多端口只占一个 tag slot");
        assert!(rt.contains("t-multi"));
        assert!(all_listening(&ports).await, "全部端口必须真在监听：{ports:?}");

        rt.remove_inbound("t-multi").await.expect("remove must succeed");
        assert!(!rt.contains("t-multi"));
        wait_released(&ports).await;
        handles.clear();
    }

    /// 末端口 bind 失败：已绑端口全部回滚（端口释放）+ slot 摘除（Go handler.Close）。
    #[tokio::test]
    async fn last_port_bind_failure_rolls_back_earlier_ports() {
        let rt = runtime();
        let occupied = TcpListener::bind(("127.0.0.1", 0)).await.expect("occupy port");
        let occupied_port = occupied.local_addr().expect("occupied addr").port();
        let mut verified = false;
        for _ in 0..5 {
            let free = xray_common::testing::pick_free_ports(2).await;
            if free.contains(&occupied_port) {
                continue;
            }
            let ports = vec![free[0], free[1], occupied_port];
            let err = rt
                .start_inbound(&inbound_with_ports("t-rollback", ports))
                .await
                .expect_err("occupied last port must fail");
            assert!(
                xray_common::testing::is_addr_in_use_err(&err),
                "expected addr-in-use, got: {err}"
            );
            assert!(!rt.contains("t-rollback"), "failed start must roll back the slot");
            assert_eq!(
                rt.arm_scopes().registered(),
                0,
                "failed start must roll back earlier listeners' arm registrations"
            );
            // 已绑端口必须已释放（若被外部抢先则本轮重试）。
            if rebindable(&free).await {
                verified = true;
                break;
            }
        }
        assert!(verified, "rollback scenario could not keep free ports");
    }

    /// 找一段全部空闲的连续端口（范围配置要用连续端口，拿到后立即释放再交给启动路径）。
    async fn free_consecutive_pair() -> (u16, u16) {
        for _ in 0..64 {
            let probe = TcpListener::bind(("127.0.0.1", 0)).await.expect("probe bind");
            let p = probe.local_addr().expect("probe addr").port();
            drop(probe);
            if p == 0 || p == u16::MAX {
                continue;
            }
            let a = TcpListener::bind(("127.0.0.1", p)).await;
            let b = TcpListener::bind(("127.0.0.1", p + 1)).await;
            if let (Ok(a), Ok(b)) = (a, b) {
                drop(a);
                drop(b);
                return (p, p + 1);
            }
        }
        panic!("could not find two consecutive free ports");
    }

    /// 原始缺陷路径复现：配置文件 `"port": "<p>-<p+1>"` → build（1 条 BuiltInbound）
    /// → `spawn_inbounds` 两端口全起（旧实现按端口拆同 tag 多条，第二条即拒启）。
    #[tokio::test]
    async fn config_port_range_starts_all_ports_under_one_tag() {
        let rt = runtime();
        let mut started = None;
        for _ in 0..5 {
            let (p0, p1) = free_consecutive_pair().await;
            let json = format!(
                r#"{{
                    "inbounds": [{{ "protocol": "blackhole", "tag": "range-in",
                                    "listen": "127.0.0.1", "port": "{p0}-{p1}", "settings": {{}} }}],
                    "outbounds": [{{ "protocol": "freedom", "tag": "direct" }}]
                }}"#
            );
            let built = xray_conf::Config::from_json_str(&json)
                .expect("config parse")
                .build()
                .expect("config build");
            assert_eq!(built.inbounds.len(), 1, "range = one logical inbound");
            match spawn_inbounds(&built, &rt).await {
                Ok(handles) => {
                    started = Some((p0, p1, handles));
                    break;
                },
                // 端口被外部抢先（probe→启动之间的 TOCTOU）⇒ 换一对端口重试。
                Err(_) => continue,
            }
        }
        let (p0, p1, handles) = started.expect("range inbound could not bind free ports");
        assert_eq!(handles.len(), 2, "range 两端口各一个 listener");
        assert_eq!(rt.list().len(), 1);
        assert!(all_listening(&[p0, p1]).await, "range 端口必须真在监听");
        rt.remove_inbound("range-in").await.expect("remove must succeed");
        wait_released(&[p0, p1]).await;
    }

    /// gRPC 入口两步（proto `portList` 解码 → start_inbound）真实起多 listener。
    #[tokio::test]
    async fn grpc_port_list_add_inbound_starts_all_listeners() {
        let rt = runtime();
        let mut started = None;
        for _ in 0..5 {
            let ports = xray_common::testing::pick_free_ports(3).await;
            let ranges: Vec<xray_proto::xray::common::net::PortRange> = ports
                .iter()
                .map(|p| xray_proto::xray::common::net::PortRange {
                    from: u32::from(*p),
                    to: u32::from(*p),
                })
                .collect();
            let cfg = proto_inbound(
                "api-grpc-multi",
                xray_proto::xray::app::proxyman::ReceiverConfig {
                    listen: Some(listen_localhost()),
                    port_list: Some(xray_proto::xray::common::net::PortList { range: ranges }),
                    ..Default::default()
                },
            );
            let ib = built_inbound_from_proto(&cfg).expect("portList decode");
            match rt.start_inbound(&ib).await {
                Ok(handles) => {
                    started = Some((ports, handles));
                    break;
                },
                Err(e) if xray_common::testing::is_addr_in_use_err(&e) => continue,
                Err(e) => panic!("gRPC multi-port start failed: {e}"),
            }
        }
        let (ports, mut handles) =
            started.expect("gRPC portList inbound could not bind free ports");
        assert_eq!(handles.len(), ports.len(), "portList 每 range 起一个 listener");
        assert_eq!(rt.list().len(), 1);
        assert!(all_listening(&ports).await, "gRPC portList 端口必须真在监听");
        rt.remove_inbound("api-grpc-multi").await.expect("remove must succeed");
        wait_released(&ports).await;
        handles.clear();
    }
}
