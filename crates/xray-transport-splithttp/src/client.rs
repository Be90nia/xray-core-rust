//! SplitHTTP 客户端——HTTP/2 (含 HTTP/1.1 fallback) 拨号 + 上传 + 下载。
//!
//! 翻译自 Go `transport/internet/splithttp/client.go`。
//!
//! # 切片 A-D 范围
//!
//! - [`DefaultDialerClient`]：基于 `hyper-util legacy Client` + `hyper-rustls`， 自动 ALPN 协商 h2
//!   / h1.1
//! - [`DefaultDialerClient::open_stream`]：GET 下载流（stream-down）/ POST 一次性 body （packet-up
//!   的 GET 下载、stream-down 模式）
//! - [`DefaultDialerClient::post_packet`]：POST 单个分包（packet-up），等 200 OK
//! - [`DefaultDialerClient::open_stream_uploading`]：POST streaming body （stream-up /
//!   stream-one，支持全双工流式上传）
//! - 内部 `Self::build_request` / `Self::build_request_with_body`：把
//!   [`crate::config::RequestMeta`] + 任意 body 转换为 `hyper::Request<ReqBody>`
//!
//! # 不实现（留后续切片）
//!
//! - `WaitReadCloser` 异步等待机制（Go 用来同步 GotConn 与响应到达）→ GET 分支以
//!   `Self::open_stream` 的 lazy reader 等价实现（同步 await 响应头会在 Go 26.9.9 hub
//!   `SetFlushNext` 语义下与上传侧形成环形死锁，见 `spawn_h2_lazy_reader`）。
//! - `browser_dialer` 路径 → 切片 b7f 独立任务
//! - HTTP/3 / QUIC → 切片 G（可选）
//! - xmux 多路复用 → 切片 E

use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use futures_util::{Future, Stream, TryStreamExt};
use http::{Method, StatusCode, Uri, request::Request};
use http_body_util::{BodyDataStream, BodyExt, Full, StreamBody, combinators::BoxBody};
use hyper::body::Frame;
use hyper_rustls::{
    FixedServerNameResolver, HttpsConnector, HttpsConnectorBuilder, MaybeHttpsStream,
};
use hyper_util::{
    client::legacy::{
        Client,
        connect::{Connected, Connection as HttpConnection, HttpInfo},
    },
    rt::{TokioExecutor, TokioIo, TokioTimer},
};
use parking_lot::Mutex;
use rustls::{ClientConfig as RustlsClientConfig, pki_types::ServerName};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tower_service::Service as TowerService;
pub use xray_tls::fingerprint::Fingerprint;
use xray_tls::utls::{ConnInterface, UConn};
use xray_transport::connection::{Connection, TcpConnection};

use crate::{
    config::{Config, RequestMeta},
    connection::{DownloadBody, download_body},
    error::{Result, SplitHttpError},
};

/// 拨号目标——Go `splithttp/dialer.go::dialContext` 语义：TCP 恒拨出站 `dest`
/// （`internet.DialSystem(ctxInner, dest, ...)`），URL authority（`config.host`）
/// 仅作 Host/:authority 头；TLS SNI 用 tlsSettings.serverName（缺省 dest 地址）。
///
/// 域名前置（domain fronting）部署下 URI host 与 dest 是两个不同域名：解析
/// URI host 会连到错误入口（实测 CF argo 隧道边缘对直连 h2 GET 不回包→挂死）。
#[derive(Debug, Clone)]
pub struct DialTarget {
    /// TCP 拨号主机（dest.address 原样；域名在 resolver 内做系统 DNS）。
    pub host: String,
    /// TCP 拨号端口（dest.port）。
    pub port: u16,
    /// TLS SNI。空 = 回退 hyper 默认（URI authority host）。
    pub sni: String,
    /// `socketSettings`（bd w5jhf：显式 `receiveBufferSize` 随拨号下发；缺省
    /// 0 = 不设置，r5j96 缺省语义不变）。
    pub sockopt: xray_transport::sockopt::SocketOptions,
}

/// 忽略 URI host、恒拨 `DialTarget` 的 TCP connector（hyper-util Service 语义）。
///
/// 为什么不能用 [`hyper_util::client::legacy::connect::HttpConnector`] + 自定义
/// resolver：hyper-util legacy client 只把 `scheme://authority/` 传给 connector
/// （client.rs `domain_as_uri`，path/端口信息不保真），而 `HttpConnector` 对
/// IP 字面量 host 直接跳过 resolver 拨 URI 默认端口（http.rs
/// `SocketAddrs::try_parse`）——register.rs 的 base_uri 按 Go H10 语义恒为裸
/// host（`http://127.0.0.1/xh/`），结果 TCP 恒拨 `:80`/`:443`。Go 侧无此问题：
/// `dialContext` 闭包显式拨 `dest`，URL 仅作 Host 头。此 connector 对齐 Go：
/// 恒拨 `(dial.host, dial.port)`，URI 完全不参与寻址。
#[derive(Clone)]
pub struct DestTcpConnector {
    host: std::sync::Arc<str>,
    port: u16,
    /// finalmask TCP 伪装（bd dppv；None/空 manager = 恒等）——TCP 后、TLS 前
    /// 套上（Go splithttp/dialer.go:127-134 dialContext 内 WrapConnClient）。
    tcpmask: Option<Arc<xray_transport::finalmask::TcpmaskManager>>,
    /// `socketSettings`（bd w5jhf：显式 `receiveBufferSize` 随拨号下发）。
    sockopt: xray_transport::sockopt::SocketOptions,
}

impl TowerService<Uri> for DestTcpConnector {
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<DestTcpStream>> + Send>>;
    type Response = DestTcpStream;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, _uri: Uri) -> Self::Future {
        let host = std::sync::Arc::clone(&self.host);
        let port = self.port;
        let tcpmask = self.tcpmask.clone();
        let sockopt = self.sockopt.clone();
        Box::pin(async move {
            let conn = dial_masked_tcp(&host, port, &sockopt, tcpmask.as_ref()).await?;
            Ok(DestTcpStream(TokioIo::new(conn)))
        })
    }
}

/// [`DestTcpConnector`] 的连接类型：finalmask 包装的出站流 + legacy `Connection`
/// 元数据（HttpInfo 供 `open_stream` 的 remote/local addr 使用，对齐 HttpConnector 行为）。
pub struct DestTcpStream(TokioIo<Box<dyn Connection>>);

impl hyper::rt::Read for DestTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}

impl hyper::rt::Write for DestTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

impl HttpConnection for DestTcpStream {
    fn connected(&self) -> Connected {
        // 无 HttpInfo（hyper-util 私有构造）：open_stream 的 remote/local addr
        // 走 0.0.0.0:0 占位——仅日志用途，Go 侧同样非关键（GotConn 日志）。
        Connected::new()
    }
}

/// 统一 hyper 请求 body 类型（允许 `Full<Bytes>` 和 `StreamBody` 都能发送）。
///
/// error 类型用 `std::io::Error`（`StreamBody` 的错误类型）；`Full<Bytes>` 的
/// error 是 `Infallible`，通过 `map_err` 闭包转换（match infallible {} unreachable）。
pub type ReqBody = BoxBody<Bytes, std::io::Error>;

/// packet-up 上行 in-flight 名额槽（bd jz351 C4）：POST 请求体携带，hyper 取走
/// body eos 帧（payload 全部交给编码器）即 take 释放；Drop 兜底幂等（请求取消 /
/// 连接死亡 / 重放后旧 body 被弃）。`Option::take` 原子性保证名额恰好释放一次。
pub(crate) type PermitSlot = Arc<Mutex<Option<tokio::sync::OwnedSemaphorePermit>>>;

/// 下载流终止信号：发送端由拨号方接到 [`crate::connection::SplitConn`] 的
/// `on_close`（连接 drop 即 send），接收端在 lazy reader 任务里终止 GET。
/// 对齐 Go `splitConn.onClose → reader.Close()` 的断连传播语义。
pub type CloseSignal = tokio::sync::oneshot::Receiver<()>;

/// hyper-util legacy Client 类型别名。
///
/// packet-up 用 `Full<Bytes>`（一次性 body）；stream-up/stream-one 用 `StreamBody`
/// （流式上传）。两者都 box 成 [`ReqBody`]。
pub type HyperClient = Client<SplitConnector, ReqBody>;

/// 站点归因 Executor（S3）。**两个消费点**：
/// ① `DefaultDialerClient::new` → hyper-util legacy Client **内部 spawn** 的
///    连接任务 + hyper h2 内部 `execute_h2_future`（ConnTask/Pipe/Send 任务，
///    hyper-util 把本 Executor 透传给 `hyper::client::conn::http2::Builder`）；
/// ② `dialer::dial_reality_stream_one` → REALITY 直连路径（非生产，见该函数文档）的
///    `http2::Builder::new(...)`——hyper 1.10 的 h2 client 在 handshake 末尾经
///    builder executor spawn ConnTask，运行期又 spawn 响应 body Pipe/Send 任务
///    （proto/h2/client.rs:192/556/566）——传 `TokioExecutor` 则全部落 untagged。
/// 机制：`execute` 处用 [`alloc_site::scope`] 包住 future（bd a65px：跨 await
/// 必须 scope）后委托 `TokioExecutor`，spawn 语义不变。
#[derive(Clone, Default)]
pub(crate) struct SiteTaskExecutor;

impl<F> hyper::rt::Executor<F> for SiteTaskExecutor
where
    F: Future<Output = ()> + Send + 'static,
{
    fn execute(&self, fut: F) {
        TokioExecutor::new().execute(xray_common::alloc_site::scope(
            xray_common::alloc_site::XHTTP_CLI_H2CONN,
            fut,
        ));
    }
}

/// 出站 connector（[`TowerService`] for `Uri`）。
///
/// - [`SplitConnector::Rustls`]：hyper-rustls 现有路径（fingerprint 空），TCP 由
///   [`DestTcpConnector`] 恒拨 dest，TLS 由 hyper-rustls 完成。
/// - [`SplitConnector::Btls`]：fingerprint 非空，TCP 后用 `xray_tls::utls::u_client` 完成 btls
///   真实浏览器指纹握手（对应 Go splithttp `dialContext` 的 `tls.UClient`）。
/// - [`SplitConnector::Reality`]：`security=reality`，TCP 后用 REALITY 握手（对应 Go splithttp
///   `dialContext` 的 `reality.UClient`）。
#[derive(Clone)]
pub enum SplitConnector {
    Rustls(HttpsConnector<DestTcpConnector>),
    Btls(BtlsDial),
    Reality(RealityDial),
}

/// [`SplitConnector::Btls`] 分支的拨号参数（忽略 URI authority，恒拨 dest）。
#[derive(Clone)]
pub struct BtlsDial {
    pub host: Arc<str>,
    pub port: u16,
    /// TLS SNI（tlsSettings.serverName，空回退 dest host）。
    pub sni: String,
    /// rustls config，仅为 `u_client` 形参保留：`u_client` 已不使用它
    /// （rustls 回退随票 bvvx0 删除，指纹要么 btls 要么硬错）。
    pub config: Arc<RustlsClientConfig>,
    pub fingerprint: Fingerprint,
    /// `tlsSettings` 原文（pz6c）：btls 指纹握手后回接证书验证用
    /// （allowInsecure/pinned/vcn 语义，见
    /// `xray_tls::client_config::build_server_cert_verifier`）。
    pub security_json: Option<serde_json::Value>,
    /// finalmask TCP 伪装（bd dppv；None/空 manager = 恒等）——TCP 后、TLS 前。
    pub tcpmask: Option<Arc<xray_transport::finalmask::TcpmaskManager>>,
    /// `socketSettings`（bd w5jhf：显式 `receiveBufferSize` 随拨号下发）。
    pub sockopt: xray_transport::sockopt::SocketOptions,
}

/// [`SplitConnector::Reality`] 分支的拨号参数（忽略 URI authority，恒拨 dest）。
///
/// REALITY 握手下沉到 connector 内完成（Go `splithttp/dialer.go::dialContext` 把
/// `reality.UClient` 塞进 dialContext 的同形），其后的 HTTP 客户端、mode 分发与
/// xmux 池与 TLS 路径完全共用一条代码——修前 REALITY 固定走 stream-one 直连路径，
/// 显式 mode 被无视（服务端钉 packet-up 时 400）。
#[derive(Clone)]
pub struct RealityDial {
    pub host: Arc<str>,
    pub port: u16,
    /// 握手配置来源：`handshake_over` 只消费其中的 `security_json`（realitySettings），
    /// 按 `Arc` 共享——connector 每次新建连接都 clone 一次。
    pub settings: Arc<xray_transport::dialer::StreamSettings>,
    pub tcpmask: Option<Arc<xray_transport::finalmask::TcpmaskManager>>,
    pub sockopt: xray_transport::sockopt::SocketOptions,
}

/// TCP 层（dest 恒拨 + 客户端 rcvbuf 语义 + finalmask）——三个 connector 分支共用。
///
/// Go `splithttp/dialer.go:127-134` dialContext 层序：拨 dest（忽略 URI authority）
/// → 客户端 rcvbuf 语义（bd r5j96：缺省**不设置**下行 SO_RCVBUF，交 OS autotune）
/// → finalmask WrapConnClient（首字节 = mask 头）。
async fn dial_masked_tcp(
    host: &str,
    port: u16,
    sockopt: &xray_transport::sockopt::SocketOptions,
    tcpmask: Option<&Arc<xray_transport::finalmask::TcpmaskManager>>,
) -> io::Result<Box<dyn Connection>> {
    let tcp = xray_transport::sockopt::dial_client_tcp((host, port)).await?;
    tcp.set_nodelay(true).ok();
    xray_transport::sockopt::apply_client_dial_rcvbuf(&tcp)?;
    xray_transport::sockopt::apply_explicit_receive_buffer_size(&tcp, sockopt)?;
    match tcpmask {
        Some(m) => xray_transport::finalmask::wrap_conn_client_into_connection(
            m,
            Box::new(TcpConnection::new(tcp)),
        ),
        None => Ok(Box::new(TcpConnection::new(tcp))),
    }
}

/// [`SplitConnector`] 的统一 response 流。满足 hyper-util legacy Client 的
/// Connect bound：`hyper::rt::Read/Write` + legacy `Connection` + Unpin + Send。
///
/// - Rustls 分支原生 `MaybeHttpsStream` 自带 rt traits（转发保留 `connected()` 的 ALPN/HttpInfo
///   元数据）。
/// - Btls 分支 `UConn` 只实现 tokio traits，用 `TokioIo` 桥接。
// 每连接一份（非每包）：`Btls` 变体 1080B 来自 `UConn` 内联 `BtlsConn`——删掉
// `UConnInner` 的 rustls 死变体后最大/次大变体比值超过阈值才触发本 lint，绝对尺寸
// 未变（无新增内存）、交付形态也未变。Box 化会让数据面每次 poll_read/write 多一次
// 间接寻址，不划算（同 `transport.rs` 的 `XhSource`）。
#[allow(clippy::large_enum_variant)]
pub enum SplitStream {
    Rustls(MaybeHttpsStream<DestTcpStream>),
    Btls {
        io: TokioIo<UConn<Box<dyn Connection>>>,
        /// ALPN 协商出 `h2` 时 hyper 须走 HTTP/2（`Connected::negotiated_h2`）。
        alpn_h2: bool,
    },
    /// REALITY 握手后的流（`RealityConnection`：tokio traits，用 `TokioIo` 桥到
    /// hyper rt）。
    Reality(TokioIo<Box<dyn Connection>>),
}

impl TowerService<Uri> for SplitConnector {
    type Error = Box<dyn std::error::Error + Send + Sync>;
    type Future =
        Pin<Box<dyn Future<Output = std::result::Result<SplitStream, Self::Error>> + Send>>;
    type Response = SplitStream;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        match self {
            SplitConnector::Rustls(c) => c.poll_ready(cx),
            SplitConnector::Btls(_) | SplitConnector::Reality(_) => Poll::Ready(Ok(())),
        }
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        match self {
            SplitConnector::Rustls(c) => {
                let fut = c.call(uri);
                Box::pin(async move { Ok(SplitStream::Rustls(fut.await?)) })
            },
            SplitConnector::Btls(dial) => {
                let dial = dial.clone();
                Box::pin(async move {
                    // Go dialContext：TCP 恒拨出站 dest，忽略 URI authority。
                    let conn = dial_masked_tcp(
                        &dial.host,
                        dial.port,
                        &dial.sockopt,
                        dial.tcpmask.as_ref(),
                    )
                    .await?;
                    let conn = xray_tls::utls::u_client(
                        conn,
                        &dial.sni,
                        dial.config.clone(),
                        dial.fingerprint,
                        None,
                        dial.security_json.as_ref(),
                    )
                    .await?;
                    // ALPN 协商结果决定 hyper 的 HTTP 版本（浏览器预设 [h2, http/1.1]）。
                    let alpn_h2 = ConnInterface::negotiated_protocol(&conn).await == "h2";
                    Ok(SplitStream::Btls { io: TokioIo::new(conn), alpn_h2 })
                })
            },
            SplitConnector::Reality(dial) => {
                let dial = dial.clone();
                Box::pin(async move {
                    let conn = dial_masked_tcp(
                        &dial.host,
                        dial.port,
                        &dial.sockopt,
                        dial.tcpmask.as_ref(),
                    )
                    .await?;
                    let conn = xray_reality::register::handshake_over(conn, &dial.settings).await?;
                    Ok(SplitStream::Reality(TokioIo::new(conn)))
                })
            },
        }
    }
}

impl hyper::rt::Read for SplitStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            SplitStream::Rustls(s) => Pin::new(s).poll_read(cx, buf),
            SplitStream::Btls { io, .. } => Pin::new(io).poll_read(cx, buf),
            SplitStream::Reality(io) => Pin::new(io).poll_read(cx, buf),
        }
    }
}

impl hyper::rt::Write for SplitStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            SplitStream::Rustls(s) => Pin::new(s).poll_write(cx, buf),
            SplitStream::Btls { io, .. } => Pin::new(io).poll_write(cx, buf),
            SplitStream::Reality(io) => Pin::new(io).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            SplitStream::Rustls(s) => Pin::new(s).poll_flush(cx),
            SplitStream::Btls { io, .. } => Pin::new(io).poll_flush(cx),
            SplitStream::Reality(io) => Pin::new(io).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            SplitStream::Rustls(s) => Pin::new(s).poll_shutdown(cx),
            SplitStream::Btls { io, .. } => Pin::new(io).poll_shutdown(cx),
            SplitStream::Reality(io) => Pin::new(io).poll_shutdown(cx),
        }
    }
}

impl HttpConnection for SplitStream {
    fn connected(&self) -> Connected {
        match self {
            SplitStream::Rustls(s) => s.connected(),
            SplitStream::Btls { alpn_h2, .. } => {
                let connected = Connected::new();
                if *alpn_h2 { connected.negotiated_h2() } else { connected }
            },
            // REALITY：Go `decideHTTPVersion` 对 reality 恒返回 "2"（h2 优先），且与
            // 直连路径 `dial_reality_stream_one` 的无条件 h2 握手同语义——ALPN 协商
            // 结果不改判（REALITY 指纹可完全不发 ALPN）。
            SplitStream::Reality(_) => Connected::new().negotiated_h2(),
        }
    }
}

/// 构造一次性 body（`Bytes` → `Full<Bytes>` boxed，零拷贝）。
fn make_full_body(b: Bytes) -> ReqBody {
    Full::new(b).map_err(|e: std::convert::Infallible| -> std::io::Error { match e {} }).boxed()
}

/// packet-up POST body：payload + in-flight 名额槽（bd jz351 C4）。
///
/// Go `dialer.go:533-535` 主循环只等 httptrace WroteRequest（请求字节写完），
/// **不等响应**；hyper legacy client 无该回执。hyper 从 body 取走 eos 帧 =
/// payload 全部交给编码器 ⇒ 即时 take 释放名额，泵的名额周转与 RTT 解耦（响应
/// 头何时到达不再影响）。Drop 兜底覆盖「请求取消 / 连接死亡 / 重放后旧 body 被
/// 弃」全路径，幂等；重放路径名额已随首败预释放（瞬态超额 ≤ 重放数，名额只减
/// 不增）。
struct PermitReleaseBody {
    inner: ReqBody,
    slot: PermitSlot,
}

impl PermitReleaseBody {
    fn release(&mut self) {
        self.slot.lock().take();
    }
}

impl Drop for PermitReleaseBody {
    fn drop(&mut self) {
        self.release();
    }
}

impl hyper::body::Body for PermitReleaseBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Bytes>, Self::Error>>> {
        let out = Pin::new(&mut self.inner).poll_frame(cx);
        // eos 判定（bd jz351 C4）：exact-size hint 归零 = 最后一帧已被取走——
        // hyper 对已知 Content-Length 的 body 发完即判 eos，**可能不再 poll 到
        // None**，故不能只等 None；None 兜底保留（unknown-size body）。两处
        // `Option::take` 幂等。
        match &out {
            Poll::Ready(Some(Ok(_))) => {
                if self.inner.size_hint().exact() == Some(0) {
                    self.release();
                }
            },
            Poll::Ready(None) => self.release(),
            _ => {},
        }
        out
    }

    fn is_end_stream(&self) -> bool {
        hyper::body::Body::is_end_stream(&self.inner)
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        hyper::body::Body::size_hint(&self.inner)
    }
}

/// packet-up POST body 构造：有名额槽时包 `PermitReleaseBody`（eos 即释），
/// 否则裸 `Full`（测试路径）。
fn packet_body(payload: Bytes, slot: Option<PermitSlot>) -> ReqBody {
    match slot {
        Some(slot) => PermitReleaseBody { inner: make_full_body(payload), slot }.boxed(),
        None => make_full_body(payload),
    }
}

/// 空 body（GET 请求用）。
fn empty_body() -> ReqBody {
    Full::new(Bytes::new())
        .map_err(|e: std::convert::Infallible| -> std::io::Error { match e {} })
        .boxed()
}

/// 构造流式 body（`Stream<Item=io::Result<Bytes>>` → `StreamBody` boxed）。
///
/// 用于 stream-up / stream-one 的 POST 请求 body。
pub(crate) fn make_stream_body<S>(s: S) -> ReqBody
where
    S: Stream<Item = std::io::Result<Bytes>> + Send + Sync + 'static,
{
    StreamBody::new(s.map_ok(Frame::data)).boxed()
}

/// HTTP 拨号客户端——封装 hyper-util Client + splithttp Config。
///
/// 对应 Go `DefaultDialerClient` struct。线程安全（`Client` 内部带连接池 +
/// `Arc` 计数）。
pub struct DefaultDialerClient {
    /// splithttp 配置引用（用于构造 RequestMeta）。
    pub config: Arc<Config>,
    /// hyper-util 客户端（含连接池 + TLS）。
    pub client: HyperClient,
    /// 连接是否已关闭（任何 IO 错误后置 true，等价 Go `closed` 字段）。
    closed: Arc<AtomicBool>,
    /// 「建连失败」回调（**池层注入**，bd m2mmm 评审 B2）。
    ///
    /// 本次**建连型**请求失败（非 200 / 传输错误）⇒ 通知池层归还取用预约并把
    /// 该 client 标记为不可复用。缺省 = 无（非池化连接不需要）。
    dial_failure: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

/// 每 host 空闲连接上界（bd cgmcj）。hyper-util legacy client 缺省
/// `max_idle_per_host = usize::MAX`（`client.rs:1045`）⇒ 只受 idle timeout 约束，
/// 每个 host 的空闲 fd 数无上界；CDN 出站是「大量不同域名」形态（每个 xmux
/// manager key 一个 host）⇒ 90s 窗口内高并发即 fd 积压点。
///
/// 256MB 机器口径：单条空闲 h2/h1 连接 RSS < 100KiB（TLS 状态 + h2 帧缓冲，
/// 流控窗是信用不是预分配）⇒ 4 × 100KiB = 400KiB/host。取 4：packet-up 的
/// GET(下)/POST(上) 各一条 + 一条 xmux 并发余量，池满即直接关连接（不排队）。
///
/// 内存登记簿锚（bd sgdwm）：xray-core `memory_budget::HYPER_MAX_IDLE_PER_HOST_CONNECTIONS`
/// 与本常量交叉断言；h2 发送缓冲（[`crate::transport::H2_MAX_SEND_BUF_SIZE`]）
/// 单独按连接数入簿。
pub const MAX_IDLE_PER_HOST: usize = 4;

impl DefaultDialerClient {
    /// 创建新客户端。`tls_config` 由调用方（[`crate::dialer`]）从 `stream_settings`
    /// 构造；`dial` 指定 Go 语义：TCP 恒拨出站 `dest`，URL authority 仅作 Host 头；
    /// 域名前置（domain fronting）部署：dest=home.begonia92.top，URL host=sg-argo
    /// （TLS SNI 与 Host 头），与 Go `splithttp/dialer.go::dialContext` 等价。
    ///
    /// `fingerprint` 非空时出站用 btls `u_client` 完成真实浏览器指纹握手
    /// （Go `tls.UClient` 等价）；`None` 保持 hyper-rustls 路径零变化。
    ///
    /// ponytail: hyper-rustls 0.27.9 `with_tls_config` 对预定义 alpn_protocols
    /// 直接 assert panic（builder.rs:61-64 "ALPN protocols should not be
    /// pre-defined"）——`build_client_config` 默认填 `[h2, http/1.1]`
    /// （client_config.rs:188），不清空则非 btls 出站构建即 panic（bd 3ze9，
    /// 448de84d 重构曾误删 clear）。enable_http1+enable_http2 随后覆写为
    /// `[h2, http/1.1]`（builder.rs:346）；用户 alpn 已在 register.rs
    /// decide_http_version 消费（本调用之前）。btls 分支不读
    /// config.alpn_protocols（指纹 ALPN 走模板/显式覆盖），不受影响。
    /// h2 接收窗运行时不可调（无翻倍 API），只能握手前定：窗组 = 静态保底
    /// （`flow_window::client_windows()`；RTT 探针已随 lf51l 删除——阶梯撤掉后它零
    /// 消费者，却让每条代理连接多拨一条可指纹化的一次性 TCP）。
    #[must_use]
    pub fn new(
        config: Arc<Config>,
        mut tls_config: RustlsClientConfig,
        dial: DialTarget,
        fingerprint: Option<Fingerprint>,
        security_json: Option<serde_json::Value>,
        tcpmask: Option<Arc<xray_transport::finalmask::TcpmaskManager>>,
    ) -> Self {
        // SNI 用 tlsSettings.serverName（Go WithDestination 等价：空回退 dest.host）。
        let sni = if dial.sni.is_empty() { dial.host.clone() } else { dial.sni };
        let connector = if let Some(fp) = fingerprint {
            // Go dial.go:138-145：fingerprint 配置时 tls.UClient。TCP 由
            // [`SplitConnector::Btls`] 恒拨 dest 后在 connector 内完成指纹握手。
            SplitConnector::Btls(BtlsDial {
                host: std::sync::Arc::from(dial.host.as_str()),
                port: dial.port,
                sni,
                config: Arc::new(tls_config),
                fingerprint: fp,
                security_json,
                tcpmask,
                sockopt: dial.sockopt,
            })
        } else {
            // clear 只在 rustls 分支（btls 分支不读 config.alpn_protocols，
            // 指纹 ALPN 走模板/显式覆盖）。
            tls_config.alpn_protocols.clear();
            let mut builder =
                HttpsConnectorBuilder::new().with_tls_config(tls_config).https_or_http();
            // TLS SNI 用 tlsSettings.serverName（不参与 TCP 寻址——TCP 恒拨 dest，
            // 见 [`DestTcpConnector`] 文档）。
            if let Ok(sn) = ServerName::try_from(sni) {
                builder = builder.with_server_name_resolver(FixedServerNameResolver::new(sn));
            }
            let https = builder.enable_http1().enable_http2().wrap_connector(DestTcpConnector {
                host: std::sync::Arc::from(dial.host.as_str()),
                port: dial.port,
                tcpmask,
                sockopt: dial.sockopt,
            });
            SplitConnector::Rustls(https)
        };
        Self::with_connector(config, connector)
    }

    /// REALITY 出站客户端（Go `dialContext` 内 `reality.UClient` 等价物）。
    ///
    /// REALITY 握手在 connector 内完成，其后与 TLS 路径共用**同一个** hyper-util
    /// client 装配（h2 窗 / keep-alive / 池参数全同值）⇒ mode 分发与 xmux 池无需
    /// 为 REALITY 另立一套（bd jf0f1）。
    #[must_use]
    pub fn new_reality(config: Arc<Config>, reality: RealityDial) -> Self {
        Self::with_connector(config, SplitConnector::Reality(reality))
    }

    /// hyper-util client 装配（三条 connector 分支共用同一组 h2 窗 / keep-alive /
    /// 池参数）。
    fn with_connector(config: Arc<Config>, connector: SplitConnector) -> Self {
        // （hyper-util 默认值，等价 Go http.Transport.IdleConnTimeout）。pool_timer
        // 必须配，否则 idle_timeout 不生效（hyper-util 已知坑）。
        // bd wz2b C2：hyper-util legacy client h2 全默认（流窗 2MB/连窗 5MB/send
        // 1MB）——packet-up/stream-down 路径下载钉 2MB/RTT（169ms≈11.8MB/s）、上行钉
        // 1MB/RTT。32/32MB 流窗/连窗 + 16MiB send 与 stream-one dialer.rs 同批同值
        // （bd c9oc F-A 流窗 32MB 同步，理由同 dialer.rs；生产 argo xhttp 走本 builder）。
        // 窗组 = 静态保底（RTT 阶梯已撤；探针已删，见 flow_window 模块头）。
        let win = crate::flow_window::client_windows();
        let client = Client::builder(SiteTaskExecutor)
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(Some(Duration::from_secs(90)))
            // 每 host 空闲连接硬上界（bd cgmcj）：缺省 usize::MAX = 无界 fd 积压。
            .pool_max_idle_per_host(MAX_IDLE_PER_HOST)
            .http2_initial_stream_window_size(win.stream_window)
            .http2_initial_connection_window_size(win.connection_window)
            .http2_max_send_buf_size(win.max_send_buf)
            // 下行大帧广告（campaign C1）：SETTINGS_MAX_FRAME_SIZE = 1 MiB，服务端
            // 下行 DATA 按 1 MiB 分帧——帧数 /64，flush 与回填事件同步变疏。
            // 1<<20 = Go http2defaultMaxFrameSize（h2_bundle.go:3477，双重锚定）。
            .http2_max_frame_size(1 << 20)
            // h2 连接级 keep-alive PING：对齐 Go dialer.go http2 分支
            // ReadIdleTimeout = ChromeH2KeepAlivePeriod 45s（net.go:20）；
            // timeout 15s = Go http2.PingTimeout 缺省。对抗 CDN 100s idle 切断
            // （#6554 场景）与 NAT 空闲回收。PING 依赖 timer（Time::Empty 会
            // panic，hyper common/time.rs:37）——须配 .timer()（pool_timer 只管池）。
            .timer(TokioTimer::new())
            // while_idle(true)：病灶场景=纯上传期间 GET 连接纯空闲（下行无数据），
            // hyper-util 缺省只对活跃连接 PING——空闲 GET 恰是最需要 PING 的连接。
            .http2_keep_alive_while_idle(true)
            .http2_keep_alive_interval(crate::transport::H2_KEEP_ALIVE_INTERVAL)
            .http2_keep_alive_timeout(Duration::from_secs(15))
            .build(connector);
        Self {
            config,
            client,
            closed: Arc::new(AtomicBool::new(false)),
            dial_failure: Mutex::new(None),
        }
    }

    /// 连接是否已关闭。
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    /// 安装「建连失败」回调（池层注入，bd m2mmm 评审 B2）。
    ///
    /// 池层（[`crate::mux`]）在 client 入池时安装：本次**建连型**请求失败 ⇒ 归还
    /// 取用预约 + 标记该 client 不可复用（下次取用即剪枝）。
    pub fn set_dial_failure_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        *self.dial_failure.lock() = Some(hook);
    }

    /// 通知「本次建连失败」（非 200 / 传输错误）。
    ///
    /// **只在建连型请求上触发**：拨号时同步等待响应的 POST（stream-up / stream-one）
    /// 与请求构造失败。**不触发**于分包上传（[`Self::post_packet`]）与后台 lazy GET
    /// 失败——那两条路径请求已建连成功，预约由连接关闭释放（否则会误减别人的预约）。
    fn notify_dial_failure(&self) {
        let hook = self.dial_failure.lock().clone();
        if let Some(hook) = hook {
            hook();
        }
    }

    /// 把 [`RequestMeta`] 转换为 `hyper::Request<ReqBody>`，body 用 `Full<Bytes>`。
    ///
    /// 合并多个 cookies 为单个 `Cookie:` header（HTTP/1.1+ 标准）。
    fn build_request(mut meta: RequestMeta) -> Result<Request<ReqBody>> {
        let body = match meta.body.take() {
            Some(b) => make_full_body(b),
            None => empty_body(),
        };
        Self::build_request_with_body(meta, body)
    }

    /// 从 `RequestMeta` + 任意 `ReqBody` 构造 hyper Request。
    ///
    /// [`Self::build_request`] 用 `Full<Bytes>` body 调用此函数；
    /// [`Self::open_stream_uploading`] 用 `StreamBody` body 调用此函数。
    pub(crate) fn build_request_with_body(
        meta: RequestMeta,
        body: ReqBody,
    ) -> Result<Request<ReqBody>> {
        let method = Method::from_bytes(meta.method.as_bytes())
            .map_err(|e| SplitHttpError::InvalidUrl(format!("method {e}")))?;
        let uri: Uri =
            meta.uri.parse().map_err(|e| SplitHttpError::InvalidUrl(format!("uri {e}")))?;

        // h2/2 协议层禁止 Host 作为常规 header——它由 :authority 伪头承载。
        // hyper-util client.rs:300 会按 URI authority 自动补 Host，与 config.host
        // 拼成 `Host: sg-argo...` + `:authority: sg-argo...` 双发。CF argo 隧道
        // 实测对这种双发不响应（vs Go http2 在 wire 上剥 Host，仅发 :authority）。
        // ponytail: 显式去掉 Host header，让 wire 上只走 :authority，对齐 Go。
        let mut builder = Request::builder().method(method.clone()).uri(uri.clone());
        for (name, value) in meta.headers.iter() {
            if name.eq_ignore_ascii_case("Host") {
                continue;
            }
            builder = builder.header(name.as_str(), value.as_str());
        }
        if !meta.cookies.is_empty() {
            let cookie_str =
                meta.cookies.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; ");
            builder = builder.header("Cookie", cookie_str.as_str());
        }
        builder.body(body).map_err(|e| SplitHttpError::InvalidUrl(format!("body {e}")))
    }

    /// 打开 stream（stream-down / 一次性 POST body）。
    ///
    /// - `body = None` → GET（stream-down，下载流）
    /// - `body = Some` → POST/PUT/etc.（一次性 body 上传，等响应）
    ///
    /// 返回 `(下载流, remote_addr, local_addr)`。
    ///
    /// **streaming body** 请用 [`Self::open_stream_uploading`]。
    ///
    /// GET 分支（`body = None`）**发出即返回**（lazy reader，对齐 Go gotConn+
    /// `WaitReadCloser` 语义）；`remote/local_addr` 仅 POST 分支可得 `HttpInfo`
    /// （GotConn 等价物），GET 分支恒为 `0.0.0.0:0` 占位（不致命，仅日志用）。
    ///
    /// # Errors
    /// - [`SplitHttpError::Hyper`]：拨号 / TLS / HTTP 协议错误（POST 分支同步报； GET 分支读端以
    ///   EOF/`io::Error` 呈现）
    /// - [`SplitHttpError::BadStatus`]：非 200 响应（仅 POST 分支；GET 分支非 200 记日志 + 读端
    ///   EOF，对齐 Go `"unexpected status"` 分支）
    pub async fn open_stream(
        &self,
        base_uri: &str,
        session_id: &str,
        body: Option<Vec<u8>>,
        close: Option<CloseSignal>,
    ) -> Result<(DownloadBody, SocketAddr, SocketAddr)> {
        let is_get = body.is_none();
        // 请求构造失败 ⇒ 拨号中止 ⇒ 预约无处释放（dialer 不会装 set_on_close）⇒ 通知池层。
        let meta = self.config.build_stream_request_meta(base_uri, session_id, body).inspect_err(
            |_| {
                self.notify_dial_failure();
            },
        )?;
        let req = Self::build_request(meta).inspect_err(|_| {
            self.notify_dial_failure();
        })?;

        if is_get {
            // stream-down GET：发出即返回。server 端（Go 26.9.9 hub `SetFlushNext`）
            // 把 GET 响应头缓冲到首块下行数据，而下行数据依赖上传侧到达；
            // packet-up/stream-up 的 POST 上传任务在 GET 返回后才 spawn——旧实现
            // 同步 `request().await` 等响应头会环形死锁，dial 挂到外层超时。
            let reader = spawn_h2_lazy_reader(self.closed.clone(), self.client.clone(), req, close);
            let placeholder = SocketAddr::from(([0, 0, 0, 0], 0));
            return Ok((reader, placeholder, placeholder));
        }

        // body = Some（一次性 POST）：对齐 Go `PostPacket`，同步等响应。
        let resp = self.client.request(req).await.map_err(|e| {
            self.closed.store(true, Ordering::Relaxed);
            // 传输错误 ⇒ 拨号中止 ⇒ 归还取用预约（否则幽灵预约滞留，bd m2mmm 评审 B2）。
            self.notify_dial_failure();
            SplitHttpError::Hyper(e.to_string())
        })?;

        if resp.status() != StatusCode::OK {
            // 读 status 后丢弃 body（drain）
            let status = resp.status();
            let _ = resp.into_body().collect().await;
            // 非 200 ⇒ 拨号中止 ⇒ 归还取用预约 + 标记 client 不可复用。
            self.notify_dial_failure();
            return Err(SplitHttpError::BadStatus(status.as_u16()));
        }

        let remote = resp
            .extensions()
            .get::<HttpInfo>()
            .map(HttpInfo::remote_addr)
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
        let local = resp
            .extensions()
            .get::<HttpInfo>()
            .map(HttpInfo::local_addr)
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));

        let stream = BodyDataStream::new(resp.into_body()).map_err(hyper_err_to_io);
        Ok((download_body(stream), remote, local))
    }

    /// 打开 streaming 上传流（stream-up / stream-one mode）。
    ///
    /// - `upload_only = true` → stream-up：POST streaming body 后不等响应（fire-and-forget 上传）。
    ///   配合独立的 GET 下载流（调用方另行 [`Self::open_stream`]`(body=None)` 拿下载流）。
    /// - `upload_only = false` → stream-one：POST streaming body 并等响应流（全双工）。
    ///
    /// 对应 Go `DefaultDialerClient.OpenStream(ctx, url, sessionId, body, uploadOnly)` 的 POST
    /// 分支。
    ///
    /// # Errors
    /// - [`SplitHttpError::Hyper`]：拨号 / TLS / HTTP 协议错误
    /// - [`SplitHttpError::BadStatus`]：非 200 响应（仅 `upload_only=false` 时检查）
    pub async fn open_stream_uploading<S>(
        &self,
        base_uri: &str,
        session_id: &str,
        body_stream: S,
        upload_only: bool,
    ) -> Result<(Option<DownloadBody>, SocketAddr, SocketAddr)>
    where
        S: Stream<Item = std::io::Result<Bytes>> + Send + Sync + 'static,
    {
        // 1. 构造 RequestMeta（body 用空 Vec 占位走 POST 分支，实际 body 由 StreamBody 提供）
        let mut meta = self
            .config
            .build_stream_request_meta(base_uri, session_id, Some(Vec::new()))
            .inspect_err(|_| {
                self.notify_dial_failure();
            })?;
        // body 不在 RequestMeta，清空（避免 Vec 与 BoxBody 语义混淆）
        meta.body = None;

        // H7：padding 注入只在 build_stream_request_meta 内做一次（Go config.go:323-350
        // FillStreamRequest 单次 ApplyXPaddingToRequest）。此前这里再次 apply，
        // append 语义导致 wire 上双 Referer / 双 query x_padding。

        // 2. 构造 hyper Request，body 用 StreamBody
        let streaming_body = make_stream_body(body_stream);
        let mut req = Self::build_request_with_body(meta, streaming_body).inspect_err(|_| {
            self.notify_dial_failure();
        })?;
        // bd biuu5：明文 h1 流式上传必须带 `Connection: close`（Go dialer.go
        // `DisableKeepAlives: true` 等价）。Go h1 服务端未 EnableFullDuplex——未
        // 读完请求体不写响应，而 xhttp 上传体是永不结束的 chunked 流，keep-alive
        // 请求下两端互等；`close` 使 Go 跳过 discard-request-body 直接写响应
        // （位级取证 reports/audit-2026-10-28/parity-s1-wire.md §4 F2）。
        // 仅明文路径加：hyper-util legacy client 明文只走 h1（无 h2c），scheme
        // =http 即明文 h1；TLS 路径（scheme=https）协商 h2 时 Connection 属非法
        // 头且 h2 双向全通，不加。
        if req.uri().scheme_str() == Some("http") {
            req.headers_mut().insert(
                hyper::header::CONNECTION,
                hyper::header::HeaderValue::from_static("close"),
            );
        }

        // 3. 发送请求
        let resp = self.client.request(req).await.map_err(|e| {
            self.closed.store(true, Ordering::Relaxed);
            // 传输错误 ⇒ 拨号中止 ⇒ 归还取用预约（bd m2mmm 评审 B2）。
            self.notify_dial_failure();
            SplitHttpError::Hyper(e.to_string())
        })?;

        let remote = resp
            .extensions()
            .get::<HttpInfo>()
            .map(HttpInfo::remote_addr)
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
        let local = resp
            .extensions()
            .get::<HttpInfo>()
            .map(HttpInfo::local_addr)
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));

        if upload_only {
            // stream-up：主路径立即返回，响应体后台丢弃（Go client.go uploadOnly
            // 分支把 io.Copy(io.Discard, resp.Body) 放 goroutine）。stream-up 的
            // POST 响应体是永不结束的 SSE/keepalive 流（服务端每
            // scStreamUpServerSecs 推一次 X-padding），inline await 会把 dial
            // 永久挂死（bd 43lut）；且 collect() 会把 padding 持续堆进内存，
            // 必须逐帧丢弃。
            spawn_upload_body_drain(resp.into_body());
            Ok((None, remote, local))
        } else {
            // stream-one：检查 200 + 返回 body stream
            if resp.status() != StatusCode::OK {
                let status = resp.status();
                let _ = resp.into_body().collect().await;
                // 非 200 ⇒ 拨号中止 ⇒ 归还取用预约 + 标记 client 不可复用
                // （bd m2mmm 评审 B2：失败路径不释放预约 ⇒ 幽灵预约永久滞留）。
                self.notify_dial_failure();
                return Err(SplitHttpError::BadStatus(status.as_u16()));
            }
            Ok((
                Some(download_body(BodyDataStream::new(resp.into_body()).map_err(hyper_err_to_io))),
                remote,
                local,
            ))
        }
    }

    /// 发送单个上传分包（packet-up mode）。
    ///
    /// 构造 POST 请求（method 由 [`Config::normalized_uplink_http_method`] 决定），
    /// 请求体携带 in-flight 名额槽：hyper 取走 body eos 帧（payload 全部交给编码
    /// 器，≈ Go httptrace WroteRequest）即释名额并立即返回 200 校验结果，响应体
    /// drain 移交后台（`spawn_post_body_drain`）。body 完整发送（非 streaming）。
    ///
    /// GOAWAY / 连接级错误后重放一次（Go dffc7ada：packet-up 请求定义
    /// `Request.GetBody` 使 h2 可重放）。body 是内存 `Vec<u8>`，请求天然可重产
    /// （`meta.clone()` + 重新 `build_request` = Go `GetBody` 新 reader），重放仅限
    /// 连接级失败（`is_closed`/`is_incomplete_message`），HTTP 层错误（非 200）
    /// 不重放——与 Go `shouldRetryRequest`+`canRetryError`（x/net http2
    /// transport_common.go:328-368）同界。hyper-util 已内置重试"复用连接上未启动
    /// 即被取消"的请求（legacy client.rs:252-269，`retry_canceled_requests` 默认
    /// 开）；此处补的是它不覆盖的窗口：新连接拨出后 / 响应头到达前连接死亡。
    /// REFUSED_STREAM 重放（Go canRetryError StreamError 分支）未做：hyper
    /// `h2_reason` 为 `pub(super)` 不可达，且 splithttp server 侧不产生该错误。
    ///
    /// # Errors
    /// - [`SplitHttpError::Hyper`]：拨号 / TLS / HTTP 协议错误（重放后再失败）
    /// - [`SplitHttpError::BadStatus`]：非 200 响应
    pub async fn post_packet(
        &self,
        base_uri: &str,
        session_id: &str,
        seq_str: &str,
        payload: Bytes,
        permit_slot: Option<PermitSlot>,
    ) -> Result<()> {
        let mut meta =
            self.config.build_packet_request_meta(base_uri, session_id, seq_str, payload)?;
        let body = packet_body(meta.body.take().unwrap_or_default(), permit_slot.clone());
        match self.client.request(Self::build_request_with_body(meta.clone(), body)?).await {
            Ok(resp) => return Self::post_packet_finish(resp).await,
            Err(e) if is_packet_replayable(&e) => {
                crate::hot_log!(
                    DEBUG,
                    "error={e} seq={seq_str} packet-up request failed on connection level, replaying once (GetBody)"
                );
            },
            Err(e) => {
                self.closed.store(true, Ordering::Relaxed);
                return Err(SplitHttpError::Hyper(e.to_string()));
            },
        }
        // 重放：新 body 引用同一 slot——名额已随首败的 body Drop 预释放，此处
        // eos/Drop take 幂等空操作（名额守恒，见 [`PermitReleaseBody`] 文档）。
        let body = packet_body(meta.body.take().unwrap_or_default(), permit_slot);
        match self.client.request(Self::build_request_with_body(meta, body)?).await {
            Ok(resp) => Self::post_packet_finish(resp).await,
            Err(e) => {
                self.closed.store(true, Ordering::Relaxed);
                Err(SplitHttpError::Hyper(e.to_string()))
            },
        }
    }

    /// packet-up 响应收尾：200 校验即时返回，body drain 移交后台（bd jz351 C4）。
    ///
    /// 旧实现 inline `collect().await` = 名额持有期覆盖响应收尾（上行 4MB/RTT 的
    /// 根因之一）。现名额已在 body eos 释放，此处只剩错误语义：非 200 即报（泵
    /// 收割终止上传，时序对齐 Go `client.Do` 在 goroutine 内完成）；drain 后台
    /// 自终（hyper-util 要求消费 body 才回池连接；packet-up 响应 ≤1KB padding /
    /// 错误页，连接死亡或 EOF 即退出）。
    async fn post_packet_finish(resp: http::Response<hyper::body::Incoming>) -> Result<()> {
        let status = resp.status();
        spawn_post_body_drain(resp.into_body());
        if status != StatusCode::OK {
            return Err(SplitHttpError::BadStatus(status.as_u16()));
        }
        Ok(())
    }
}

/// packet-up POST 响应体的后台丢弃任务（Go `client.go:101-119` `io.Copy(io.Discard,
/// resp.Body)` goroutine 等价）。不持名额、无取消句柄需求：响应收完 / 连接死亡即退出。
fn spawn_post_body_drain(body: hyper::body::Incoming) {
    #[allow(
        clippy::disallowed_methods,
        reason = "②豁免（bd kwevg · §3.5.6）：数据面泵（坑约束⑫）——packet-up 响应体后台 drain；响应收完即自终，连接死亡报错退出，不迁托管口"
    )]
    tokio::spawn(async move {
        let mut body = body;
        while let Some(frame) = body.frame().await {
            if let Err(e) = frame {
                // drain 失败是连接回收卫生问题（真错误已由 post_packet 返回值 /
                // 泵收割留痕），DEBUG 级避免连接关闭期刷屏（u0pe2 口径）。
                crate::hot_log!(DEBUG, "error={e} packet-up response drain");
                break;
            }
        }
    });
}

/// `hyper::Error` → `std::io::Error`（h2 body 流转发用）。
pub(crate) fn hyper_err_to_io(e: hyper::Error) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

/// stream-up POST 响应体的后台丢弃任务（Go `io.Copy(io.Discard, resp.Body)`
/// goroutine 等价）。响应体永不主动结束（SSE keepalive），连接死亡或服务端
/// 关闭会话时读端报错/EOF，任务自然退出。
fn spawn_upload_body_drain(body: hyper::body::Incoming) {
    #[allow(
        clippy::disallowed_methods,
        reason = "②豁免（bd kwevg · §3.5.6）：数据面逐包泵（坑约束⑫零改动红线）——stream-up 上传响应体后台丢弃任务；随请求体 EOF/连接断开自终，停机不拆在途泵，不迁托管口"
    )]
    tokio::spawn(async move {
        let mut body = body;
        while let Some(frame) = body.frame().await {
            if let Err(e) = frame {
                // 上传响应体读失败 = 上行流断，一次性留痕（随即 break；u0pe2）。
                crate::hot_log!(tracing::Level::WARN, "error={e} stream-up upload response drain");
                break;
            }
        }
    });
}

/// packet-up 重放资格判定（Go `canRetryError`，x/net http2 transport_common.go:
/// 360-368）。legacy Client 的错误把 `hyper::Error` 挂在 `source()` 链上：
/// - hyper `is_closed`：连接在请求派发前死亡 / pool 关闭（≈ `errClientConnUnusable`）
/// - hyper `is_incomplete_message`：响应头到达前连接断（GOAWAY 后断连的表现）
/// - h2 cause `is_go_away`：GOAWAY 收到且本流未处理（≈ `errClientConnGotGoAway`）
/// - h2 cause `is_reset` + `REFUSED_STREAM`：服务端明示未处理（Go StreamError 分支）
///
/// 拨号/TLS 失败（`is_connect`）与 HTTP 语义错误（非 200 / body 错误）一律不
/// 重放——packet-up 每包一条 UDP 报文，非"确定未被处理"的失败重放会双投。
fn is_packet_replayable(e: &hyper_util::client::legacy::Error) -> bool {
    if e.is_connect() {
        return false;
    }
    let mut src: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(s) = src {
        if let Some(he) = s.downcast_ref::<hyper::Error>() {
            if he.is_closed() || he.is_incomplete_message() {
                return true;
            }
            let mut hsrc: Option<&(dyn std::error::Error + 'static)> = Some(he);
            while let Some(hs) = hsrc {
                if let Some(h2e) = hs.downcast_ref::<h2::Error>() {
                    if h2e.is_reset() {
                        return h2e.reason() == Some(h2::Reason::REFUSED_STREAM);
                    }
                    return h2e.is_go_away();
                }
                hsrc = hs.source();
            }
        }
        src = s.source();
    }
    false
}

/// stream-down GET 的 lazy 读端（对齐 Go `WaitReadCloser` 语义，与 h3
/// `spawn_h3_lazy_reader` 同构）。
///
/// dial 调用方不被响应头阻塞：spawn 的后台任务持有响应 future——200 则把 body
/// 块转发进 channel；非 200 仅记日志并结束（读端 EOF，对齐 Go `"unexpected
/// status"` 分支）；请求错误则 `closed` 置位 + EOF。
///
/// `close` 信号到达（[`crate::connection::SplitConn`] drop → 上游连接关闭）即
/// 放弃 GET——drop 请求/响应 future：hyper 将该连接按不可复用处理（h1 关 TCP、
/// h2 发 RST_STREAM），服务端据此终止 GET 并清理会话。对齐 Go
/// `splitConn.onClose → reader.Close()`；缺失此传播时服务端 GET/会话/桥接链
/// 全部永挂（bd s10 fd 泄漏根因）。
fn spawn_h2_lazy_reader(
    closed: Arc<AtomicBool>,
    client: HyperClient,
    req: Request<ReqBody>,
    close: Option<CloseSignal>,
) -> DownloadBody {
    let (tx, rx) = mpsc::channel::<std::io::Result<Bytes>>(8);
    let mut close_fut: Pin<Box<dyn Future<Output = ()> + Send>> = match close {
        Some(rx) => Box::pin(async move {
            let _ = rx.await;
        }),
        None => Box::pin(std::future::pending()),
    };
    #[allow(
        clippy::disallowed_methods,
        reason = "②豁免（bd kwevg · §3.5.6）：数据面逐包泵（坑约束⑫零改动红线）——h2 懒读任务（GET 响应头 + body 流转发）；随 body 流 EOF/连接断开自终，停机不拆在途泵，不迁托管口"
    )]
    tokio::spawn(async move {
        tokio::select! {
            _ = &mut close_fut => (),
            result = client.request(req) => {
                match result {
                    Ok(resp) if resp.status() == StatusCode::OK => {
                        let mut chunks =
                            BodyDataStream::new(resp.into_body()).map_err(hyper_err_to_io);
                        loop {
                            tokio::select! {
                                _ = &mut close_fut => return,
                                chunk = chunks.try_next() => {
                                    match chunk {
                                        Ok(Some(chunk)) => {
                                            if tx.send(Ok(chunk)).await.is_err() {
                                                return; // 接收端 drop，结束
                                            }
                                        }
                                        Ok(None) => return,
                                        Err(e) => {
                                            let _ = tx.send(Err(e)).await;
                                            return;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Ok(resp) => {
                        crate::hot_log!(DEBUG, "status={} unexpected GET status", resp.status());
                    }
                    Err(e) => {
                        closed.store(true, Ordering::Relaxed);
                        // GET 失败 = 下载腿死，一次性留痕（任务随即 return；u0pe2）。
                        crate::hot_log!(tracing::Level::WARN, "error={e} GET request failed");
                    }
                }
            }
        }
    });
    download_body(ReceiverStream::new(rx))
}

#[cfg(test)]
mod tests {
    // 单元测试见 tests/mock_server.rs（mock HTTP server 端到端验证）。
    // 这里仅放与 hyper-util 配置相关的轻量断言。

    use super::*;

    /// C4 名额槽守恒（bd jz351）：eos 释放 + 重复 release + Drop 兜底，名额恰好
    /// 回到 semaphore 一次（`Option::take` 幂等）。
    #[tokio::test]
    async fn permit_slot_releases_exactly_once_across_eos_and_drop() {
        let sem = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = sem.clone().acquire_owned().await.unwrap();
        let slot: PermitSlot = Arc::new(parking_lot::Mutex::new(Some(permit)));
        let mut body = PermitReleaseBody {
            inner: make_full_body(Bytes::from_static(b"payload")),
            slot: Arc::clone(&slot),
        };
        assert!(slot.lock().is_some(), "构造后名额应在槽内");
        body.release(); // eos 帧被取走（poll_frame 内触发同款路径）
        assert!(slot.lock().is_none(), "eos 释放后槽应空");
        body.release(); // 重复触发（None 分支/Drop 竞争）
        drop(body); // Drop 兜底再触发
        assert_eq!(sem.available_permits(), 1, "名额恰好释放一次（守恒）");
    }

    /// h2 keep-alive PING 接线（wp9o 形态：hyper-util legacy Builder 无配置
    /// getter——断言常量锚定 Go ChromeH2KeepAlivePeriod=45s（net.go:20）+
    /// setter 链可调用；不 build 不拨号）。
    #[test]
    fn h2_keep_alive_wired_at_45s() {
        assert_eq!(crate::transport::H2_KEEP_ALIVE_INTERVAL, Duration::from_secs(45));
        let _builder = Client::builder(TokioExecutor::new())
            .http2_keep_alive_interval(crate::transport::H2_KEEP_ALIVE_INTERVAL)
            .http2_keep_alive_timeout(Duration::from_secs(15));
    }

    /// 8780187e 防回档钉子（wp9o 形态：Builder 无 getter——断言常量值 + setter
    /// 链可调用；不 build 不拨号）：h2 初始流窗/连窗 32MB + 每流 send buf
    /// 16MiB（bd wz2b C2 上行钉 / bd c9oc F-A 在途平台钉，argo xhttp 增益）。
    /// 削弱常量 = 本测试红；builder 回退内联字面量 = 常量失引用，clippy dead_code 红。
    /// bd rjzw2：这些常量现在恒为定窗结果（RTT 阶梯已撤）——不随 RTT 变见
    /// `h2_windows_do_not_follow_rtt`。
    #[test]
    fn h2_window_pins_match_wz2b_c9oc() {
        assert_eq!(
            crate::transport::H2_INITIAL_STREAM_WINDOW,
            32 * 1024 * 1024,
            "流窗回档 <32MB：bd c9oc F-A 在途平台跌回 ~10MB 钉，argo 下行必劣化"
        );
        assert_eq!(
            crate::transport::H2_INITIAL_CONNECTION_WINDOW,
            32 * 1024 * 1024,
            "连窗不得低于流窗（bd c9oc F-A：低于即另成钉）"
        );
        assert_eq!(
            crate::transport::H2_MAX_SEND_BUF_SIZE,
            16 * 1024 * 1024,
            "send buf 回档 1MB：上行钉 1MB/RTT（bd wz2b）"
        );
        let _builder = Client::builder(TokioExecutor::new())
            .http2_initial_stream_window_size(crate::transport::H2_INITIAL_STREAM_WINDOW)
            .http2_initial_connection_window_size(crate::transport::H2_INITIAL_CONNECTION_WINDOW)
            .http2_max_send_buf_size(crate::transport::H2_MAX_SEND_BUF_SIZE);
    }

    /// 撤阶梯防回档（33bacd22 曾把 CDN 边缘 RTT 当端到端 RTT 用，8MB send_buf
    /// / 0.2s ≈ 40MB/s 直接成为吞吐上限，实测 35MB/s）：定窗函数不再收 RTT，
    /// 窗组恒等于静态保底。阶梯若借尸还魂 = 本测试红（签名编译不过）。
    #[test]
    fn h2_windows_are_static_fallback() {
        assert_eq!(crate::flow_window::client_windows(), crate::flow_window::CLIENT_FALLBACK);
    }

    /// bd r5j96：完整 TCP connector（[`DestTcpConnector`] = dial_client_tcp +
    /// apply_client_dial_rcvbuf）走完后，底层 socket 的 SO_RCVBUF 必须是**内核缺省
    /// 量级**——缺省两平台均**不设置** SO_RCVBUF（显式 setsockopt 在两平台都是
    /// 「关掉接收窗 autotune 并把窗钉在请求值」：Windows 关 Winsock autotune；
    /// Linux 会被 rmem_max 钳到 208KB 并锁 autotune）。
    ///
    /// 判据用**对照差值**而非绝对阈值：单看「< 4MB」在 Linux 上恒真（显式 4MB
    /// 被 rmem_max 钳到 425984，仍 < 4MB），区分不出「没设」与「设了但被钳制」。
    /// 故与「同平台显式设 4MB」的对照 socket 比——两者必须不同。
    ///
    /// ⚠️ 原 1f43481b 防回档锁（>= 4MB）已由 bd r5j96 推翻：4MB 缺省自身即锁窗源
    /// （Linux 比不设更差）。该锁的治本方案（读循环排水模式）另立 bd cna1g。
    #[tokio::test]
    async fn dest_connector_does_not_pin_recvbuf() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let mut connector = DestTcpConnector {
            host: std::sync::Arc::from("127.0.0.1"),
            port,
            tcpmask: None,
            sockopt: Default::default(),
        };
        let uri: Uri = "http://127.0.0.1/xh/".parse().unwrap();
        let stream = connector.call(uri).await.unwrap();
        // DestTcpStream(TokioIo<Box<dyn Connection>>)：取内层连接克隆裸 socket 回读
        // （测试子模块可见私有字段；raw_tcp_clone 经 Box 透传到 TcpConnection 的 dup）。
        let conn = stream.0.into_inner();
        let tcp = conn.raw_tcp_clone().expect("connector 无 tcpmask 时产物应是 TcpConnection");
        drop(conn);
        accept.await.unwrap();
        let got = socket2::SockRef::from(&tcp).recv_buffer_size().unwrap();
        // 对照：同平台显式设 4MB 后的回读（Windows 4194304 / Linux 425984）。
        let ctrl = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .unwrap();
        ctrl.set_recv_buffer_size(4 * 1024 * 1024).unwrap();
        let explicit_4mb = ctrl.recv_buffer_size().unwrap();
        assert_ne!(
            got, explicit_4mb,
            "bd r5j96：缺省不得钉 SO_RCVBUF（须保留 OS autotune）: got={got} explicit_4mb={explicit_4mb}"
        );
    }
    #[test]
    fn build_request_basic_get() {
        let meta = RequestMeta {
            method: "GET".into(),
            uri: "https://example.com/ws/sess".into(),
            headers: vec![("User-Agent".into(), "test".into())],
            cookies: vec![],
            body: None,
        };
        let req = DefaultDialerClient::build_request(meta).unwrap();
        assert_eq!(req.method(), Method::GET);
        assert_eq!(req.uri().path(), "/ws/sess");
        assert_eq!(req.headers().get("user-agent").unwrap(), "test");
    }

    #[test]
    fn build_request_post_with_body_and_cookies() {
        let meta = RequestMeta {
            method: "POST".into(),
            uri: "https://example.com/ws/sess/0".into(),
            headers: vec![],
            cookies: vec![("k1".into(), "v1".into()), ("k2".into(), "v2".into())],
            body: Some(bytes::Bytes::from_static(b"payload")),
        };
        let req = DefaultDialerClient::build_request(meta).unwrap();
        assert_eq!(req.method(), Method::POST);
        // 多 cookie 合并为单个 Cookie header
        assert_eq!(req.headers().get("cookie").unwrap(), "k1=v1; k2=v2");
    }

    #[test]
    fn build_request_invalid_method_rejected() {
        let meta = RequestMeta {
            method: "BAD METHOD".into(),
            uri: "https://example.com/".into(),
            headers: vec![],
            cookies: vec![],
            body: None,
        };
        let err = DefaultDialerClient::build_request(meta).unwrap_err();
        assert!(matches!(err, SplitHttpError::InvalidUrl(_)));
    }

    #[test]
    fn make_full_body_and_empty_body_compile() {
        // 编译时验证：Full + BoxBody 类型转换正确
        let _b1: ReqBody = make_full_body(bytes::Bytes::from_static(b"hello"));
        let _b2: ReqBody = empty_body();
    }

    #[test]
    fn make_stream_body_accepts_bytes_stream() {
        use futures_util::stream;
        let s = stream::iter(vec![Ok(Bytes::from_static(b"a")), Ok(Bytes::from_static(b"b"))]);
        let _b: ReqBody = make_stream_body(s);
    }
    // ── dffc7ada：packet-up GetBody 重放（mock h2+TLS，断言重放调用）──

    fn self_signed_cert()
    -> (rustls_pki_types::CertificateDer<'static>, rustls_pki_types::PrivateKeyDer<'static>) {
        let params =
            rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).expect("rcgen params");
        let key_pair = rcgen::KeyPair::generate().expect("rcgen keypair");
        let cert = params.self_signed(&key_pair).expect("rcgen self_signed");
        (
            rustls_pki_types::CertificateDer::from(cert.der().to_vec()),
            rustls_pki_types::PrivateKeyDer::Pkcs8(key_pair.serialize_der().into()),
        )
    }

    fn server_tls(
        cert: rustls_pki_types::CertificateDer<'static>,
        key: rustls_pki_types::PrivateKeyDer<'static>,
    ) -> rustls::ServerConfig {
        let mut cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("server cert");
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        cfg
    }

    fn client_tls(cert: rustls_pki_types::CertificateDer<'static>) -> RustlsClientConfig {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).expect("add cert");
        RustlsClientConfig::builder().with_root_certificates(roots).with_no_client_auth()
    }

    /// 响应收尾：驱动连接把帧刷出。直接 drop Connection 会未 flush 即断 TLS，
    /// 客户端只见 EOF（hyper UnexpectedEof）而收不到任何帧。
    async fn drain_h2_conn(
        conn: &mut h2::server::Connection<
            tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
            bytes::Bytes,
        >,
    ) {
        let _ = tokio::time::timeout(std::time::Duration::from_millis(300), conn.accept()).await;
    }

    /// h2 mock（单连接两流）：流 1 回 REFUSED_STREAM（Go `canRetryError`
    /// StreamError 分支——服务端明示"本流未处理"，唯一可重放的流级错误），
    /// 同一连接上的流 2（即重放请求）回 200。
    ///
    /// 为什么重放必须落在同一条连接：Go x/net/http2 Transport 对 REFUSED_STREAM
    /// 的重试走 `roundTrip` 循环重新 `connForRequest`——被拒连接并未死亡，健康
    /// 连接直接复用。旧 mock 在 send_reset 后立即 drop 连接，hyper-util 池把
    /// 重放请求派发给"已 idle 但对端已关"的连接 1，竞争连接关闭即得
    /// `Err(SendRequest)`（CI Linux/macOS 确定性挂，Windows 因 RST 刷出竞态
    /// 挂 ignore）——那是 mock 的非协议行为，不是客户端缺陷。连接保活后三个
    /// 平台行为一致且确定性。
    async fn mock_h2_refuse_then_ok(
        listener: &tokio::net::TcpListener,
        tls: std::sync::Arc<tokio_rustls::TlsAcceptor>,
    ) {
        let (tcp, _) = listener.accept().await.expect("mock conn accept");
        let tls_stream = tls.accept(tcp).await.expect("mock tls accept");
        let mut conn = h2::server::handshake(tls_stream).await.expect("mock h2 handshake");
        if let Some(Ok((_req, mut respond))) = conn.accept().await {
            respond.send_reset(h2::Reason::REFUSED_STREAM);
            // 保活等待重放流（同连接流 2）→ 200。
            if let Some(Ok((_req2, mut respond2))) = conn.accept().await {
                let resp = http::Response::builder().status(StatusCode::OK).body(()).unwrap();
                let _ = respond2.send_response(resp, true);
                drain_h2_conn(&mut conn).await;
                return;
            }
        }
        panic!("mock expected 2 streams on one connection (refused + replay)");
    }

    /// 防回退（bd 3ze9）：hyper-rustls 0.27.9 `with_tls_config` 对非空
    /// alpn_protocols 直接 assert panic（builder.rs:61-64）。448de84d 重构误删
    /// `alpn_protocols.clear()` 后，生产出站（build_client_config 默认填
    /// `[h2, http/1.1]`）在 DefaultDialerClient::new 构建阶段即 panic——
    /// 当时测试样板 client_tls() 恰好空 alpn，掩盖了回归。本测试传入非空
    /// alpn：clear 在位则构建成功（enable_http1/2 随后覆写），clear 缺失
    /// 则 with_tls_config assert 即炸。
    #[test]
    fn new_with_predefined_alpn_builds_without_panic() {
        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
        let (cert, _key) = self_signed_cert();
        let mut tls = client_tls(cert);
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let _c = DefaultDialerClient::new(
            Arc::new(Config::default()),
            tls,
            DialTarget {
                host: "127.0.0.1".into(),
                port: 0,
                sni: String::new(),
                sockopt: Default::default(),
            },
            None,
            None,
            None,
        );
    }

    // 503 对照测试锁定"HTTP 错误不重放"，重放资格判定 is_packet_replayable 与
    // Go shouldRetryRequest 逐分支对齐（见其文档）。本测试原 Windows ignore
    // （mock RST 刷出竞态）已随 mock 重构移除：连接不再关闭，无竞态窗口。
    #[tokio::test]
    async fn post_packet_replays_after_h2_stream_error() {
        // workspace feature unification 可能双 CryptoProvider 并存，
        // rustls 进程级自动裁决 panic；显式安装（幂等容忍重复）。
        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
        let (cert, key) = self_signed_cert();
        let tls = std::sync::Arc::new(tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(
            server_tls(cert.clone(), key),
        )));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        // 单连接串行两流：流 1 = REFUSED_STREAM（可重放流错误），流 2 = 重放命中（200）。
        let l = listener;
        let tls2 = std::sync::Arc::clone(&tls);
        let server = tokio::spawn(async move {
            mock_h2_refuse_then_ok(&l, tls2).await;
        });

        let config = Arc::new(Config::default());
        let c = std::sync::Arc::new(DefaultDialerClient::new(
            config,
            client_tls(cert),
            DialTarget {
                host: "127.0.0.1".into(),
                port,
                sni: "127.0.0.1".into(),
                sockopt: Default::default(),
            },
            None,
            None,
            None,
        ));

        let base = format!("https://127.0.0.1:{port}/");
        let cc = std::sync::Arc::clone(&c);
        let pp = tokio::spawn(async move {
            cc.post_packet(&base, "sess", "0", bytes::Bytes::from_static(b"hello xray"), None).await
        });

        let result = tokio::time::timeout(std::time::Duration::from_secs(10), pp)
            .await
            .expect("post_packet must not hang")
            .expect("join");
        assert!(result.is_ok(), "REFUSED_STREAM 后重放的 post_packet 必须成功: {result:?}");
        server.await.expect("mock server");
        assert!(!c.closed.load(Ordering::Relaxed), "重放成功后 closed 不得置位");
    }

    #[tokio::test]
    async fn post_packet_http_error_does_not_replay() {
        // 非 200 是 HTTP 语义错误：不重放（服务端只被连一次）。
        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
        let (cert, key) = self_signed_cert();
        let tls = std::sync::Arc::new(tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(
            server_tls(cert.clone(), key),
        )));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let tls2 = std::sync::Arc::clone(&tls);
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let tls_stream = tls2.accept(tcp).await.expect("tls accept");
            let mut conn = h2::server::handshake(tls_stream).await.expect("handshake");
            if let Some(Ok((_req, mut respond))) = conn.accept().await {
                let resp = http::Response::builder()
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .body(())
                    .unwrap();
                let _ = respond.send_response(resp, true);
                let _ = tokio::time::timeout(std::time::Duration::from_millis(300), conn.accept())
                    .await;
            }
        });

        let config = Arc::new(Config::default());
        let c = DefaultDialerClient::new(
            config,
            client_tls(cert),
            DialTarget {
                host: "127.0.0.1".into(),
                port,
                sni: "127.0.0.1".into(),
                sockopt: Default::default(),
            },
            None,
            None,
            None,
        );

        let base = format!("https://127.0.0.1:{port}/");
        let err = c.post_packet(&base, "sess", "0", bytes::Bytes::from_static(b"x"), None).await;
        assert!(matches!(err, Err(SplitHttpError::BadStatus(503))), "{err:?}");
        server.await.expect("mock server");
    }

    /// bd w5jhf 预算闸（统一口在 sockopt 机制面）：显式 `receiveBufferSize`
    /// ≤ 1 MiB 判定通过；**超限 ⇒ 拨号失败且错误点名上限值**（fail-visible，禁
    /// 静默钳制）。判定发生在 setsockopt **之前**（connector 内，socket 已建但
    /// 未被设置）。
    #[tokio::test]
    async fn explicit_receive_buffer_budget_gate_blocks_dial() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        // 显式 4 MiB（免确认档）：判定通过（真实生效由机制面契约测试覆盖）。
        let ok_opts = xray_transport::sockopt::SocketOptions {
            receive_buffer_size: xray_transport::sockopt::SO_RCVBUF_FREE_TIER_MAX as i32,
            ..Default::default()
        };
        xray_transport::sockopt::check_explicit_receive_buffer_size(&ok_opts)
            .expect("4 MiB = 免确认档，判定须通过");

        // 显式大档（16 MiB，未确认）：connector 拨号失败，错误点名确认开关。
        let over_opts = xray_transport::sockopt::SocketOptions {
            receive_buffer_size: 16 * 1024 * 1024,
            ..Default::default()
        };
        let mut connector = DestTcpConnector {
            host: std::sync::Arc::from("127.0.0.1"),
            port,
            tcpmask: None,
            sockopt: over_opts,
        };
        let uri: Uri = "http://127.0.0.1/xh/".parse().unwrap();
        let err = match connector.call(uri).await {
            Ok(_) => panic!("未确认的大档 receiveBufferSize 必须让拨号失败（不得静默钳制）"),
            Err(e) => e,
        };
        let msg = err.to_string();
        assert!(
            msg.contains(xray_transport::sockopt::ALLOW_LARGE_RCVBUF_ENV),
            "错误须点名确认开关 {}：{msg}",
            xray_transport::sockopt::ALLOW_LARGE_RCVBUF_ENV
        );
        accept.await.unwrap();
    }
}
