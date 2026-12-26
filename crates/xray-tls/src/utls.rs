//! TLS 连接接口与标准 rustls 实现。
//!
//! 翻译自 Go `transport/internet/tls/tls.go` 中的 `Interface interface`
//! 与 `Conn`/`UConn` 包装类型。
//!
//! # 实现
//!
//! 走标准 [`rustls`] 0.23 + [`tokio_rustls`] 0.26：
//! - [`client`]：标准客户端握手，返回 [`Conn`]
//! - [`server`]：标准服务端握手，返回 [`ServerConn`]
//! - [`u_client`]：btls（BoringSSL）真实浏览器指纹握手，返回携带 `Fingerprint` 标记的
//!   [`UConn`]；清单外指纹硬错（不静默回退）。ALPN 覆盖变体见
//!   [`u_client_with_alpn`]（ws/httpupgrade WebsocketHandshakeContext 语义）
//!
//! 工厂函数 async——握手在工厂内部完成；返回的 Conn/UConn 已是已握手连接。
//!
//! # trait 对齐
//!
//! 与 xray-transport 的 `Connection` trait
//! 对齐：`Conn<S>`/`ServerConn<S>`/`UConn<S>` 同时实现 `Connection`（remote/local addr）
//! 与 [`ConnInterface`]（握手相关 API）。AsyncRead + AsyncWrite 由 forward 到
//! `tokio_rustls::TlsStream<S>` 自动获得。

use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::{
    TlsAcceptor, TlsConnector,
    client::TlsStream as ClientTlsStream,
    rustls::{ClientConfig, ServerConfig},
    server::TlsStream as ServerTlsStream,
};
use tracing::{debug, warn};
use xray_common::alloc_site;
use xray_transport::connection::Connection;

use crate::fingerprint::Fingerprint;

/// TLS 连接接口。
///
/// 对应 Go `Interface interface { net.Conn; HandshakeContext; VerifyHostname; ... }`。
///
/// 由于 [`Connection`] 已表达 `AsyncRead + AsyncWrite + addr`，本 trait 只加
/// TLS 特有方法。实现者同时实现两个 trait。
///
/// 在标准 rustls 实现中：
/// - `handshake`：no-op（rustls 握手在 `connect()`/`accept()` 时已完成）
/// - `verify_hostname`：no-op（rustls 在 cert verifier 中已校验）
/// - `handshake_server_name`：从 `ClientConnection::server_name()` 取
/// - `negotiated_protocol`：从 `ClientConnection::alpn_protocol()` 取
pub trait ConnInterface: Connection {
    /// 执行 TLS 握手。超时与取消由调用方通过 ctx 等价机制（tokio::time::timeout 等）控制。
    fn handshake<'a>(&'a mut self) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;

    /// 验证 peer 证书是否匹配给定 hostname。
    fn verify_hostname<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;

    /// 握手并返回 ServerName（SNI）。握手失败返回空字符串。
    fn handshake_server_name<'a>(&'a mut self)
    -> Pin<Box<dyn Future<Output = String> + Send + 'a>>;

    /// 返回 ALPN 协商出的协议名（如 `"h2"`/`"http/1.1"`）。未协商返回空字符串。
    fn negotiated_protocol<'a>(&'a self) -> Pin<Box<dyn Future<Output = String> + Send + 'a>>;
}

// ============================================================
// 客户端 TLS Conn
// ============================================================

/// 标准 rustls 客户端 TLS 连接。
///
/// 包装 `tokio_rustls::client::TlsStream<S>`，对齐 Go `tls.Conn`。
/// `S` 通常是 `TcpConnection` 或任何实现 `Connection` 的类型。
pub struct Conn<S> {
    inner: ClientTlsStream<S>,
    /// 握手时传入的 SNI（rustls ClientConnection 不公开 SNI 读取 API）。
    server_name: String,
    /// write 后底层尚有滞留未冲净（见 `Conn::poll_write` 的实现注释）。
    dirty: bool,
}

impl<S: Connection + Unpin> Conn<S> {
    /// poll_write/poll_write_vectored 成功后的 eager flush。
    ///
    /// tokio-rustls 0.26 是 BufWriter 语义：poll_write Ok(n) 只保证
    /// 数据进入 rustls session 缓冲，write_io Pending（底层窗口满）时
    /// 尾部 TLS record 滞留缓冲，须 poll_flush 才落底层。上层 pump
    /// （bridge write_all 循环）不 flush——若尾 chunk 滞留后上层转入
    /// 等响应，滞留永不发出，对端凑不齐请求 → 双向死锁。此处尽力
    /// flush；Pending 时不得上传（上层会把 Pending 视为 0 进展而重发
    /// 整段 buf，内层已接受的数据被重复加密），记 dirty 留给读侧推进。
    fn flush_after_write(&mut self, cx: &mut Context<'_>, n: usize) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Ready(Ok(())) => self.dirty = false,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => self.dirty = true,
        }
        Poll::Ready(Ok(n))
    }
}

impl<S> Conn<S> {
    /// 返回协商出的 ALPN 协议（如 `b"h2"`）。未协商返回 `None`。
    #[must_use]
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.inner.get_ref().1.alpn_protocol()
    }

    /// 返回 ServerName（SNI）。握手前返回空字符串。
    #[must_use]
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    /// 内部引用（底层 stream + ClientConnection）。
    #[must_use]
    pub fn get_ref(&self) -> (&S, &tokio_rustls::rustls::ClientConnection) {
        self.inner.get_ref()
    }
}

impl<S: Connection + Unpin> AsyncRead for Conn<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // 站点归因（票 4y9ns）：rustls 读路径（record 解密 + 明文交付）。
        // 客户端下行主路径（srv→cli 的 200MB）全走此面——9.24 MB/MB 的
        // 嫌疑面此前无站点标记（只标了写面），致 W0 工具误判为「BoringSSL
        // C 侧堆不可见」。此处标记后可见：plain-TLS 客户端走的是 **rustls**
        // （无 fingerprint → 标准 rustls 栈），其分配对 Rust 分配器可见。
        let _site = alloc_site::enter(alloc_site::TLS_READ);
        // dirty 期间借读侧 poll 机会推进滞留：对端通常阻塞在读我们的
        // 尾部数据上（请求没发全它不回响应），duplex/TCP 窗口一旦空出
        // 即唤醒本任务，此处 flush 得以推进，否则滞留无 poll 机会可推。
        // flush 的 Pending/Err 不改变 read 结果（底层若断，read 自会报）。
        if self.dirty {
            match Pin::new(&mut self.inner).poll_flush(cx) {
                Poll::Ready(Ok(())) => self.dirty = false,
                Poll::Pending | Poll::Ready(Err(_)) => {},
            }
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: Connection + Unpin> AsyncWrite for Conn<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // 站点归因（z02z8）：rustls 逐写 record 封装分配（4y9ns 嫌疑面）。
        let _site = alloc_site::enter(alloc_site::TLS_WRITE);
        let n = ready!(Pin::new(&mut self.inner).poll_write(cx, buf))?;
        self.flush_after_write(cx, n)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        // 站点归因（z02z8）：vectored 同样走 rustls record 封装分配。
        let _site = alloc_site::enter(alloc_site::TLS_WRITE);
        let n = ready!(Pin::new(&mut self.inner).poll_write_vectored(cx, bufs))?;
        self.flush_after_write(cx, n)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let res = Pin::new(&mut self.inner).poll_flush(cx);
        if matches!(res, Poll::Ready(Ok(()))) {
            self.dirty = false;
        }
        res
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: Connection + Unpin> Connection for Conn<S> {
    fn remote_addr(&self) -> io::Result<Option<SocketAddr>> {
        self.inner.get_ref().0.remote_addr()
    }

    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        self.inner.get_ref().0.local_addr()
    }

    fn raw_tcp_clone(&self) -> Option<tokio::net::TcpStream> {
        // 穿透 rustls 层克隆内层流的裸 TCP（vision splice 用）。
        self.inner.get_ref().0.raw_tcp_clone()
    }

    fn tls_readbuf_size(&self) -> usize {
        // F3：rustls read_tls 每次 recv 吃满内部缓冲、多 record 批量解密，
        // 64KB 调用方读缓冲减少 poll 往返（harness chain 148→332 MB/s）。
        64 * 1024
    }

    fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.alpn_protocol()
    }
}

impl<S: Connection + Unpin> ConnInterface for Conn<S> {
    fn handshake<'a>(&'a mut self) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        // rustls 握手在 connect() 时已完成，no-op
        Box::pin(async { Ok(()) })
    }

    fn verify_hostname<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        // rustls 在 cert verifier 中已校验 hostname
        let _ = host;
        Box::pin(async { Ok(()) })
    }

    fn handshake_server_name<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = String> + Send + 'a>> {
        let sni = self.server_name().to_string();
        Box::pin(async move { sni })
    }

    fn negotiated_protocol<'a>(&'a self) -> Pin<Box<dyn Future<Output = String> + Send + 'a>> {
        let proto = self
            .alpn_protocol()
            .and_then(|b| std::str::from_utf8(b).ok())
            .unwrap_or("")
            .to_string();
        Box::pin(async move { proto })
    }
}

// ============================================================
// 服务端 TLS ServerConn
// ============================================================

/// 标准 rustls 服务端 TLS 连接。
///
/// 包装 `tokio_rustls::server::TlsStream<S>`，对齐 Go `tls.Conn` (server)。
pub struct ServerConn<S> {
    inner: ServerTlsStream<S>,
    /// write 后底层尚有滞留未冲净（同 `Conn::dirty`，见其 poll_write 注释）。
    dirty: bool,
}

impl<S: Connection + Unpin> ServerConn<S> {
    /// poll_write/poll_write_vectored 成功后的 eager flush（语义同 [`Conn`]）。
    fn flush_after_write(&mut self, cx: &mut Context<'_>, n: usize) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Ready(Ok(())) => self.dirty = false,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => self.dirty = true,
        }
        Poll::Ready(Ok(n))
    }
}

impl<S> ServerConn<S> {
    /// 返回协商出的 ALPN 协议。未协商返回 `None`。
    #[must_use]
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.inner.get_ref().1.alpn_protocol()
    }

    /// 内部引用（底层 stream + ServerConnection）。
    #[must_use]
    pub fn get_ref(&self) -> (&S, &tokio_rustls::rustls::ServerConnection) {
        self.inner.get_ref()
    }
}

impl<S: Connection + Unpin> AsyncRead for ServerConn<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // 站点归因（票 4y9ns）：rustls 读路径（服务端下行同面）。
        let _site = alloc_site::enter(alloc_site::TLS_READ);
        // 同 Conn::poll_read：dirty 期间借读侧 poll 机会推进 write 滞留。
        if self.dirty {
            match Pin::new(&mut self.inner).poll_flush(cx) {
                Poll::Ready(Ok(())) => self.dirty = false,
                Poll::Pending | Poll::Ready(Err(_)) => {},
            }
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: Connection + Unpin> AsyncWrite for ServerConn<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // 同 Conn::poll_write：尽力冲净 session 滞留，Pending 记 dirty。
        let _site = alloc_site::enter(alloc_site::TLS_WRITE);
        let n = ready!(Pin::new(&mut self.inner).poll_write(cx, buf))?;
        self.flush_after_write(cx, n)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let _site = alloc_site::enter(alloc_site::TLS_WRITE);
        let n = ready!(Pin::new(&mut self.inner).poll_write_vectored(cx, bufs))?;
        self.flush_after_write(cx, n)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let res = Pin::new(&mut self.inner).poll_flush(cx);
        if matches!(res, Poll::Ready(Ok(()))) {
            self.dirty = false;
        }
        res
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: Connection + Unpin> Connection for ServerConn<S> {
    fn remote_addr(&self) -> io::Result<Option<SocketAddr>> {
        self.inner.get_ref().0.remote_addr()
    }

    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        self.inner.get_ref().0.local_addr()
    }

    fn tls_readbuf_size(&self) -> usize {
        // bd lqvkk：rustls 服务端 read_tls 同样多 record 批量解密（同客户端 Conn）
        // ⇒ 64KiB；httpupgrade/splithttp 等 transport 入站经本包装后才由 R1b 传号。
        64 * 1024
    }
}

// ============================================================
// uTLS UConn（btls 指纹伪装）
// ============================================================

/// uTLS 客户端连接包装。
///
/// 对应 Go `utls.UConn`。rustls fallback 已随「清单外指纹硬错」裁决删除
/// （票 bvvx0）：指纹要么被 btls 支持（真实 ClientHello），要么硬错。
pub struct UConn<S> {
    inner: crate::btls_client::BtlsConn<S>,
    /// 用户期望的 uTLS 指纹。
    pub fingerprint: Fingerprint,
}

impl<S: Connection + Unpin> AsyncRead for UConn<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // 站点归因由 BtlsConn::poll_read 标记（TLS_READ）。
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: Connection + Unpin> AsyncWrite for UConn<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // 站点归因由 BtlsConn::poll_write* 标记（TLS_WRITE）。
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: Connection + Unpin> Connection for UConn<S> {
    fn remote_addr(&self) -> io::Result<Option<SocketAddr>> {
        self.inner.remote_addr()
    }

    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        self.inner.local_addr()
    }

    fn raw_tcp_clone(&self) -> Option<tokio::net::TcpStream> {
        self.inner.raw_tcp_clone()
    }

    fn tls_readbuf_size(&self) -> usize {
        self.inner.tls_readbuf_size()
    }

    fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.inner.alpn_protocol()
    }
}

impl<S: Connection + Unpin> ConnInterface for UConn<S> {
    fn handshake<'a>(&'a mut self) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        self.inner.handshake()
    }

    fn verify_hostname<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        self.inner.verify_hostname(host)
    }

    fn handshake_server_name<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = String> + Send + 'a>> {
        self.inner.handshake_server_name()
    }

    fn negotiated_protocol<'a>(&'a self) -> Pin<Box<dyn Future<Output = String> + Send + 'a>> {
        self.inner.negotiated_protocol()
    }
}

// ============================================================
// 工厂函数
// ============================================================

/// 创建标准 rustls TLS 客户端连接（完成握手）。
///
/// 对应 Go `tls.Client(c, config)` + `HandshakeContext`。
///
/// `stream` 必须已建立 TCP 连接（或任何实现 [`Connection`] 的底层流）。
/// `server_name` 是 SNI；`config` 是 rustls `ClientConfig`（含 cert verifier + ALPN）。
pub async fn client<S>(
    stream: S,
    server_name: &str,
    config: Arc<ClientConfig>,
) -> io::Result<Conn<S>>
where
    S: Connection + Unpin,
{
    let connector = TlsConnector::from(config);
    let server: ServerName<'static> =
        ServerName::try_from(server_name.to_string()).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("invalid server name: {e}"))
        })?;
    let tls_stream = connector.connect(server, stream).await?;
    Ok(Conn { inner: tls_stream, server_name: server_name.to_string(), dirty: false })
}

/// 创建标准 rustls TLS 服务端连接（完成握手）。
///
/// 对应 Go `tls.Server(c, config)` + `HandshakeContext`。
pub async fn server<S>(stream: S, config: Arc<ServerConfig>) -> io::Result<ServerConn<S>>
where
    S: Connection + Unpin,
{
    let acceptor = TlsAcceptor::from(config);
    let tls_stream = acceptor.accept(stream).await?;
    Ok(ServerConn { inner: tls_stream, dirty: false })
}

/// 创建 uTLS 指纹伪装客户端连接。
///
/// 对应 Go `utls.UClient(c, config, fingerprint)`。
/// **当前实现**：指纹在 btls 支持清单内走 [`crate::btls_client::BtlsConn`]
/// 真实浏览器指纹握手；清单外指纹返回 `InvalidData` 硬错（不再静默回退
/// rustls），connector 构建失败同样硬错。
pub async fn u_client<S>(
    stream: S,
    server_name: &str,
    config: Arc<ClientConfig>,
    fingerprint: Fingerprint,
    ech_config_list: Option<&str>,
    security_json: Option<&serde_json::Value>,
) -> io::Result<UConn<S>>
where
    S: Connection + Unpin,
{
    u_client_with_alpn(
        stream,
        server_name,
        config,
        fingerprint,
        ech_config_list,
        security_json,
        None,
    )
    .await
}

/// [`u_client`] 的 ALPN 覆盖版（ws/httpupgrade 出站接线用，md5i）。
///
/// 对应 Go `tls.UClient` + `UConn.WebsocketHandshakeContext`（websocket/
/// httpupgrade dialer 共用，tls.go:98-133）：指纹模板的其余 ClientHello 形态
/// 保持，仅把 ALPN 扩展重写为 `alpn`；`None` = 保持模板 ALPN。
///
/// `config` 已不被本函数使用（btls 只认指纹模板；rustls 回退随票 bvvx0 删除），
/// 保留形参只为调用方签名稳定（`xray-transport-tcp/register.rs` 属红线文件）。
pub async fn u_client_with_alpn<S>(
    stream: S,
    server_name: &str,
    _config: Arc<ClientConfig>,
    fingerprint: Fingerprint,
    ech_config_list: Option<&str>,
    // btls 回接验证（pz6c）：`tlsSettings` 原文，内部构建服务端证书验证器
    // （allowInsecure/pinned/vcn/用户根，语义同 rustls 路径）。
    security_json: Option<&serde_json::Value>,
    alpn: Option<&[Vec<u8>]>,
) -> io::Result<UConn<S>>
where
    S: Connection + Unpin,
{
    let alpn_wire = alpn.map(encode_alpn_wire);
    debug!(target: "xray_tls::utls", ?fingerprint, server_name, "u_client: btls 指纹伪装");
    // ECH DNS 形式（Go ech.go ApplyECH "://" 分支）：握手前真实查询
    // （DoH，`ech_doh::query_ech_config`），结果 base64 回灌——resolve 的
    // base64 分支原样解码，且 base64 不含 "://" 不会误入占位分支；
    // 查询失败保持原串 → resolve 走 Full 语义落 INVALID_ECH_CONFIG
    // （对齐 Go defer 失败语义：ECH 获取失败必须连接失败，不静默明文）。
    let ech_resolved;
    let ech_list: Option<&str> = match ech_config_list {
        Some(list) if list.contains("://") => {
            use base64::Engine as _;
            match crate::ech_doh::query_ech_config(list, server_name, None).await {
                Ok(bytes) => {
                    ech_resolved = base64::engine::general_purpose::STANDARD.encode(bytes);
                    Some(ech_resolved.as_str())
                },
                Err(e) => {
                    warn!(target: "xray_tls::utls", error = %e,
                        "ECH DoH query failed; falling back to invalid config (connection will fail)");
                    Some(list)
                },
            }
        },
        other => other,
    };
    // 清单外指纹在 `connect_with_alpn` 内硬错（InvalidData）——没有 rustls
    // 回退：配置了指纹却静默回退标准 ClientHello 等于伪装失效（批3 裁决）。
    // bd 4w092(c)：btls 路径按 rustls 同口径接 `masterKeyLog`（Go `copyConfig`
    // 把 KeyLogWriter 搬进 utls 配置）——装到本次 `SSL_CTX` 的 keylog 回调。
    let keylog: Option<crate::btls_client::KeylogSink> = crate::server_config::open_master_key_log(
        security_json.unwrap_or(&serde_json::Value::Null),
    )
    .map(|writer| -> crate::btls_client::KeylogSink {
        std::sync::Arc::new(move |line: &str| writer.write_nss_line(line))
    });
    let conn = crate::btls_client::BtlsConn::connect_with_alpn(
        stream,
        server_name,
        fingerprint,
        ech_list,
        // 回接证书验证（pz6c）：allowInsecure=true → None 跳过；
        // 否则 webpki/pinned verifier 对 btls peer 链做链+主机名验证。
        crate::client_config::build_server_cert_verifier(security_json)?,
        // GH #208：信任/验证策略摘要进 session cache 键（不同 pin/根/客户端证书
        // 策略的 ticket 互不复用）。
        crate::tls_session_cache::policy_digest(security_json),
        alpn_wire.as_deref(),
        // 0-RTT 总闸（幂等首写协议 opt-in，缺省关）。
        crate::tls_session_cache::parse_allow_early_data(security_json),
        // bd 9anht：`enableSessionResumption` 真实取值（改前此处写死 None ⇒ 键失效）。
        crate::tls_session_cache::parse_enable_session_resumption(security_json),
        keylog.as_ref(),
    )
    .await
    .inspect_err(|e| {
        warn!(target: "xray_tls::utls", ?fingerprint, error = %e, "btls 握手失败（无 rustls 回退）");
    })?;
    Ok(UConn { inner: conn, fingerprint })
}

/// ALPN 协议列表 → openssl wire 格式（每项前缀单字节长度）。
fn encode_alpn_wire(protocols: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(protocols.iter().map(|p| p.len() + 1).sum());
    for p in protocols {
        out.push(p.len() as u8);
        out.extend_from_slice(p);
    }
    out
}

/// ws/httpupgrade 出站的握手 ALPN（Go `WebsocketHandshakeContext` +
/// `WithNextProto("http/1.1")` 语义，tls.go:98-104 + config.go:506-511）。
///
/// 用户 `tlsSettings.alpn` 恰为 `["h2","http/1.1"]`（伪装场景）→ 原样保留；
/// 其余情形（未配置 / 其他组合）→ 强制 `["http/1.1"]`（upgrade 是 HTTP/1.1
/// 语义，h2 协商会令 h1 upgrade 帧解析失败）。
#[must_use]
pub fn websocket_handshake_alpn(security_json: Option<&serde_json::Value>) -> Vec<Vec<u8>> {
    let user: Option<Vec<Vec<u8>>> = security_json
        .and_then(|j| j.get("alpn"))
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|s| s.as_str().map(|x| x.as_bytes().to_vec())).collect());
    let h2_h1 = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    match user {
        Some(a) if a == h2_h1 => a,
        _ => vec![b"http/1.1".to_vec()],
    }
}

/// 默认 `ClientConfig`：平台系统根 ∪ webpki-roots + ring provider。
///
/// 对应 Go `tls.Config{ RootCAs: nil }`（nil 时 Go 用系统 root pool，GH #346）：
/// 根池策略单点在 [`xray_common::tls_roots::default_client_root_store`]，与
/// Router webhook / Geodata 下载器同一份"平台根 ∪ webpki"。
/// 返回的 config 可在多次 `client()` 调用间复用（进程级装载一次，`Arc` clone 廉价）。
/// `u_client` 系列不再消费它（btls 走指纹模板，rustls 回退已删）。
#[must_use]
pub fn default_client_config() -> Arc<ClientConfig> {
    static DEFAULT: std::sync::LazyLock<Arc<ClientConfig>> = std::sync::LazyLock::new(|| {
        xray_common::ensure_default_crypto_provider();
        let root_store = xray_common::tls_roots::default_client_root_store();
        Arc::new(ClientConfig::builder().with_root_certificates(root_store).with_no_client_auth())
    });
    Arc::clone(&DEFAULT)
}

// ============================================================
// 测试
// ============================================================

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use xray_transport::connection::TcpConnection;

    use super::*;

    /// 测试用 TLS server：自签证书 + 单条消息回显。
    async fn spawn_test_server(msg: &'static [u8]) -> (std::net::SocketAddr, Vec<u8>) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        // 自签证书
        let cert_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = cert_params.self_signed(&key_pair).unwrap();
        let cert_der = cert.der().to_vec();
        let key_der = key_pair.serialize_der();

        // rustls server config
        let key = rustls_pki_types::PrivateKeyDer::try_from(key_der).unwrap();
        let server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![rustls_pki_types::CertificateDer::from(cert_der.clone())], key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_config));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        #[allow(clippy::disallowed_methods, reason = "测试：uTLS mock accept 泵")]
        tokio::spawn(async move {
            loop {
                if let Ok((stream, _)) = listener.accept().await {
                    let acceptor = acceptor.clone();
                    let msg = msg;
                    #[allow(clippy::disallowed_methods, reason = "测试：uTLS mock 每连接应答泵")]
                    tokio::spawn(async move {
                        let tcp = TcpConnection::new(stream);
                        if let Ok(mut tls) = acceptor.accept(tcp).await {
                            let _ = tls.write_all(msg).await;
                            let _ = tls.shutdown().await;
                        }
                    });
                }
            }
        });

        (addr, cert_der)
    }

    fn trusted_config(cert_der: Vec<u8>) -> Arc<ClientConfig> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut root_store = tokio_rustls::rustls::RootCertStore::empty();
        root_store.add(rustls_pki_types::CertificateDer::from(cert_der)).unwrap();
        Arc::new(ClientConfig::builder().with_root_certificates(root_store).with_no_client_auth())
    }

    #[tokio::test]
    async fn client_handshake_succeeds_with_trusted_cert() {
        let (addr, cert_der) = spawn_test_server(b"hello-from-tls\n").await;
        let config = trusted_config(cert_der);

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut conn =
            client(TcpConnection::new(tcp), "localhost", config).await.expect("handshake ok");

        let mut buf = Vec::new();
        conn.read_to_end(&mut buf).await.expect("read ok");
        assert_eq!(buf, b"hello-from-tls\n");
    }

    /// 测试 u_client btls 路径 `allowInsecure=true`（verifier=None）连自签 server。
    ///
    /// 注：本测试原名 `u_client_falls_back_to_standard_rustls`——pz6c 修正：
    /// Random 指纹实际映射 Chrome 133 走 btls（connector_for_fingerprint 对
    /// 全清单返回 Some，rustls fallback 分支已随"清单外指纹硬错"裁决成为
    /// 死代码），修复后自签证书必须经 allowInsecure 显式放行。
    #[tokio::test]
    async fn u_client_btls_accepts_with_allow_insecure() {
        let (addr, _cert_der) = spawn_test_server(b"u-insecure-ok\n").await;

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let insecure_json = serde_json::json!({ "allowInsecure": true });
        let mut u = u_client(
            TcpConnection::new(tcp),
            "localhost",
            default_client_config(),
            Fingerprint::Random,
            None,
            Some(&insecure_json),
        )
        .await
        .expect("allowInsecure must accept self-signed cert");
        assert_eq!(u.fingerprint, Fingerprint::Random);

        let mut buf = Vec::new();
        u.read_to_end(&mut buf).await.expect("read ok");
        assert_eq!(buf, b"u-insecure-ok\n");
    }

    /// bd 4w092(c)：btls 指纹路径的 `masterKeyLog` 真实落盘。
    ///
    /// Go `copyConfig` 把 `KeyLogWriter` 搬进 utls 配置；本仓落点是本次
    /// `SSL_CTX` 的 keylog 回调（`btls` 导出 `SSL_CTX_set_keylog_callback`）。
    #[tokio::test]
    async fn u_client_btls_writes_master_key_log() {
        let (addr, _cert_der) = spawn_test_server(b"keylog-ok\n").await;
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "xray_tls_btls_keylog_{}_{}.log",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let json = serde_json::json!({
            "allowInsecure": true,
            "masterKeyLog": path.to_string_lossy(),
        });

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut u = u_client(
            TcpConnection::new(tcp),
            "localhost",
            default_client_config(),
            Fingerprint::Random,
            None,
            Some(&json),
        )
        .await
        .expect("btls handshake with masterKeyLog");
        let mut buf = Vec::new();
        u.read_to_end(&mut buf).await.expect("read ok");

        let logged = std::fs::read_to_string(&path).expect("masterKeyLog file must be written");
        std::fs::remove_file(&path).ok();
        assert!(
            logged.contains("CLIENT_HANDSHAKE_TRAFFIC_SECRET"),
            "expected NSS client handshake secret line, got: {logged:?}"
        );
    }

    /// md5i：websocket_handshake_alpn —— Go `WebsocketHandshakeContext` +
    /// `WithNextProto("http/1.1")` 的 ALPN 解析语义。
    #[test]
    fn websocket_handshake_alpn_forces_h1_unless_h2_camouflage() {
        // 未配置 → 强制 http/1.1（WithNextProto 缺省）
        assert_eq!(websocket_handshake_alpn(None), vec![b"http/1.1".to_vec()]);
        assert_eq!(
            websocket_handshake_alpn(Some(&serde_json::json!({}))),
            vec![b"http/1.1".to_vec()]
        );
        // 伪装组合 ["h2","http/1.1"] → 原样保留
        assert_eq!(
            websocket_handshake_alpn(Some(&serde_json::json!({"alpn": ["h2", "http/1.1"]}))),
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        // 其他组合（如仅 ["h2"]）→ Go 强制回 http/1.1
        assert_eq!(
            websocket_handshake_alpn(Some(&serde_json::json!({"alpn": ["h2"]}))),
            vec![b"http/1.1".to_vec()]
        );
    }

    /// md5i：encode_alpn_wire —— openssl wire 格式（每项单字节长度前缀）。
    #[test]
    fn encode_alpn_wire_prepends_lengths() {
        assert_eq!(encode_alpn_wire(&[b"http/1.1".to_vec()]), b"\x08http/1.1".to_vec());
        assert_eq!(
            encode_alpn_wire(&[b"h2".to_vec(), b"http/1.1".to_vec()]),
            b"\x02h2\x08http/1.1".to_vec()
        );
    }

    #[tokio::test]
    async fn server_accepts_client() {
        let (addr, cert_der) = spawn_test_server(b"server-test\n").await;
        let config = trusted_config(cert_der);

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut conn = client(TcpConnection::new(tcp), "localhost", config).await.unwrap();

        // ConnInterface::handshake 是 no-op
        conn.handshake().await.expect("handshake noop ok");
        // Connection::remote_addr 应来自底层 TcpConnection
        conn.remote_addr().expect("remote addr ok");
    }

    #[tokio::test]
    async fn handshake_server_name_returns_sni() {
        let (addr, cert_der) = spawn_test_server(b"sni-test\n").await;
        let config = trusted_config(cert_der);

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut conn = client(TcpConnection::new(tcp), "localhost", config).await.unwrap();
        let sni = conn.handshake_server_name().await;
        assert_eq!(sni, "localhost");
    }

    /// GH #346：默认 config 的根池 = 平台根 ∪ webpki（与 webhook/geodata 同一策略），
    /// 且不在根池内的自签证书仍被拒绝。
    #[test]
    fn default_client_config_uses_system_plus_webpki_roots() {
        let store = xray_common::tls_roots::default_client_root_store();
        assert!(
            store.roots.iter().any(|a| a.subject == webpki_roots::TLS_SERVER_ROOTS[0].subject),
            "默认根池必须含 webpki 根（并集不减少公共信任面）"
        );
    }

    /// 不在根池内的自签证书：默认 config 仍拒绝（信任面不放宽到任意证书）。
    #[tokio::test]
    async fn default_client_config_rejects_untrusted_cert() {
        let (addr, _cert_der) = spawn_test_server(b"untrusted\n").await;
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let result = client(TcpConnection::new(tcp), "localhost", default_client_config()).await;
        assert!(result.is_err(), "自签证书不在根池内，默认 config 必须拒绝");
    }

    /// btls (BoringSSL) Chrome 133 指纹端到端测试。
    /// 连接真实 TLS server (cloudflare.com:443)，验证握手成功。
    /// 标 #[ignore] 因需要网络——CI 默认跳过，手动跑 `cargo test -- --ignored`。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "需真实网络（cloudflare.com:443 出网）；CI 无外网保证，手动 --ignored 跑"]
    async fn btls_chrome133_handshakes_with_real_server() {
        let tcp = tokio::net::TcpStream::connect("cloudflare.com:443")
            .await
            .expect("TCP connect to cloudflare.com:443");
        let mut conn = crate::btls_client::BtlsConn::connect(
            TcpConnection::new(tcp),
            "cloudflare.com",
            Fingerprint::Chrome,
            None,
            // 真实服务器：走完整验证（cloudflare 证书合法，webpki-roots 应过）
            crate::client_config::build_server_cert_verifier(None).unwrap(),
        )
        .await
        .expect("btls Chrome 133 握手成功");

        // 验证 ALPN 协商
        let alpn = conn.negotiated_protocol().await;
        assert!(alpn == "h2" || alpn == "http/1.1", "ALPN 应为 h2 或 http/1.1，实际: {alpn}");

        // 验证 server_name 存储
        let sni = conn.handshake_server_name().await;
        assert_eq!(sni, "cloudflare.com");
    }

    /// btls 连接自签证书 rustls server 的调试测试。
    /// 标 #[ignore]——用于诊断 'unknown BoringSSL error' 根因。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "调试床：自签对端诊断 BoringSSL error，失败只打 stderr 不 panic，人工判读；手动 --ignored 跑"]
    async fn btls_chrome133_with_self_signed_server_debug() {
        let (addr, _cert_der) = spawn_test_server(b"btls-self-signed\n").await;

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();

        let result = crate::btls_client::BtlsConn::connect(
            TcpConnection::new(tcp),
            "localhost",
            Fingerprint::Chrome,
            None,
            None, // 自签证书诊断：跳过验证
        )
        .await;

        match result {
            Ok(mut conn) => {
                let mut buf = Vec::new();
                conn.read_to_end(&mut buf).await.expect("read ok");
                assert_eq!(buf, b"btls-self-signed\n");
            },
            Err(e) => {
                #[allow(clippy::print_stderr)] // 诊断测试：记录失败而非 panic
                {
                    eprintln!("btls 自签证书握手失败: {e}");
                }
                // 不 panic——此测试用于诊断，记录失败即可
            },
        }
    }

    /// 全指纹端到端测试：所有 Modern 指纹 × 3 真实 TLS 服务器。
    /// 标 #[ignore] 因需要网络——CI 默认跳过，手动跑 `cargo test -- --ignored`。
    ///
    /// 验证每个指纹都能成功握手 + ALPN 协商为 h2 或 http/1.1。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "需真实网络（3 个真实 TLS server × 全 Modern 指纹）；CI 无外网保证，手动 --ignored 跑"]
    async fn btls_all_modern_fingerprints_handshake() {
        let fingerprints: Vec<(Fingerprint, &str)> = vec![
            (Fingerprint::Chrome, "Chrome(preset)"),
            (Fingerprint::HelloChrome133, "Chrome133"),
            (Fingerprint::HelloChrome131, "Chrome131"),
            (Fingerprint::HelloChrome120, "Chrome120"),
            (Fingerprint::Firefox, "Firefox(preset)"),
            (Fingerprint::HelloFirefox148, "Firefox148"),
            (Fingerprint::HelloFirefox120, "Firefox120"),
            (Fingerprint::Safari, "Safari(preset)"),
            (Fingerprint::HelloSafari26_3, "Safari26.3"),
            (Fingerprint::Ios, "iOS(preset)"),
            (Fingerprint::HelloIos14, "iOS14"),
            (Fingerprint::HelloIos13, "iOS13"),
            (Fingerprint::Edge, "Edge(preset)"),
            (Fingerprint::HelloEdge106, "Edge106"),
            (Fingerprint::Qihoo360, "360(preset)"),
            (Fingerprint::Hello360_11_0, "360_11.0"),
            (Fingerprint::Qq, "QQ(preset)"),
            (Fingerprint::HelloQq_11_1, "QQ_11.1"),
        ];

        let servers = ["cloudflare.com:443", "google.com:443", "github.com:443"];

        let mut ok = 0usize;
        let mut fail = 0usize;
        let mut errors = Vec::new();

        for (fp, fp_name) in &fingerprints {
            for server in &servers {
                let tcp = match tokio::net::TcpStream::connect(server).await {
                    Ok(t) => t,
                    Err(e) => {
                        errors.push(format!("{fp_name} → {server}: TCP 失败: {e}"));
                        fail += 1;
                        continue;
                    },
                };

                match crate::btls_client::BtlsConn::connect(
                    TcpConnection::new(tcp),
                    server.trim_end_matches(":443"),
                    *fp,
                    None,
                    crate::client_config::build_server_cert_verifier(None).unwrap(),
                )
                .await
                {
                    Ok(conn) => {
                        let alpn = conn.negotiated_protocol().await;
                        if alpn == "h2" || alpn == "http/1.1" || alpn.is_empty() {
                            ok += 1;
                        } else {
                            errors.push(format!("{fp_name} → {server}: ALPN 异常: {alpn}"));
                            fail += 1;
                        }
                    },
                    Err(e) => {
                        errors.push(format!("{fp_name} → {server}: 握手失败: {e}"));
                        fail += 1;
                    },
                }
            }
        }

        if !errors.is_empty() {
            #[allow(clippy::print_stderr)] // assert 文本引用"见上方详情"，输出是断言的一部分
            {
                eprintln!("\n=== btls 全指纹测试失败详情 ===");
                for e in &errors {
                    eprintln!("  {e}");
                }
            }
        }
        assert_eq!(fail, 0, "{fail} 个指纹握手失败（{ok} 成功），见上方详情");
    }
    // ============================================================
    // btls 回接证书验证（pz6c）：指纹路径不得等价 InsecureSkipVerify=true
    // ============================================================

    /// btls 指纹客户端 + 默认 webpki verifier：自签证书必须被拒
    /// （修复前该路径恒成功——零验证）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn btls_client_rejects_untrusted_cert() {
        let (addr, _cert_der) = spawn_test_server(b"never-read\n").await;
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();

        let result = crate::btls_client::BtlsConn::connect(
            TcpConnection::new(tcp),
            "localhost",
            Fingerprint::HelloChrome133,
            None,
            crate::client_config::build_server_cert_verifier(None).unwrap(),
        )
        .await;

        let err = match result {
            Ok(_) => panic!("self-signed cert must be rejected without allowInsecure"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("certificate verification failed"),
            "expected verification error, got: {err}"
        );
    }

    /// btls 指纹客户端 + verifier=None（allowInsecure=true 等价）：连接成功且可读数据。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn btls_client_accepts_without_verifier() {
        let (addr, _cert_der) = spawn_test_server(b"btls-insecure-ok\n").await;
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();

        let mut conn = crate::btls_client::BtlsConn::connect(
            TcpConnection::new(tcp),
            "localhost",
            Fingerprint::HelloChrome133,
            None,
            None,
        )
        .await
        .expect("allowInsecure (verifier=None) must accept");

        let mut buf = Vec::new();
        conn.read_to_end(&mut buf).await.expect("read ok");
        assert_eq!(buf, b"btls-insecure-ok\n");
    }

    /// btls 指纹客户端 + 生产 pinnedPeerCertSha256 配置：pin 命中必须通过
    /// （verifier 走 PinnedServerCertVerifier，与 rustls 路径同源）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn btls_client_accepts_pinned_cert() {
        let (addr, cert_der) = spawn_test_server(b"btls-pinned-ok\n").await;
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();

        let pin_hex = crate::pin::generate_cert_hash_hex(&cert_der);
        let pinned_json = serde_json::json!({ "pinnedPeerCertSha256": pin_hex });
        let verifier = crate::client_config::build_server_cert_verifier(Some(&pinned_json))
            .unwrap()
            .expect("pinned config yields a verifier");

        let mut conn = crate::btls_client::BtlsConn::connect(
            TcpConnection::new(tcp),
            "localhost",
            Fingerprint::HelloChrome133,
            None,
            Some(verifier),
        )
        .await
        .expect("pinned cert must be accepted");

        let mut buf = Vec::new();
        conn.read_to_end(&mut buf).await.expect("read ok");
        assert_eq!(buf, b"btls-pinned-ok\n");
    }

    /// 端到端（生产入口）：tcp/grpc/splithttp register 共用的 u_client，
    /// 配置指纹 + 默认安全配置（无 allowInsecure）连自签 server 必须被拒
    /// （修复前该路径恒成功——零验证，等价 InsecureSkipVerify=true）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn u_client_btls_fingerprint_rejects_untrusted_cert() {
        let (addr, _cert_der) = spawn_test_server(b"never-read\n").await;
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();

        let result = u_client(
            TcpConnection::new(tcp),
            "localhost",
            default_client_config(),
            Fingerprint::HelloChrome133,
            None,
            None, // 无 allowInsecure → 默认全验证
        )
        .await;

        let err = match result {
            Ok(_) => panic!("u_client must reject untrusted cert by default"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("certificate verification failed"),
            "expected verification error, got: {err}"
        );
    }

    // ============================================================
    // vectored 写转发（票 1ymls：h2 FramedWrite 依赖）
    // ============================================================

    /// 单连接 TLS 服务端：读满 `expect_len` 后回 `reply`，返回 (addr, cert_der, task)。
    async fn spawn_receive_tls_server(
        expect_len: usize,
        reply: &'static [u8],
    ) -> (std::net::SocketAddr, Vec<u8>, tokio::task::JoinHandle<Vec<u8>>) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = cert_params.self_signed(&key_pair).unwrap();
        let cert_der = cert.der().to_vec();
        let key = rustls_pki_types::PrivateKeyDer::try_from(key_pair.serialize_der()).unwrap();
        let server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![rustls_pki_types::CertificateDer::from(cert_der.clone())], key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        #[allow(clippy::disallowed_methods, reason = "测试：TLS mock 每连接应答任务")]
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(TcpConnection::new(stream)).await.unwrap();
            let mut got = vec![0u8; expect_len];
            tls.read_exact(&mut got).await.unwrap();
            tls.write_all(reply).await.unwrap();
            tls.shutdown().await.unwrap();
            got
        });
        (addr, cert_der, task)
    }

    /// 3 段 vectored 切片循环写完 payload（9B 头 + 7176B + 余），覆盖部分写。
    async fn write_all_vectored<W: tokio::io::AsyncWrite + Unpin>(w: &mut W, payload: &[u8]) {
        let mut pos = 0;
        while pos < payload.len() {
            let rest = &payload[pos..];
            let first = rest.len().min(9);
            let (a, tail) = rest.split_at(first);
            let (b, c) = tail.split_at(tail.len().min(7176));
            let bufs =
                [std::io::IoSlice::new(a), std::io::IoSlice::new(b), std::io::IoSlice::new(c)];
            let n = w.write_vectored(&bufs).await.expect("write_vectored ok");
            assert!(n > 0, "write_vectored 必须取得进展（n={n}）");
            pos += n;
        }
    }

    /// rustls 客户端包装转发 vectored：3 段切片按序送达、>16KiB record 分片正确，
    /// eager flush 保证不显式 flush 也能收到对端应答（同 poll_write 语义）。
    #[tokio::test]
    async fn client_vectored_write_preserves_order_and_flushes() {
        let payload: Vec<u8> = (0..60_000).map(|i| (i % 251) as u8).collect();
        let (addr, cert_der, server_task) = spawn_receive_tls_server(payload.len(), b"ok").await;
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut conn = client(TcpConnection::new(tcp), "localhost", trusted_config(cert_der))
            .await
            .expect("handshake ok");
        assert!(conn.is_write_vectored(), "Conn 必须转发 rustls 的 vectored 能力");
        write_all_vectored(&mut conn, &payload).await;
        let mut reply = [0u8; 2];
        tokio::time::timeout(std::time::Duration::from_secs(10), conn.read_exact(&mut reply))
            .await
            .expect("eager flush: 对端应答不得滞留")
            .expect("read reply ok");
        assert_eq!(&reply, b"ok");
        let got = tokio::time::timeout(std::time::Duration::from_secs(10), server_task)
            .await
            .expect("server task done")
            .expect("server task ok");
        assert_eq!(got, payload, "vectored 切片字节序必须与 payload 一致");
    }

    /// 同构点：ServerConn（rustls 服务端包装）同样转发 vectored。
    #[tokio::test]
    async fn server_conn_vectored_write_preserves_order_and_flushes() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = cert_params.self_signed(&key_pair).unwrap();
        let cert_der = cert.der().to_vec();
        let key = rustls_pki_types::PrivateKeyDer::try_from(key_pair.serialize_der()).unwrap();
        let server_config = Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![rustls_pki_types::CertificateDer::from(cert_der.clone())],
                    key,
                )
                .unwrap(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let payload: Vec<u8> = (0..60_000).map(|i| (i % 251) as u8).collect();
        let expect = payload.clone();
        #[allow(clippy::disallowed_methods, reason = "测试：TLS 服务端 accept 任务")]
        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut s = server(TcpConnection::new(tcp), server_config).await.unwrap();
            assert!(s.is_write_vectored(), "ServerConn 必须转发 rustls 的 vectored 能力");
            write_all_vectored(&mut s, &expect).await;
            s.shutdown().await.unwrap();
        });
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut c = client(TcpConnection::new(tcp), "localhost", trusted_config(cert_der))
            .await
            .expect("handshake ok");
        let mut got = vec![0u8; payload.len()];
        tokio::time::timeout(std::time::Duration::from_secs(10), c.read_exact(&mut got))
            .await
            .expect("eager flush: 服务端 vectored 写不得滞留")
            .expect("read ok");
        assert_eq!(got, payload, "vectored 切片字节序必须与 payload 一致");
        tokio::time::timeout(std::time::Duration::from_secs(10), server_task)
            .await
            .expect("server task done")
            .expect("server task ok");
    }

    /// 同构点：btls（UConn/BtlsConn）同样转发 vectored（SslStream 支持），
    /// 字节序与 eager flush 语义与 rustls 路径一致。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn u_client_btls_vectored_write_preserves_order_and_flushes() {
        let payload: Vec<u8> = (0..60_000).map(|i| (i % 251) as u8).collect();
        let (addr, _cert_der, server_task) = spawn_receive_tls_server(payload.len(), b"ok").await;
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let insecure_json = serde_json::json!({ "allowInsecure": true });
        let mut u = u_client(
            TcpConnection::new(tcp),
            "localhost",
            default_client_config(),
            Fingerprint::Random,
            None,
            Some(&insecure_json),
        )
        .await
        .expect("allowInsecure must accept self-signed cert");
        assert!(u.is_write_vectored(), "UConn 必须转发 btls 的 vectored 能力");
        write_all_vectored(&mut u, &payload).await;
        let mut reply = [0u8; 2];
        tokio::time::timeout(std::time::Duration::from_secs(10), u.read_exact(&mut reply))
            .await
            .expect("eager flush: 对端应答不得滞留")
            .expect("read reply ok");
        assert_eq!(&reply, b"ok");
        let got = tokio::time::timeout(std::time::Duration::from_secs(10), server_task)
            .await
            .expect("server task done")
            .expect("server task ok");
        assert_eq!(got, payload, "vectored 切片字节序必须与 payload 一致");
    }
}
