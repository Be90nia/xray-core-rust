//! WebSocket 服务端：TCP/TLS 监听 + Upgrade + early data 提取。
//!
//! 对应 Go `transport/internet/websocket/hub.go` 的 `ListenWS` +
//! `requestHandler.ServeHTTP`。Rust 端用 `tokio-tungstenite::accept_hdr_async`
//! 拦截 HTTP Upgrade 请求，校验 Host / Path，提取 `Sec-WebSocket-Protocol`
//! header 中的 early data（base64 RawURL 编码）。
//!
//! # 流程
//!
//! 1. `WsListener::bind` 绑 TcpListener
//! 2. accept 循环只 `accept_raw()` 取裸连接（不握手，毫秒级），随后 spawn 每连接握手任务（对齐 Go
//!    `http.Server.Serve` 的 per-conn goroutine）
//! 3. 握手任务内：PROXY protocol（4s 窗）→ finalmask → TLS（4s 窗）→ `accept_hdr_async`（4s
//!    窗），callback 内：
//!    - 校验 `Sec-WebSocket-Key` → 自动由 tungstenite 处理
//!    - 校验 Host / Path → 不匹配返回 `404` 拒绝
//!    - 提取 `Sec-WebSocket-Protocol` base64 → early data
//!    - 回写 `Sec-WebSocket-Protocol` 响应头（必须回写客户端才认）
//! 4. 把握手完成的 `WebSocketStream` + early data 包装为 `WsConnWithEarlyData`

use std::{
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use base64::Engine;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpListener as TokioTcpListener,
};
use tokio_tungstenite::{
    accept_hdr_async_with_config,
    tungstenite::{
        handshake::server::{Request, Response},
        http::{HeaderMap, StatusCode},
    },
};
use xray_transport::{connection::Connection, read_proxy_protocol};

use crate::{
    config::Config,
    error::{Result, WsError},
    ws_bridge::WsConnection,
};

/// 服务端 accept 出的连接 + 服务端从 `Sec-WebSocket-Protocol` 解出的 early data。
///
/// early data 对应 Go `extraReader`（连接首批字节，调用方需先消费再进入帧循环）。
pub struct AcceptedConn {
    /// 字节流包装的 WS 连接。
    pub conn: Box<dyn Connection>,
    /// 解码后的 early data（可能为空）。
    pub early_data: Vec<u8>,
    /// TCP peer 地址。
    pub remote: SocketAddr,
}

/// TLS 0-RTT early data 前缀流：先吐出 rustls 缓冲的 0-RTT 应用字节，再透传
/// 内层 TLS 流。仅 accept_tls 在 max_early_data_size>0 时包装；写侧全透传。
struct EarlyDataPrefixed<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for EarlyDataPrefixed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let n = buf.remaining().min(self.prefix.len() - self.offset);
            buf.put_slice(&self.prefix[self.offset..self.offset + n]);
            self.offset += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for EarlyDataPrefixed<S> {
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

/// [`WsListener`] 的底层连接源。TCP 与 unix 二选一（Go `hub.go:100-104`）。
// UnixListener 明显大于 TokioTcpListener；本枚举每 listener 只构造一次，
// 体积差异不进入 accept 热路径，Box 化只增一次间接寻址与维护面。
#[allow(clippy::large_enum_variant)]
enum ListenerSource {
    Tcp(TokioTcpListener),
    /// system_listener [`xray_transport::system_listener::UnixListener`]——路径
    /// /abstract/权限/FileLocker 语义全复用（与 tcp hub unix 同源）。
    #[cfg(unix)]
    Unix(xray_transport::system_listener::UnixListener),
}

/// WebSocket 服务端监听器。
///
/// 对应 Go `Listener`（`hub.go`）。本结构持有 TcpListener + WS 配置；
/// TLS 包装由调用方在 `accept` 后注入（ponytail：避免 listener 持 TLS acceptor
/// 让数据流走 trait object）。
pub struct WsListener {
    /// 底层连接源：TCP（`port!=0`）或 unix domain socket（Go hub.go:100-104
    /// `port == net.Port(0)` 分支；unix 侧无 PROXY protocol，对齐 Go
    /// system_listener.go:114 UnixAddr 分支）。
    source: ListenerSource,
    configs: Vec<Arc<Config>>,
    /// 可信 XFF header 名单（来自 `sockopt.trustedXForwardedFor`，listener 级，
    /// 对齐 Go `socketSettings.TrustedXForwardedFor`）。空 = 永不采纳 XFF
    /// （默认不信任，防伪造；Go hub.go:63-68）。
    pub trusted_x_forwarded_for: Vec<String>,
    /// finalmask TCP 伪装管理器（bd dppv；`None`/空 manager = 恒等，零行为变化）。
    /// Go hub.go:107-111：`FinalMask.Listen` 替换底层 listener，TLS（`tls.NewListener`）
    /// 包在其外——mask 在 TLS 与 WS 握手之下，accept 读到的首字节必须是 mask 头。
    pub tcpmask: Option<Arc<xray_transport::finalmask::TcpmaskManager>>,
}

impl WsListener {
    /// 绑定到 `addr`，使用单个 WS 配置（host/path/heartbeat）。
    #[allow(clippy::result_large_err)] // WsError::Tungstenite 136B；Box 化属类型变更，超出行为零变更契约
    pub async fn bind(addr: SocketAddr, config: Arc<Config>) -> Result<Self> {
        Self::bind_multi(addr, vec![config]).await
    }

    /// 绑定到 `addr`，使用多个 WS 配置实现多 path 路由。
    ///
    /// 一个 TCP 端点接受多个 path，握手时按 (host, path) 匹配找到对应 config。
    /// 对应 Go 多个 requestHandler 共享一个 listener（Go 实际是单 path/server）。
    #[allow(clippy::result_large_err)] // WsError::Tungstenite 136B；Box 化属类型变更，超出行为零变更契约
    pub async fn bind_multi(addr: SocketAddr, configs: Vec<Arc<Config>>) -> Result<Self> {
        if configs.is_empty() {
            return Err(WsError::InvalidUpgradeRequest { reason: "no WS configs provided".into() });
        }
        let listener = xray_transport::system_listener::bind_tcp_listener(
            addr,
            xray_transport::system_listener::effective_listen_backlog(),
        )
        .await
        .map_err(WsError::Io)?;
        Ok(Self {
            source: ListenerSource::Tcp(listener),
            configs,
            trusted_x_forwarded_for: Vec::new(),
            tcpmask: None,
        })
    }

    /// 绑定 unix domain socket（Go hub.go:100-104 `port == net.Port(0)` 分支，
    /// `net.UnixAddr` → `internet.ListenSystem`）。
    ///
    /// 地址格式（`/path,0755`、`@abstract`、`@@abstract`）与 FileLocker/权限语义
    /// 全部复用 `system_listener::UnixListener::bind`（与 tcp hub unix 同源）。
    #[cfg(unix)]
    #[allow(clippy::result_large_err)] // WsError::Tungstenite 136B；Box 化属类型变更，超出行为零变更契约
    pub async fn bind_unix(
        path: &str,
        sockopt: xray_transport::sockopt::SocketOptions,
        configs: Vec<Arc<Config>>,
    ) -> Result<Self> {
        if configs.is_empty() {
            return Err(WsError::InvalidUpgradeRequest { reason: "no WS configs provided".into() });
        }
        let listener = xray_transport::system_listener::UnixListener::bind(path, sockopt)
            .await
            .map_err(WsError::Io)?;
        Ok(Self {
            source: ListenerSource::Unix(listener),
            configs,
            trusted_x_forwarded_for: Vec::new(),
            tcpmask: None,
        })
    }

    /// 本地地址。
    #[allow(clippy::result_large_err)] // WsError 136B；Box 化属类型变更，超出行为零变更契约
    pub fn local_addr(&self) -> Result<SocketAddr> {
        match &self.source {
            ListenerSource::Tcp(l) => l.local_addr().map_err(WsError::Io),
            // unix socket 无 SocketAddr：全零占位（对齐 tcp hub unix / Go UnixConnWrapper）
            #[cfg(unix)]
            ListenerSource::Unix(_) => Ok(SocketAddr::from(([0, 0, 0, 0], 0))),
        }
    }

    /// accept 循环专用：只取裸连接，**零握手**（毫秒级返回）。
    ///
    /// PROXY protocol / finalmask / TLS / WS 升级全部推迟到
    /// [`HandshakeTemplate::handshake`]——对应 Go `http.Server.Serve` 每连接一个
    /// goroutine（握手不在 accept 循环内）。bd 0wvne：此前握手在循环内 await，
    /// 单条「连了不握手」的探测连接独占循环 4~7s（生产 75 次/分钟探测 ⇒ 循环
    /// 100% 被占住）。
    #[allow(clippy::result_large_err)] // WsError::Tungstenite 136B；Box 化属类型变更，超出行为零变更契约
    pub(crate) async fn accept_raw(&self) -> Result<RawConn> {
        match &self.source {
            ListenerSource::Tcp(l) => {
                let (tcp, remote) = l.accept().await.map_err(WsError::Io)?;
                let local = tcp.local_addr().ok();
                Ok(RawConn { source: RawSource::Tcp(tcp), remote, local })
            },
            #[cfg(unix)]
            ListenerSource::Unix(l) => {
                use xray_transport::system_listener::SystemListener as _;
                let conn = l.accept().await.map_err(WsError::Io)?;
                Ok(RawConn {
                    source: RawSource::Unix(conn),
                    remote: SocketAddr::from(([0, 0, 0, 0], 0)),
                    local: None,
                })
            },
        }
    }

    /// 每连接握手模板：配置 / 信任名单 / finalmask / TLS 一次取出。
    ///
    /// accept 循环取一次再 `clone()` 给每个 spawn 出的握手任务（全是 Arc 克隆，
    /// 零分配）。listener 本体留在循环内 ⇒ `close()` 后端口立即释放，不被在途
    /// 握手任务拖住（Go `Listener.Close()` 同语义）。
    pub(crate) fn handshake_template(
        &self,
        tls_config: Option<Arc<tokio_rustls::rustls::ServerConfig>>,
    ) -> HandshakeTemplate {
        HandshakeTemplate {
            configs: Arc::from(self.configs.clone()),
            trusted: Arc::from(self.trusted_x_forwarded_for.clone()),
            tcpmask: self.tcpmask.clone(),
            tls_config,
        }
    }

    /// 接受一条新连接，完成 WS 握手 + 校验 host/path + 提取 early data。
    ///
    /// **不支持 TLS**：明文 ws:// only。TLS 场景请用 [`accept_tls`](Self::accept_tls)。
    /// 生产 accept 循环不走本方法（见 `accept_raw`）。
    #[allow(clippy::result_large_err)] // WsError::Tungstenite 136B；Box 化属类型变更，超出行为零变更契约
    pub async fn accept(&self) -> Result<AcceptedConn> {
        let raw = self.accept_raw().await?;
        self.handshake_template(None).handshake(raw).await
    }

    /// 接受一条新连接，先做 TLS 握手再 WS 握手。
    ///
    /// 流程：TCP accept → PROXY protocol（可选）→ TLS accept → WS handshake。
    /// 对应 Go `tls.NewListener(l, tlsConfig)` 包装 TCP listener。
    /// 生产 accept 循环不走本方法（见 `accept_raw`）。
    #[allow(clippy::result_large_err)] // WsError::Tungstenite 136B；Box 化属类型变更，超出行为零变更契约
    pub async fn accept_tls(
        &self,
        tls_config: Arc<tokio_rustls::rustls::ServerConfig>,
    ) -> Result<AcceptedConn> {
        let raw = self.accept_raw().await?;
        self.handshake_template(Some(tls_config)).handshake(raw).await
    }

    /// ALPN=h2 时的 h2 拒绝服务（wsh2 修复）。
    ///
    /// Go 端 net/http 对 ws TLS listener 自动装配 h2（`hub.go:158`），gorilla
    /// upgrader 对 h2 请求回 400（h2 剥除 connection-specific 头，`Connection:
    /// upgrade` 校验必败）。host/path 不匹配仍回 404——对齐 Go requestHandler
    /// （hub.go:41-52）的校验顺序：host 404 → path 404 → upgrader 400。
    /// h2 上 host 在 `:authority` 伪头（`uri().host()`），Host header 回落——
    /// 同 splithttp dispatch_request 语义（对齐 Go `r.Host`）。
    async fn serve_h2_reject<S>(stream: S, configs: Arc<[Arc<Config>]>)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        use hyper::service::service_fn;
        use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};

        let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
            let host = req
                .uri()
                .host()
                .map(str::to_owned)
                .or_else(|| {
                    req.headers()
                        .get(hyper::header::HOST)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned)
                })
                .unwrap_or_default();
            let matched = configs.iter().any(|c| {
                (c.host.is_empty()
                    || xray_common::protocol::http::is_valid_http_host(&host, &c.host))
                    && req.uri().path() == c.normalized_path()
            });
            let status = if matched { StatusCode::BAD_REQUEST } else { StatusCode::NOT_FOUND };
            async move {
                Ok::<_, std::convert::Infallible>(
                    hyper::Response::builder()
                        .status(status)
                        .body(http_body_util::Full::new(bytes::Bytes::new()))
                        .expect("static status/body: builder cannot fail"),
                )
            }
        });

        let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
        builder.http2().timer(TokioTimer::new());
        // ponytail: hyper h2 serve 对客户端 hard close（无 GOAWAY，curl 超时/CF 断连）
        // 不退出——裸 TCP probe 实锤（hyper 层，与 TLS 无关；splithttp serve_http_conn
        // 同族形态 = bd 已登记的 s10 fd 泄漏族）。30s 外挂兜底强杀：400/404 响应毫秒级
        // 完成，30s 仅覆盖慢链路重传窗口。hyper 侧根因修复后可移除。
        let serve = builder.serve_connection(TokioIo::new(stream), svc);
        let _ = tokio::time::timeout(Duration::from_secs(30), serve).await;
    }

    /// 在已建立的流上做 WS 握手 + 多 path 路由 + early data + XFF + 心跳 ping。
    ///
    /// 多 path：在 `configs` 中按 (host, path) 匹配，找到的 config 决定 heartbeat_period。
    /// XFF：仅当 `trusted` 名单 header 命中时从 `X-Forwarded-For` 提取首个 IP 覆盖
    /// remote（port=0，对齐 Go ApplyTrustedXForwardedFor）。
    #[allow(clippy::result_large_err)] // 存量清零批次：result_large_err
    async fn ws_handshake<S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static>(
        stream: S,
        remote: SocketAddr,
        local: Option<SocketAddr>,
        configs: &[Arc<Config>],
        trusted: &[String],
    ) -> Result<AcceptedConn> {
        let configs_arc: Arc<[Arc<Config>]> = Arc::from(configs);
        let early_data_slot: Arc<parking_lot::Mutex<Vec<u8>>> = Arc::default();
        let xff_slot: Arc<parking_lot::Mutex<Option<IpAddr>>> = Arc::default();
        let matched_idx_slot: Arc<parking_lot::Mutex<Option<usize>>> = Arc::default();

        let ed_cb = Arc::clone(&early_data_slot);
        let xff_cb = Arc::clone(&xff_slot);
        let matched_cb = Arc::clone(&matched_idx_slot);
        let configs_cb = Arc::clone(&configs_arc);

        let callback = move |req: &Request, resp: Response| {
            let headers = req.headers();
            let req_path = req.uri().path();
            let req_host =
                headers.get(http::header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");

            // 1. 多 path 路由：找到匹配的 config（host 空放行/非空 Go IsValidHTTPHost
            //    精确匹配（lowercase+剥端口，H2 对齐 internet.go:8-16）+ path 严格匹配）。
            let matched = configs_cb.iter().position(|c| {
                let host_ok = c.host.is_empty()
                    || xray_common::protocol::http::is_valid_http_host(req_host, &c.host);
                let path_ok = req_path == c.normalized_path();
                host_ok && path_ok
            });
            let Some(idx) = matched else {
                let denied = tokio_tungstenite::tungstenite::http::Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Some("no matching host/path".into()))
                    .expect("fixed 404 response with fixed body");
                return Err(denied);
            };
            *matched_cb.lock() = Some(idx);

            // 2. Early data 提取：Sec-WebSocket-Protocol (base64 RawURL no pad)。
            let mut response = resp;
            if let Some(ed_header) = extract_early_data(headers) {
                if let Ok(val) =
                    tokio_tungstenite::tungstenite::http::HeaderValue::from_str(&ed_header.raw)
                {
                    response.headers_mut().insert("Sec-WebSocket-Protocol", val);
                }
                *ed_cb.lock() = ed_header.bytes;
            }

            // 3. X-Forwarded-For 信任门控提取（对应 Go hub.go:63-68
            //    ApplyTrustedXForwardedFor：默认不信任，名单命中才采纳）。
            if let Some(ip) = extract_xff_trusted(headers, trusted) {
                *xff_cb.lock() = Some(ip);
            }

            Ok(response)
        };

        // H14：握手全程 4s 超时（Go hub.go:27-33 Upgrader HandshakeTimeout: 4s；
        // 慢速/半开连接不再无限占用 accept 并发）。
        // bd i37bz：缓冲统一走 [`crate::config::ws_config`]（read/write 32 KiB，
        // 默认 128 KiB 的 in_buffer 是每连接常驻大头——64 在线 × 256 KiB ≈ 16 MiB）。
        let ws_stream = tokio::time::timeout(
            Duration::from_secs(4),
            accept_hdr_async_with_config(stream, callback, Some(crate::config::ws_config())),
        )
        .await
        .map_err(|_| WsError::HandshakeFailed("websocket handshake timeout (4s)".into()))?
        .map_err(|e| WsError::HandshakeFailed(format!("accept_hdr_async: {e}")))?;
        crate::LOG.debug(format!(
            "remote={remote} ws handshake done; per-conn tungstenite buffers: read={}B + write={}B (bd i37bz)",
            crate::config::ws_config().read_buffer_size,
            crate::config::ws_config().write_buffer_size,
        ));

        let early_data = early_data_slot.lock().clone();
        let xff_ip = xff_slot.lock().take();
        let matched_idx = matched_idx_slot.lock().take();

        // 4. Remote 决定：XFF 覆盖（port=0，对齐 Go forwardedAddrs[0]）。
        let final_remote = xff_ip.map(|ip| SocketAddr::new(ip, 0)).unwrap_or(remote);

        // 5. 匹配 config 的 heartbeat_period 启动 ping。Bug-B：缺省 30s 对称启用
        //（Go NewConnection 两侧都起 ping——服务端不 ping 时 NAT 掐断服务端方向）。
        let heartbeat_secs =
            matched_idx.and_then(|i| configs.get(i)).map(|c| c.heartbeat_period).unwrap_or(30);

        let mut conn = WsConnection::from_stream(ws_stream, Some(final_remote), local);
        if heartbeat_secs > 0 {
            conn.start_heartbeat(Duration::from_secs(heartbeat_secs as u64));
        }
        if !early_data.is_empty() {
            // 刚构造的连接读缓冲必空；early data 是握手后的首个逻辑消息。
            debug_assert!(conn.read_msg.is_none(), "fresh connection must have no pending message");
            conn.read_msg = Some(bytes::Bytes::from(early_data.clone()));
            conn.read_pos = 0;
        }
        Ok(AcceptedConn {
            conn: Box::new(conn) as Box<dyn Connection>,
            early_data,
            remote: final_remote,
        })
    }
}

/// 裸 accept 出的连接源（未做任何握手）。
enum RawSource {
    Tcp(tokio::net::TcpStream),
    /// unix 连接（`UnixConnection`，无 PROXY protocol/finalmask——对齐 Go
    /// system_listener UnixAddr 分支）。
    #[cfg(unix)]
    Unix(Box<dyn Connection>),
}

/// accept 循环取到的裸连接：PROXY protocol / finalmask / TLS / WS 升级全部未做。
///
/// 对应 Go `net.Listener.Accept()` 的返回值——accept 循环只做这一步，握手进
/// [`HandshakeTemplate::handshake`]（对齐 Go `http.Server.Serve` 每连接一个 goroutine）。
pub(crate) struct RawConn {
    source: RawSource,
    remote: SocketAddr,
    local: Option<SocketAddr>,
}

impl RawConn {
    /// 首字节窗：TCP 建连后首字节必须在 [`xray_transport::handshake_gate::FIRST_BYTE_TIMEOUT`]
    /// 内到达（`peek` 不消费字节，后续 PROXY/TLS/GET 仍从第 1 字节读）。
    ///
    /// 探测连接（连了不发一个字节）在此被快速清掉，不必等 4s 的 TLS/WS 窗；
    /// unix 连接无对应形态，直接放行。
    async fn wait_first_byte(&mut self) -> Result<()> {
        match &mut self.source {
            RawSource::Tcp(tcp) => xray_transport::handshake_gate::wait_first_byte(
                tcp,
                xray_transport::handshake_gate::FIRST_BYTE_TIMEOUT,
            )
            .await
            .map_err(|e| WsError::HandshakeFailed(format!("first byte wait: {e}"))),
            #[cfg(unix)]
            RawSource::Unix(_) => Ok(()),
        }
    }

    /// PROXY protocol（可选）+ finalmask 包装，返回 `(流, remote, local)`。
    ///
    /// PROXY 头是裸 `read_exact`（无自带超时），**必须**由调用方包限时窗——见
    /// [`HandshakeTemplate::handshake`] 的 4s。
    async fn into_transport(
        self,
        accept_proxy: bool,
        tcpmask: Option<&Arc<xray_transport::finalmask::TcpmaskManager>>,
    ) -> Result<(Box<dyn Connection>, SocketAddr, Option<SocketAddr>)> {
        match self.source {
            RawSource::Tcp(mut tcp) => {
                let mut remote = self.remote;
                if accept_proxy {
                    remote = read_proxy_protocol(&mut tcp).await?.unwrap_or(remote);
                }
                // finalmask（bd dppv）：Go hub.go:107 `FinalMask.Listen` 在 WS 握手
                // 前包住裸 TCP——读到的首字节必须是 mask 头而非 GET。空 manager = 恒等。
                let tcp: Box<dyn Connection> =
                    Box::new(xray_transport::connection::TcpConnection::new(tcp));
                let stream: Box<dyn Connection> = match tcpmask {
                    Some(m) => xray_transport::finalmask::wrap_conn_server_into_connection(m, tcp)
                        .map_err(WsError::Io)?,
                    None => tcp,
                };
                Ok((stream, remote, self.local))
            },
            #[cfg(unix)]
            RawSource::Unix(conn) => Ok((conn, self.remote, self.local)),
        }
    }
}

/// accept 循环的每连接握手模板：[`WsListener::handshake_template`] 取一次，
/// spawn 出的握手任务 `clone()` 自持（全是 Arc 克隆，零分配）。
///
/// listener 本体不进来 ⇒ `close()` 后端口立即释放，不被在途握手任务拖住
/// （Go `Listener.Close()` 同语义）。
#[derive(Clone)]
pub(crate) struct HandshakeTemplate {
    configs: Arc<[Arc<Config>]>,
    trusted: Arc<[String]>,
    tcpmask: Option<Arc<xray_transport::finalmask::TcpmaskManager>>,
    tls_config: Option<Arc<tokio_rustls::rustls::ServerConfig>>,
}

impl HandshakeTemplate {
    /// 单连接完整握手：PROXY protocol（4s 窗）→ finalmask → TLS → WS upgrade。
    ///
    /// 对应 Go `http.Server.Serve` 的每连接 goroutine——4s `ReadHeaderTimeout`
    /// 只作用在那一个连接内，accept 循环继续取新连接。时间窗放这里而不是循环里
    /// 是本票核心（bd 0wvne 实测：单条「连了不握手」的探测连接曾让好连接等
    /// 3706ms，TLS 档 3708ms，慢 TLS 两窗串行 7013ms，PROXY 档无界）。
    #[allow(clippy::result_large_err)] // WsError::Tungstenite 136B；Box 化属类型变更，超出行为零变更契约
    pub(crate) async fn handshake(self, mut raw: RawConn) -> Result<AcceptedConn> {
        let accept_proxy = self.configs.iter().any(|c| c.accept_proxy_protocol);
        // 两段式超时（bd 0wvne 判据 4）：先要求首字节在 2s 内到达——探测连接一个
        // 字节都不发，命中即清，不必等 4s；真实客户端（PROXY 头 / TLS ClientHello /
        // GET）首字节与 SYN 同批到达，不受影响。其后各协议的 4s 窗保持不变（慢网
        // 客户端不误伤）。
        raw.wait_first_byte().await?;
        // 明文档：PROXY 头读取同样要护栏（裸 read_exact 无界，曾让单连接永久占住
        // accept 循环）。WS 升级握手另有自身 4s 超时（H14，HandshakeTimeout）。
        let Some(tls_config) = self.tls_config else {
            let (stream, remote, local) = match tokio::time::timeout(
                Duration::from_secs(4),
                raw.into_transport(accept_proxy, self.tcpmask.as_ref()),
            )
            .await
            {
                Ok(Ok(v)) => v,
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    crate::LOG.debug("ws PROXY protocol read timeout (4s)");
                    return Err(WsError::HandshakeFailed(
                        "proxy protocol read timeout (4s)".into(),
                    ));
                },
            };
            return WsListener::ws_handshake(stream, remote, local, &self.configs, &self.trusted)
                .await;
        };
        // 0-RTT 排空开关：allowEarlyData=true 时 rustls ServerConfig 的
        // max_early_data_size>0（build_server_config 设置），此位即配置透传。
        let ed_enabled = tls_config.max_early_data_size > 0;
        // Go hub.go:143 http.Server{ReadHeaderTimeout: 4s}——deadline 在 TLS wrap 前
        // 生效，4s 覆盖 PROXY protocol 解析 + TLS 惰性握手全程。整段限时：半开/分片
        // ClientHello 的连接超时丢弃（串行 accept 下无超时的 rustls accept 即瘫痪全
        // inbound，httpupgrade P0 同族：半个 ClientHello 挂死 5 小时）。h2 拒绝服务
        // 另有 30s 兜底，在本窗之外不变。
        let (remote, tls_stream, local) =
            match tokio::time::timeout(Duration::from_secs(4), async {
                let (stream, remote, local) =
                    raw.into_transport(accept_proxy, self.tcpmask.as_ref()).await?;
                let acceptor = tokio_rustls::TlsAcceptor::from(tls_config);
                let tls_stream = acceptor
                    .accept(stream)
                    .await
                    .map_err(|e| WsError::HandshakeFailed(format!("tls accept: {e}")))?;
                Ok::<_, WsError>((remote, tls_stream, local))
            })
            .await
            {
                Ok(Ok((remote, tls_stream, local))) => (remote, tls_stream, local),
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    crate::LOG.debug("ws TLS accept timeout (4s, Go ReadHeaderTimeout)");
                    return Err(WsError::HandshakeFailed("tls accept timeout (4s)".into()));
                },
            };
        // TLS 0-RTT：rustls 把收到的 early data 缓在 ServerConnection 里，标准
        // 读路径不排空（tokio-rustls accept 直连 ServerConnection、不经 Acceptor
        // 的 Accepting::early_data()）——不在此取出，客户端随 0-RTT 发来的 ws
        // upgrade GET 会永远滞留缓冲、握手悬挂。仅在 max_early_data_size>0
        // （allowEarlyData=true）时走此路径，缺省配置零行为变化。
        let mut tls_stream = tls_stream;
        let mut early_bytes = Vec::new();
        if ed_enabled {
            if let Some(mut ed) = tls_stream.get_mut().1.early_data() {
                use std::io::Read as _;
                let _ = ed.read_to_end(&mut early_bytes);
            }
        }
        if !early_bytes.is_empty() {
            crate::LOG.info(format!(
                "bytes={} TLS 0-RTT early data accepted (prefixed to ws handshake)",
                early_bytes.len()
            ));
        }
        // wsh2 修复：ALPN 协商出 h2 时进 h2 拒绝服务，而非把 HTTP/2 帧喂给
        // http/1.1-only 的 ws_handshake（裸断根因：curl --http2 = 000，CF 回源
        // 协商 h2 后 CDN 族全挂）。Go hub.go:158 `http.Server.Serve(tls.NewListener)`
        // 由 net/http 对 TLS listener 自动装配 h2 层，gorilla upgrader 对 h2 请求
        // 回 400——此处对齐该行为。h2 服务随连接终结，Err 让 accept loop 继续。
        if tls_stream.get_ref().1.alpn_protocol() == Some(&b"h2"[..]) {
            // spawn 而非内联 await：扫描器 h2 探测常 hard-close，hyper h2 serve
            // 对此最长挂 30s——内联会钉死 accept loop（backlog 满转 521，
            // 2026-10-15 生产实锤）。Go goroutine 模型即后台并发处理。
            #[allow(
                clippy::disallowed_methods,
                reason = "②豁免（bd kwevg · §3.5.6）：h2 拒绝服务任务（防串行 accept 钉死）；任务寿命=一次拒绝响应（握手失败即退），短于任何组件停机窗，不迁托管口"
            )]
            tokio::spawn(WsListener::serve_h2_reject(tls_stream, self.configs.clone()));
            return Err(WsError::HandshakeFailed("http/2 request rejected".into()));
        }
        // 0-RTT 前缀流：有 early data 时先吐缓存字节再接 TLS 流；无 early data
        // 且开关关闭时保持裸流（缺省配置零变化、零包装）。
        if ed_enabled || !early_bytes.is_empty() {
            let stream = EarlyDataPrefixed { prefix: early_bytes, offset: 0, inner: tls_stream };
            return WsListener::ws_handshake(stream, remote, local, &self.configs, &self.trusted)
                .await;
        }
        WsListener::ws_handshake(tls_stream, remote, local, &self.configs, &self.trusted).await
    }
}

/// 解析出的 early data（原始 header 字符串 + 解码后字节）。
struct EarlyDataHeader {
    raw: String,
    bytes: Vec<u8>,
}

/// 从 `Sec-WebSocket-Protocol` header 解出 early data。
///
/// 对齐 Go `replacer = strings.NewReplacer("+", "-", "/", "_", "=", "")` +
/// `base64.RawURLEncoding.DecodeString`。Go 用 RawURLEncoding 但 replacer
/// 兼容标准 base64 客户端（把 +/= 替换为 -_ 空）。Rust 端用 URL_SAFE_NO_PAD
/// 直接解码（与 client.rs 编码端对称），不匹配返回 None。
fn extract_early_data(headers: &HeaderMap) -> Option<EarlyDataHeader> {
    let raw = headers.get("Sec-WebSocket-Protocol")?.to_str().ok()?;
    if raw.is_empty() {
        return None;
    }
    // 兼容 Go replacer：标准 base64 → RawURL。
    let normalized: String = raw
        .chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            '=' => '\0', // 移除 padding
            _ => c,
        })
        .filter(|c| *c != '\0')
        .collect();
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&normalized).ok()?;
    if bytes.is_empty() {
        return None;
    }
    Some(EarlyDataHeader { raw: raw.to_string(), bytes })
}

/// 按信任门控从 `X-Forwarded-For` header 提取首个 IP（最原始客户端）。
///
/// 对齐 Go `hub.go:63-68` + `common/protocol/http/headers.go::ApplyTrustedXForwardedFor`：
/// **仅当** `sockopt.trustedXForwardedFor` 名单中任一 header 在请求中出现时才采纳
/// XFF 首段（H1 修复：此前无条件信任，客户端可伪造源 IP）。其余情况一律 `None`
/// （调用方保持真实连接地址），并按 Go 语义打 warning：
/// - 无名单（默认不信任）→ "not configured" warning
/// - 有名单但名单 header 均不在场 → "potentially forged" warning
fn extract_xff_trusted(headers: &HeaderMap, trusted: &[String]) -> Option<IpAddr> {
    let val = headers.get("X-Forwarded-For")?.to_str().ok()?;
    if trusted.iter().any(|t| headers.contains_key(t.as_str())) {
        let first = val.split(',').next()?.trim();
        return first.parse::<IpAddr>().ok();
    }
    if trusted.is_empty() {
        crate::LOG.warn(format!(
            "xff={val} received \"X-Forwarded-For\" but \"sockopt.trustedXForwardedFor\" is not configured; ignoring it and using the real remote address"
        ));
    } else {
        crate::LOG.warn(format!("xff={val} ignored potentially forged \"X-Forwarded-For\""));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 确保 rustls CryptoProvider 在并行测试中只初始化一次
    fn ensure_crypto_provider() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
        });
    }

    #[test]
    fn extract_early_data_decodes_url_safe_no_pad() {
        // 客户端编码：URL_SAFE_NO_PAD("hello") = "aGVsbG8"
        let mut h = HeaderMap::new();
        h.insert("Sec-WebSocket-Protocol", "aGVsbG8".parse().unwrap());
        let ed = extract_early_data(&h).expect("decoded");
        assert_eq!(ed.bytes, b"hello");
        assert_eq!(ed.raw, "aGVsbG8");
    }

    #[test]
    fn extract_early_data_accepts_standard_base64_with_replacer() {
        // 标准 base64("hi!") = "aGkh"（no pad），含 +/= 时：("??") = "Pz8="
        let mut h = HeaderMap::new();
        h.insert("Sec-WebSocket-Protocol", "Pz8=".parse().unwrap());
        let ed = extract_early_data(&h).expect("decoded via replacer");
        assert_eq!(ed.bytes, b"??");
    }

    #[test]
    fn extract_early_data_empty_returns_none() {
        let mut h = HeaderMap::new();
        h.insert("Sec-WebSocket-Protocol", "".parse().unwrap());
        assert!(extract_early_data(&h).is_none());
    }

    #[test]
    fn extract_early_data_missing_header_returns_none() {
        let h = HeaderMap::new();
        assert!(extract_early_data(&h).is_none());
    }

    #[test]
    fn extract_early_data_invalid_base64_returns_none() {
        let mut h = HeaderMap::new();
        h.insert("Sec-WebSocket-Protocol", "@@@invalid".parse().unwrap());
        assert!(extract_early_data(&h).is_none());
    }

    // ===== H1：XFF 信任门控（对齐 Go ApplyTrustedXForwardedFor）=====

    fn hmap(kv: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in kv {
            let name = http::header::HeaderName::from_lowercase(k.to_ascii_lowercase().as_bytes())
                .unwrap();
            h.insert(name, v.parse().unwrap());
        }
        h
    }

    /// H1 回归：无 trusted 名单（默认）→ XFF 一律不采纳（此前无条件信任可伪造源 IP）。
    #[test]
    fn xff_rejected_by_default_without_trusted_list() {
        let h = hmap(&[("X-Forwarded-For", "1.2.3.4, 10.0.0.1")]);
        assert!(extract_xff_trusted(&h, &[]).is_none());
    }

    /// 名单命中 → 采纳首段 IP。
    #[test]
    fn xff_adopted_when_trusted_header_present() {
        let h = hmap(&[("X-Forwarded-For", "1.2.3.4, 10.0.0.1"), ("X-Real-IP", "x")]);
        let ip = extract_xff_trusted(&h, &["X-Real-IP".to_string()]).unwrap();
        assert_eq!(ip.to_string(), "1.2.3.4");
    }

    /// 有名单但名单 header 不在场 → 不采纳。
    #[test]
    fn xff_rejected_when_trusted_header_absent() {
        let h = hmap(&[("X-Forwarded-For", "1.2.3.4")]);
        assert!(extract_xff_trusted(&h, &["X-Real-IP".to_string()]).is_none());
    }

    /// XFF 缺失 → None（无告警路径）。
    #[test]
    fn xff_missing_returns_none() {
        let h = hmap(&[("X-Real-IP", "x")]);
        assert!(extract_xff_trusted(&h, &["X-Real-IP".to_string()]).is_none());
    }

    #[tokio::test]
    async fn accept_tls_completes_ws_handshake() {
        ensure_crypto_provider();
        // 1. 自签证书
        let cert_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = cert_params.self_signed(&key_pair).unwrap();
        let cert_der = cert.der().to_vec();
        let key_der = key_pair.serialize_der();

        // 2. rustls ServerConfig
        let key = rustls::pki_types::PrivateKeyDer::try_from(key_der).unwrap();
        let server_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![rustls::pki_types::CertificateDer::from(cert_der.clone())], key)
            .unwrap();
        let tls_config = std::sync::Arc::new(server_config);

        // 3. 启动 WsListener + accept_tls
        let ws_config = std::sync::Arc::new(crate::config::Config::default());
        let listener = WsListener::bind("127.0.0.1:0".parse().unwrap(), ws_config).await.unwrap();
        let addr = listener.local_addr().unwrap();

        #[allow(clippy::disallowed_methods, reason = "测试：accept_tls 任务")]
        let server_handle = tokio::spawn(async move {
            // accept_tls 应成功完成 TLS + WS 握手
            listener.accept_tls(tls_config).await
        });

        // 4. 客户端：TCP + TLS + WS connect
        // 构造信任自签证书的 client config
        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(rustls::pki_types::CertificateDer::from(cert_der)).unwrap();
        let client_config = std::sync::Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        );

        // tokio-tungstenite connect_async wss:// 需要原生 TLS connector
        // ponytail: 直接用 tokio-rustls 手动 TLS 后 tungstenite client_handshake
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let connector = tokio_rustls::TlsConnector::from(client_config);
        let tls_stream = connector.connect("localhost".try_into().unwrap(), tcp).await.unwrap();

        // WS 客户端握手
        use tokio_tungstenite::client_async;
        let ws_request = http::Request::builder()
            .method("GET")
            .uri(format!("ws://localhost:{}/", addr.port()))
            .header("Host", format!("localhost:{}", addr.port()))
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
            .body(())
            .unwrap();
        let (_ws_client, _resp) = client_async(ws_request, tls_stream).await.unwrap();

        // 5. 服务端 accept_tls 完成
        let accepted = server_handle.await.unwrap().unwrap();
        assert_eq!(
            accepted.remote.ip(),
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1))
        );
    }

    /// wsh2 回归：ALPN 协商出 h2 时必须得到 HTTP 响应（Go net/http + gorilla
    /// 行为：匹配 path → 400，不匹配 → 404），而非把 h2 帧喂给 http/1.1-only
    /// 握手后裸断（修复前 curl --http2 = 000，CF 回源 CDN 族全挂）。
    #[tokio::test]
    async fn accept_tls_alpn_h2_gets_http_response_not_bare_close() {
        use http_body_util::Empty;
        use hyper_util::rt::{TokioExecutor, TokioIo};

        ensure_crypto_provider();
        let cert_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = cert_params.self_signed(&key_pair).unwrap();
        let cert_der = cert.der().to_vec();
        let key = rustls::pki_types::PrivateKeyDer::try_from(key_pair.serialize_der()).unwrap();
        let mut server_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![rustls::pki_types::CertificateDer::from(cert_der.clone())], key)
            .unwrap();
        // 生产默认广播（xray-tls server_config.rs:246 对齐 Go GetTLSConfig）。
        server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

        let cfg = Arc::new(Config { path: "/ws".into(), ..Default::default() });
        let listener = WsListener::bind("127.0.0.1:0".parse().unwrap(), cfg).await.unwrap();
        let addr = listener.local_addr().unwrap();
        #[allow(clippy::disallowed_methods, reason = "测试：accept_tls 任务")]
        let server =
            tokio::spawn(async move { listener.accept_tls(Arc::new(server_config)).await });

        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(rustls::pki_types::CertificateDer::from(cert_der)).unwrap();
        let mut client_config = rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        client_config.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tls = connector.connect("localhost".try_into().unwrap(), tcp).await.unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]), "ALPN must negotiate h2");

        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .unwrap();
        #[allow(clippy::disallowed_methods, reason = "测试：h2 conn driver 任务")]
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        // 匹配 path → 400（gorilla：h2 剥除 Connection 头，upgrade 校验必败）。
        let req = hyper::Request::builder()
            .method("GET")
            .uri(format!("https://localhost:{}/ws", addr.port()))
            .header("host", format!("localhost:{}", addr.port()))
            .body(Empty::<bytes::Bytes>::new())
            .unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(5), sender.send_request(req))
            .await
            .expect("h2 response timeout")
            .expect("send_request");
        assert_eq!(resp.status(), 400, "h2 on matched path must get 400, not bare close");

        // 不匹配 path → 404（Go requestHandler host/path 校验先于 upgrader）。
        let req = hyper::Request::builder()
            .method("GET")
            .uri(format!("https://localhost:{}/wrong", addr.port()))
            .body(Empty::<bytes::Bytes>::new())
            .unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(5), sender.send_request(req))
            .await
            .expect("h2 response timeout")
            .expect("send_request");
        assert_eq!(resp.status(), 404, "h2 on unmatched path must get 404");

        // 收尾：显式 abort 两个 task（accept_tls 的 30s 兜底由 probe 实验背书，
        // 不在测试里等 30s；spawn task 悬持 IO 会卡测试进程退出）。
        drop(sender);
        conn_task.abort();
        server.abort();
    }

    // --- 多 path 路由 E2E ---

    #[tokio::test]
    async fn bind_multi_routes_by_path_and_rejects_unknown() {
        use tokio_tungstenite::{client_async, tungstenite::client::IntoClientRequest};

        let cfg1 = Arc::new(Config { path: "/foo".into(), ..Default::default() });
        let cfg2 = Arc::new(Config { path: "/bar".into(), ..Default::default() });
        let listener = Arc::new(
            WsListener::bind_multi("127.0.0.1:0".parse().unwrap(), vec![cfg1, cfg2]).await.unwrap(),
        );
        let addr = listener.local_addr().unwrap();

        // /foo 匹配。
        let l1 = Arc::clone(&listener);
        #[allow(clippy::disallowed_methods, reason = "测试：路由 accept 任务")]
        let s1 = tokio::spawn(async move { l1.accept().await });
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!("ws://127.0.0.1:{}/foo", addr.port()).into_client_request().unwrap();
        let (_ws, _resp) = client_async(req, tcp).await.expect("/foo should match");
        let _ = s1.await.unwrap().unwrap();

        // /bar 匹配。
        let l2 = Arc::clone(&listener);
        #[allow(clippy::disallowed_methods, reason = "测试：路由 accept 任务")]
        let s2 = tokio::spawn(async move { l2.accept().await });
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!("ws://127.0.0.1:{}/bar", addr.port()).into_client_request().unwrap();
        let (_ws, _resp) = client_async(req, tcp).await.expect("/bar should match");
        let _ = s2.await.unwrap().unwrap();

        // /baz 不匹配 → 握手失败。
        let l3 = Arc::clone(&listener);
        #[allow(clippy::disallowed_methods, reason = "测试：路由 accept 任务")]
        let s3 = tokio::spawn(async move { l3.accept().await });
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!("ws://127.0.0.1:{}/baz", addr.port()).into_client_request().unwrap();
        let result = client_async(req, tcp).await;
        assert!(result.is_err(), "/baz should not match");
        assert!(s3.await.unwrap().is_err(), "server accept should fail too");
    }

    // --- XFF 覆盖 E2E ---

    #[tokio::test]
    async fn xff_header_overrides_remote_addr() {
        use tokio_tungstenite::{client_async, tungstenite::client::IntoClientRequest};

        let cfg = Arc::new(Config::default());
        let mut listener = WsListener::bind("127.0.0.1:0".parse().unwrap(), cfg).await.unwrap();
        // H1 语义：仅 sockopt.trustedXForwardedFor 名单命中才采纳 XFF——
        // 测试须配置名单，否则空名单=永不采纳（防伪造）。
        listener.trusted_x_forwarded_for = vec!["X-Real-IP".to_string()];
        let listener = Arc::new(listener);
        let addr = listener.local_addr().unwrap();

        let l = Arc::clone(&listener);
        #[allow(clippy::disallowed_methods, reason = "测试：XFF accept 任务")]
        let server = tokio::spawn(async move { l.accept().await });

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut req = format!("ws://127.0.0.1:{}/", addr.port()).into_client_request().unwrap();
        req.headers_mut().insert("X-Forwarded-For", "203.0.113.5".parse().unwrap());
        req.headers_mut().insert("X-Real-IP", "1.1.1.1".parse().unwrap());
        let (_ws, _resp) = client_async(req, tcp).await.unwrap();

        let accepted = server.await.unwrap().unwrap();
        assert_eq!(accepted.remote.ip(), "203.0.113.5".parse::<IpAddr>().unwrap());
        assert_eq!(accepted.remote.port(), 0, "XFF override sets port to 0");
    }

    /// wsh2-accept-stall 回归（2026-10-15 生产实锤：扫描器 h2 探测 hard-close
    /// 挂 serve_h2_reject 最长 30s，串行 accept loop 被钉死 → backlog 满 → CF 521）。
    /// 3 条 h2 连接握手后静默 keep-alive，同时 http/1.1 ws 握手必须 <2s 完成——
    /// 修复前（内联 await）此测试红（h2 服务不终结则 accept 永不返回），
    /// 修复后（spawn 后台）转绿；回滚修复必须复红。
    #[tokio::test]
    async fn accept_tls_h2_keepalive_does_not_stall_ws_accept() {
        use tokio_tungstenite::client_async;

        ensure_crypto_provider();
        let cert_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = cert_params.self_signed(&key_pair).unwrap();
        let cert_der = cert.der().to_vec();
        let key = rustls::pki_types::PrivateKeyDer::try_from(key_pair.serialize_der()).unwrap();
        let mut server_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![rustls::pki_types::CertificateDer::from(cert_der.clone())], key)
            .unwrap();
        // 生产默认广播（xray-tls server_config.rs:246 对齐 Go GetTLSConfig）。
        server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let tls_config = Arc::new(server_config);

        let cfg = Arc::new(Config { path: "/ws".into(), ..Default::default() });
        let listener = WsListener::bind("127.0.0.1:0".parse().unwrap(), cfg).await.unwrap();
        let addr = listener.local_addr().unwrap();

        // 生产同款串行 accept loop（修复点所在语义）：h2 拒绝返回 Err 继续循环
        #[allow(clippy::disallowed_methods, reason = "测试：串行 accept loop（生产同款语义）")]
        let _accept_loop = tokio::spawn(async move {
            loop {
                let _ = listener.accept_tls(tls_config.clone()).await;
            }
        });

        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(rustls::pki_types::CertificateDer::from(cert_der.clone())).unwrap();

        // 3 条并发 h2 连接：TLS 握手后静默 keep-alive（模拟扫描器探测挂住不关）
        let mut h2_client = rustls::ClientConfig::builder()
            .with_root_certificates(root_store.clone())
            .with_no_client_auth();
        h2_client.alpn_protocols = vec![b"h2".to_vec()];
        let h2_connector = tokio_rustls::TlsConnector::from(Arc::new(h2_client));
        for _ in 0..3 {
            // 容忍连接失败：修复前 accept loop 被 h2#1 钉死后，后续 TLS 握手
            // 在服务端 4s 超时——红在下方 ws 断言处，此处失败不影响判定
            if let Ok(Ok(tls)) = tokio::time::timeout(Duration::from_secs(3), async {
                let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
                h2_connector.connect("localhost".try_into().unwrap(), tcp).await
            })
            .await
            {
                assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
                // 持有连接 30s 不关（keep-alive），模拟 hard-close 前的探测驻留
                #[allow(clippy::disallowed_methods, reason = "测试：h2 keep-alive 驻留任务")]
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    drop(tls);
                });
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        // 第 4 条：http/1.1 ALPN 真实 ws 握手——修复后必须 <2s 完成
        // （修复前被 h2 服务内联 await 钉死串行 accept，此步必超时红）
        let mut ws_client = rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        ws_client.alpn_protocols = vec![b"http/1.1".to_vec()];
        let ws_connector = tokio_rustls::TlsConnector::from(Arc::new(ws_client));

        let ws_tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async move {
            let tls = ws_connector.connect("localhost".try_into().unwrap(), ws_tcp).await.unwrap();
            let req = http::Request::builder()
                .method("GET")
                .uri(format!("ws://localhost:{}/ws", addr.port()))
                .header("Host", format!("localhost:{}", addr.port()))
                .header("Connection", "Upgrade")
                .header("Upgrade", "websocket")
                .header("Sec-WebSocket-Version", "13")
                .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
                .body(())
                .unwrap();
            let (_ws, resp) = client_async(req, tls).await.unwrap();
            assert_eq!(
                resp.status(),
                http::StatusCode::SWITCHING_PROTOCOLS,
                "ws handshake must succeed while h2 keep-alive conns are being served"
            );
        })
        .await
        .expect("ws handshake must complete <2s while h2 keep-alive conns are being served");
    }
}
