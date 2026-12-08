//! SplitHTTP 服务端 hub（inbound listener）。
//!
//! 对应 Go `transport/internet/splithttp/hub.go` 的 `Listen` + `requestHandler`。
//!
//! ## 架构
//!
//! ```text
//! HTTP client ──POST──→ [hub handler] ──push──→ UploadQueue (per session)
//!                                               ↓
//!                          [forwarder task] ←───┘
//!                               ↓
//!                    ServerConn.reader ──→ dispatcher
//!                    ServerConn.writer ←── dispatcher
//!                               ↓
//!                    [response task] ──→ HTTP GET response ──→ client download
//! ```
//!
//! 三种模式：
//! - **packet-up**：POST `{path}/{session}/{seq}`，body = 单包 payload → push 到 UploadQueue
//! - **stream-up**：POST `{path}/{session}` (无 seq)，body = 流式上传 → push 流式 Reader
//! - **stream-down**：GET `{path}/{session}` → 创建 ServerConn 交给 dispatcher，
//!   reader=UploadQueue（上行数据），writer=HTTP response body（下行数据）
//! - **stream-one**：GET `{path}` (无 session) → 类似 stream-down 但无 session

pub mod dl_stream;
pub mod handler;
pub mod meta;
pub mod session;

use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

pub use meta::RequestMetaInfo;
pub use session::{HttpSession, SessionMap};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpListener as TokioTcpListener,
};
use xray_transport::connection::Connection;

use crate::{
    config::Config,
    error::{Result, SplitHttpError},
};

/// 服务端连接：reader（上行数据）+ writer（下行数据）+ 地址元数据。
///
/// 对应 Go `splitConn`。dispatcher 通过 reader 读客户端上传数据（来自 UploadQueue），
/// 通过 writer 写下行数据（转发到 HTTP GET response body）。
///
/// 直接实现 [`Connection`]（bd n8b4e）：两条管道即 dispatcher 的读写端，不再经
/// `tokio::io::duplex` + 泵任务中转（原形态每 64 KiB 白付一次 read+write + 一次
/// 任务唤醒）。
///
/// `close_signal`：服务端 GET 断开（会话终结）时置位，ServerConn 的 poll_read
/// 随即注入 EOF——对齐 Go hub.go:399 GET handler 退出时的 `conn.Close()`：
/// 客户端断开后整个 splitConn 必须立即终结，而非滞留至 dispatcher 的
/// ConnectionIdle（默认 300s）超时。
/// 机制（issue #22）：粘滞 `AtomicBool` + `AtomicWaker`——close 先发布标志再唤醒
/// 已注册读侧；旧 `Notify` 每次 poll 重建 `Notified` 并在 Pending 时 drop，waiter
/// 被注销后 `notify_waiters` 不保 permit，close 后 pending 读侧唤不醒（丢唤醒）。
#[derive(Clone)]
pub struct ServerConnCloseSignal {
    flag: Arc<std::sync::atomic::AtomicBool>,
    waker: Arc<futures_util::task::AtomicWaker>,
}

impl ServerConnCloseSignal {
    /// 创建配对的关闭信号（一个给 ServerConn，一个给守护方）。
    #[must_use]
    pub fn new() -> (Self, Self) {
        let a = Self {
            flag: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            waker: Arc::new(futures_util::task::AtomicWaker::new()),
        };
        let b = a.clone();
        (a, b)
    }

    /// 触发关闭（幂等）：先发布粘滞标志，再唤醒已注册的等待者。
    pub fn close(&self) {
        self.flag.store(true, std::sync::atomic::Ordering::Release);
        self.waker.wake();
    }

    fn poll_closed(&mut self, cx: &mut Context<'_>) -> bool {
        if self.flag.load(std::sync::atomic::Ordering::Acquire) {
            return true;
        }
        // 注册后二次检查标志：close 可能落在首次检查与注册之间（其 wake 扑空），
        // store(Release) 先于 wake 发生 ⇒ 二次 Acquire 必能捕获，不会永久 Pending。
        self.waker.register(cx.waker());
        if self.flag.load(std::sync::atomic::Ordering::Acquire) {
            return true;
        }
        false
    }
}

pub struct ServerConn {
    /// 上行数据 reader（UploadQueue → dispatcher）。
    pub reader: Box<dyn AsyncRead + Unpin + Send + Sync>,
    /// 下行数据 writer（dispatcher → HTTP response body）。
    pub writer: Box<dyn AsyncWrite + Unpin + Send + Sync>,
    /// 远端地址。
    pub remote_addr: SocketAddr,
    /// 本地地址。
    pub local_addr: SocketAddr,
    /// 会话终结信号（server GET 断开 → 上行读注入 EOF）。
    pub close_signal: ServerConnCloseSignal,
}

impl AsyncRead for ServerConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.close_signal.poll_closed(cx) {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut *self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for ServerConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.writer).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.writer).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.writer).poll_shutdown(cx)
    }
}

impl Connection for ServerConn {
    fn remote_addr(&self) -> io::Result<Option<SocketAddr>> {
        Ok(Some(self.remote_addr))
    }

    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        Ok(Some(self.local_addr))
    }
}

/// 新连接回调（对应 Go `internet.ConnHandler`）。
///
/// 每次 GET（stream-down / stream-one）请求到达时调用，把 ServerConn 交给上层 dispatcher。
pub trait HubConnHandler: Send + Sync {
    /// 接收新连接。dispatcher 在此方法返回后开始读写 ServerConn。
    fn add_conn(&self, conn: ServerConn);
}

/// SplitHTTP 服务端 listener。对应 Go `Listener struct`。
pub struct HubListener {
    config: Arc<Config>,
    tcp_listener: TokioTcpListener,
    local_addr: SocketAddr,
    sessions: Arc<SessionMap>,
    conn_handler: Arc<dyn HubConnHandler>,
    /// §3.5.6 ①类托管：hub 账本 **owner**（ADR-0004 §2.2 Q5，B2 破环后唯一强引用）。
    /// `SessionMap` 只持弱引用句柄 ⇒ 每连接任务经 `Arc<HandlerContext>` 反向持有本表
    /// 不再形成自引用环。寿命 = 本 listener（`serve` 期间）。
    scope: xray_frame::scope::ComponentScope,
}

impl HubListener {
    /// 绑定 TCP 地址并构造 listener。对应 Go `ListenXH` 的 TCP 分支。
    ///
    /// # Errors
    /// - [`SplitHttpError::ListenFailed`]：TCP bind 失败
    pub async fn bind(
        addr: SocketAddr,
        config: Arc<Config>,
        conn_handler: Arc<dyn HubConnHandler>,
    ) -> Result<Self> {
        let tcp_listener = xray_transport::system_listener::bind_tcp_listener(
            addr,
            xray_transport::system_listener::effective_listen_backlog(),
        )
        .await
        .map_err(|e| SplitHttpError::ListenFailed(e.to_string()))?;
        let local_addr =
            tcp_listener.local_addr().map_err(|e| SplitHttpError::ListenFailed(e.to_string()))?;
        let scope = xray_frame::scope::ComponentScope::new("splithttp-hub");
        Ok(Self {
            config,
            tcp_listener,
            local_addr,
            sessions: Arc::new(SessionMap::new(&scope)),
            conn_handler,
            scope,
        })
    }

    /// 监听器本地地址。
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// 运行 accept 循环（消费 self）。每个 TCP 连接 spawn 一个 hyper http1 服务。
    ///
    /// 返回条件：listener 被关闭（IO 错误）；或 `scMaxEachPostBytes` / `scMaxBufferedPosts`
    /// 非法（[`SplitHttpError::InvalidConfig`]，进循环前即返回）。
    pub async fn serve(self) -> Result<()> {
        // bd imhvg(b)：`serverMaxHeaderBytes` → h1 head 缓冲上限 + h2
        // SETTINGS_MAX_HEADER_LIST_SIZE（与 TLS 路径 serve_http_conn 同源）。
        // 在 `self.config` 移入 HandlerContext 之前取值。
        let max_head_bytes = self.config.normalized_server_max_header_bytes().max(8192) as usize;
        // h2Params（Go hub.go:559-565）：listener 启动期解析一次，失败即拒启
        // （`json.Unmarshal` 失败在 Go 里是 `failed to parse HTTP2Config` 启动失败）。
        let h2_params = crate::h2_params::H2Params::parse(&self.config.h2_params)?.map(Arc::new);
        let ctx = Arc::new(handler::HandlerContext {
            config: Arc::clone(&self.config),
            h2_params,
            host: self.config.host.clone(),
            base_path: self.config.normalized_path(),
            local_addr: self.local_addr,
            sessions: Arc::clone(&self.sessions),
            conn_handler: Arc::clone(&self.conn_handler),
            max_buffered_posts: self.config.sc_max_buffered_posts_limit()?,
            sc_max_each_post_bytes: self.config.sc_max_each_post_bytes_limit()?,
        });
        // §3.5.6 ①类：每 TCP 连接的 hyper 服务任务归 hub 托管口（listener close
        // 关闸，transport 族关闸档——ADR-0004 §2.2 Q1：不杀已建立连接；Drop
        // 不作中止保证，§2.2 Q3）。任务住在本账本里 ⇒ 只持弱引用句柄（B2 破环）。
        let hub_scope = self.scope.downgrade();
        loop {
            let (stream, peer_addr) = match self.tcp_listener.accept().await {
                Ok(conn) => conn,
                Err(e) => return Err(SplitHttpError::ListenFailed(e.to_string())),
            };
            let io = hyper_util::rt::TokioIo::new(stream);
            let ctx = Arc::clone(&ctx);
            // 拒发分流（预期停机 DEBUG / 容量限频 WARN / NoRuntime ERROR）与
            // 计数归持有件（R3/S7 共享件）；拒发即连接随 io 释放（对端 EOF）。
            let _ = hub_scope.spawn(async move {
                use hyper::service::service_fn;
                // `ctx` 随 `svc` 闭包移走 ⇒ 先取 h2Params。
                let h2_params = ctx.h2_params.clone();
                let svc = service_fn(move |req| {
                    let ctx = Arc::clone(&ctx);
                    async move {
                        Ok::<_, std::convert::Infallible>(
                            handler::handle_request(req, peer_addr, &ctx).await,
                        )
                    }
                });
                // 自动协商 H1/H2：H2 preface 检测，回退到 H1
                let mut builder = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                );
                // bd wz2b S2：与 transport.rs serve_http_conn 同款 h2 显式流控——
                // 零设置时收窗 1MB/1MB + 每流 send 400KB 全量默认钉（R3 复核
                // caller 全表：明面 listener 与 TLS 路径同构，只差 ALPN）。
                // bd xzg3x：明文/unix 无握手 → 无 RTT 信号，取静态保底
                // （`server_fallback` = 16MB 流窗 / 32MB 连窗 / 档位 send_buf 8-32MiB）；
                // bench env 覆盖（`XRAY_H2_*_OVERRIDE_BYTES`）与 serve_http_conn 同源生效。
                let win = crate::flow_window::server_windows();
                builder.http1().max_buf_size(max_head_bytes);
                builder
                    .http2()
                    .timer(hyper_util::rt::TokioTimer::new())
                    .max_header_list_size(max_head_bytes as u32)
                    .max_send_buf_size(win.max_send_buf)
                    .initial_stream_window_size(win.stream_window)
                    .initial_connection_window_size(win.connection_window);
                // h2Params（Go hub.go:559-565）：显式字段覆盖上面的默认值；
                // 未配置 ⇒ None ⇒ 零 setter（默认行为逐字节不变）。
                if let Some(p) = &h2_params {
                    p.apply(&mut builder.http2());
                }
                let _ = builder.serve_connection(io, svc).await;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    /// bd xzg3x：明文/unix `serve` 取窗 = 服务端静态保底（无握手 → 无 RTT 信号，
    /// 不探针）；send_buf 按内存档位（tiny 8MiB、small/medium/large 32MiB，逐档值
    /// 由 `flow_window` 单测四档断言钉住）。削弱窗值必红。
    #[test]
    fn plaintext_serve_windows_equal_pre_fix_static() {
        let win = crate::flow_window::server_windows();
        assert_eq!(win.stream_window, 16 * 1024 * 1024, "修前 initial_stream_window_size");
        assert_eq!(win.connection_window, 32 * 1024 * 1024, "修前 initial_connection_window_size");
        assert_eq!(
            win,
            crate::flow_window::server_fallback(
                xray_frame::budget::plan::MemoryPlan::cached().tier
            )
        );
    }

    /// GH #572：非法 `scMaxEachPostBytes` 在进入 accept 循环**之前**拒启。修前
    /// `to as usize` 把负上界回绕成巨大上限（等于关掉请求体上限）后照常监听 ⇒
    /// 本用例挂在 accept 循环里超时。
    #[tokio::test]
    async fn serve_rejects_invalid_sc_max_each_post_bytes_before_accept_loop() {
        use std::sync::Arc;

        use super::{Config, HubConnHandler, HubListener, ServerConn, SplitHttpError};
        struct NoopConnHandler;
        impl HubConnHandler for NoopConnHandler {
            fn add_conn(&self, _conn: ServerConn) {}
        }
        for (from, to) in [(-5, -5), (-5, 5), (0, 8), (900_000, 100_000)] {
            let config = Arc::new(Config {
                sc_max_each_post_bytes: Some(crate::config::RangeConfig::new(from, to)),
                ..Default::default()
            });
            let listener = HubListener::bind(
                "127.0.0.1:0".parse().unwrap(),
                config,
                Arc::new(NoopConnHandler),
            )
            .await
            .expect("bind");
            let served =
                tokio::time::timeout(std::time::Duration::from_secs(3), listener.serve()).await;
            let err = match served {
                Ok(Err(e)) => e,
                Ok(Ok(())) => panic!("from={from} to={to}: serve 不应正常返回"),
                Err(_) => panic!(
                    "from={from} to={to}: serve 未在 accept 前拒绝非法 scMaxEachPostBytes（进了 accept 循环）"
                ),
            };
            assert!(
                matches!(&err, SplitHttpError::InvalidConfig(m) if m.contains("scMaxEachPostBytes")),
                "from={from} to={to}: {err}"
            );
        }
    }
}
