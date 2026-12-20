//! 反向代理数据流（yamux 多路复用模式）。
//!
//! Bridge（客户端）：单条 TCP 连接到 portal，上面承载多个并发子流。
//! Portal（服务端）：接受 bridge 连接 → yamux → 路由每个子流到 outbound。
//!
//! ## 数据流
//!
//! ```text
//! [用户连接] → [Bridge] ──TCP(yamux)──▶ [Portal] → [Outbound] → [目标]
//!                            │ 子流1 ────────────────▶
//!                            │ 子流2 ────────────────▶
//!                            │ 子流N ────────────────▶
//! ```
//!
//! 使用 paritytech/yamux crate，线格式与 Go hashicorp/yamux 完全互通。
//!
//! ## yamux 0.14 驱动模型
//!
//! yamux `Connection` 使用手动 poll API（`poll_next_inbound` / `poll_new_outbound`），
//! 必须持续调用 `poll_next_inbound` 来驱动连接（处理入站帧、窗口更新、ping/pong）。
//! 我们在后台 task 中用 `std::future::poll_fn` 轮询驱动。
//!
//! Bridge/Portal 两侧的 TCP 均为 tokio 类型，yamux 使用 futures trait，
//! 通过 `tokio_util::compat` 适配层桥接。

use std::{
    future::Future,
    io,
    net::SocketAddr,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use skeleton_infra::fx::FxScope;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use xray_frame::scope::ComponentScope;

/// yamux 子流（tokio `AsyncRead` + `AsyncWrite`）。
///
/// 由 [`YamuxBridge::open_stream`] 返回 / 传递给 [`serve_portal`] 回调。
/// 底层是 yamux `Stream` 经 compat 适配后的 tokio I/O 对象。
pub type MuxStream = Compat<yamux::Stream>;

/// tokio TcpStream 经 compat 后的类型（yamux `Connection` 的底层 I/O）。
type CompatTcp = Compat<TcpStream>;

/// 单条 carrier（bridge TCP 会话）结束后其子流的排空上限。
///
/// 子流在 carrier 断开后无可服务的对端，排空 = 关闸 + abort 在途 + 等净；
/// 超时只兜「不可让渡」段（ADR-0004 §2.2 Q2 `drain` 三段语义）。
const CARRIER_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// portal accept 瞬时错误退避初值（指数翻倍至 [`PORTAL_ACCEPT_BACKOFF_MAX`]）。
const PORTAL_ACCEPT_BACKOFF_INITIAL: Duration = Duration::from_millis(50);

/// portal accept 瞬时错误退避上限（有界，防永久错误下无界等待/忙旋）。
const PORTAL_ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);

/// 同文本连续瞬时错误时，每 N 次仍保留一条 warn（其余降 debug，防日志风暴）。
const PORTAL_ACCEPT_REPEAT_WARN_EVERY: u64 = 100;

// ---------------------------------------------------------------------------
// Bridge（客户端）
// ---------------------------------------------------------------------------

/// Bridge 客户端：通过单条 TCP（yamux 会话）连接 portal，提供并发子流开启能力。
///
/// 对应 Go `app/reverse/bridge.go` 的 `BridgeWorker`——在单条 yamux 会话上
/// 承载所有入站连接的子流。
pub struct YamuxBridge {
    /// 向驱动 task 发送 open-stream 请求。
    open_tx: mpsc::Sender<oneshot::Sender<io::Result<MuxStream>>>,
    /// B6（bd t975）：drive_bridge 驱动任务唯一托管口（坑约束 5）。scope 随
    /// Self drop 兜底 abort；协作收尾仍走 open_tx 关闭（驱动见 None 自退）。
    // fx 仅经 drop glue 生效（JoinSet 兜底 abort），无显式读点。
    #[allow(dead_code)]
    fx: Arc<FxScope>,
}

impl YamuxBridge {
    /// 连接 portal，建立 yamux 会话，启动后台驱动 task。
    pub async fn connect(portal_addr: String) -> io::Result<Self> {
        let tcp = TcpStream::connect(&portal_addr).await?;
        tcp.set_nodelay(true).ok();
        Self::connect_on(tcp).await
    }

    /// 在已有 TCP 连接上建立 yamux 客户端会话（测试 / 已有连接复用）。
    pub async fn connect_on(tcp: TcpStream) -> io::Result<Self> {
        let conn =
            yamux::Connection::new(tcp.compat(), yamux::Config::default(), yamux::Mode::Client);
        let (open_tx, open_rx) = mpsc::channel(64);
        let fx = Arc::new(FxScope::new());
        let Some(_driver) = xray_frame::compat::spawn_tracked_graceful(
            &fx,
            &xray_frame::compat::log(),
            "reverse yamux driver",
            drive_bridge(conn, open_rx),
        ) else {
            return Err(io::Error::other("yamux bridge driver spawn rejected"));
        };
        Ok(Self { open_tx, fx })
    }

    /// 在 yamux 会话上打开一个新子流。
    ///
    /// 多次调用复用同一 TCP 连接——这是与 Go 版一致的多路复用行为。
    pub async fn open_stream(&self) -> io::Result<MuxStream> {
        let (tx, rx) = oneshot::channel();
        self.open_tx.send(tx).await.map_err(|_| io::Error::other("bridge driver stopped"))?;
        rx.await.map_err(|_| io::Error::other("bridge driver dropped reply"))?
    }
}

/// Bridge 驱动 task：轮询 yamux 连接（驱动帧处理），同时响应 open-stream 请求。
///
/// `poll_next_inbound` 即使在 Bridge 端（不期望入站子流）也必须持续调用——
/// 它是连接状态机的唯一驱动力（刷新写缓冲、处理窗口更新、ping/pong）。
async fn drive_bridge(
    mut conn: yamux::Connection<CompatTcp>,
    mut open_rx: mpsc::Receiver<oneshot::Sender<io::Result<MuxStream>>>,
) {
    enum Action {
        Done,
        Open(oneshot::Sender<io::Result<MuxStream>>),
    }

    loop {
        // 单次 poll 同时驱动连接 + 检查 open 请求，避免双重 &mut conn 借用。
        let action = std::future::poll_fn(|cx: &mut Context<'_>| -> Poll<Action> {
            // 先排空入站子流（Bridge 端不应有，但安全丢弃）。
            loop {
                match conn.poll_next_inbound(cx) {
                    Poll::Ready(None) | Poll::Ready(Some(Err(_))) => {
                        return Poll::Ready(Action::Done);
                    },
                    Poll::Ready(Some(Ok(_))) => continue, // 丢弃意外的入站子流
                    Poll::Pending => break,
                }
            }
            // 检查 open-stream 请求。
            match open_rx.poll_recv(cx) {
                Poll::Ready(None) => Poll::Ready(Action::Done),
                Poll::Ready(Some(req)) => Poll::Ready(Action::Open(req)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await;

        match action {
            Action::Done => break,
            Action::Open(req) => {
                // poll_new_outbound 仅创建 stream handle（无 socket I/O），立即返回。
                let result = std::future::poll_fn(|cx| conn.poll_new_outbound(cx))
                    .await
                    .map(|s| s.compat())
                    .map_err(map_yamux_err);
                let _ = req.send(result);
            },
        }
    }
    tracing::debug!("bridge yamux driver exited");
}

// ---------------------------------------------------------------------------
// Portal（服务端）
// ---------------------------------------------------------------------------

/// portal accept 源：生产实现 = [`TcpListener`]；测试可注入确定性错误序列。
pub trait PortalAcceptor {
    /// 等待下一条 bridge TCP 连接。
    fn accept(&mut self) -> impl Future<Output = io::Result<(TcpStream, SocketAddr)>> + Send + '_;
}

impl PortalAcceptor for TcpListener {
    fn accept(&mut self) -> impl Future<Output = io::Result<(TcpStream, SocketAddr)>> + Send + '_ {
        TcpListener::accept(self)
    }
}

/// 显式瞬时白名单：只有这些错误可退避重试，其余（含未知/注入的永久错误）
/// 一律视为终态返回调用方（GH #719）。
fn is_transient_accept_error(e: &io::Error) -> bool {
    use io::ErrorKind::{
        ConnectionAborted, ConnectionReset, Interrupted, OutOfMemory, ResourceBusy, TimedOut,
        WouldBlock,
    };
    match e.kind() {
        WouldBlock | Interrupted | ConnectionAborted | ConnectionReset | TimedOut | OutOfMemory
        | ResourceBusy => true,
        _ => {
            let lower = e.to_string().to_ascii_lowercase();
            // EMFILE/ENFILE 无稳定 ErrorKind（同 accept_policy 文本兜底）。
            lower.contains("too many open files") || lower.contains("too many")
        },
    }
}

/// accept 退避状态：连续瞬时错误的指数退避（有界）+ 限频日志。
struct PortalAcceptBackoff {
    delay: Duration,
    consecutive: u64,
    last_message: String,
}

impl PortalAcceptBackoff {
    fn new() -> Self {
        Self { delay: PORTAL_ACCEPT_BACKOFF_INITIAL, consecutive: 0, last_message: String::new() }
    }

    fn reset(&mut self) {
        self.delay = PORTAL_ACCEPT_BACKOFF_INITIAL;
        self.consecutive = 0;
        self.last_message.clear();
    }

    /// 记账 + 限频日志，返回本次等待时长；下次翻倍（封顶 [`PORTAL_ACCEPT_BACKOFF_MAX`]）。
    fn on_transient_error(&mut self, e: &io::Error) -> Duration {
        self.consecutive = self.consecutive.saturating_add(1);
        let message = e.to_string();
        let repeated = message == self.last_message;
        let wait = self.delay;
        if repeated && self.consecutive % PORTAL_ACCEPT_REPEAT_WARN_EVERY != 0 {
            tracing::debug!(
                error = %e,
                consecutive = self.consecutive,
                backoff = ?wait,
                "portal accept transient error, backing off"
            );
        } else {
            tracing::warn!(
                error = %e,
                consecutive = self.consecutive,
                backoff = ?wait,
                "portal accept transient error, backing off"
            );
        }
        self.last_message = message;
        self.delay = self.delay.saturating_mul(2).min(PORTAL_ACCEPT_BACKOFF_MAX);
        wait
    }
}

/// Portal 服务端：接受 bridge 连接，为每个 yamux 子流调用 `on_stream` 路由。
///
/// 每个 bridge TCP 连接建立一个 yamux 会话，其上所有子流共享该 TCP。
/// 对应 Go `app/reverse/portal.go` 的 `Portal` + `PortalWorker`。
pub async fn serve_portal<F, Fut>(listener: TcpListener, on_stream: F) -> io::Result<()>
where
    F: Fn(MuxStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    serve_portal_with_shutdown(listener, on_stream, std::future::pending::<()>()).await
}

/// 可关闭、可注入 accept 源的 [`serve_portal`]（GH #719）。
///
/// - 瞬时错误（`is_transient_accept_error` 白名单）按指数退避重试，封顶
///   `PORTAL_ACCEPT_BACKOFF_MAX`（1s）；成功 accept 后复位退避。
/// - 其它错误视为终态，原样返回调用方（不再吞错死循环）。
/// - `shutdown` 完成时立即唤醒阻塞的 accept / 退避等待并返回 `Ok(())`。
pub async fn serve_portal_with_shutdown<A, F, Fut, S>(
    mut acceptor: A,
    on_stream: F,
    shutdown: S,
) -> io::Result<()>
where
    A: PortalAcceptor,
    F: Fn(MuxStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
    S: Future<Output = ()>,
{
    let on_stream = Arc::new(on_stream);
    // §3.5.6 ①类托管：会话任务归 portal accept loop 自持 scope（loop 退 = scope
    // drop 兜底 abort）。照抄 outbound.rs 的 compat::spawn_reaping 用法（收割账
    // 随在途数，无双份账本）。子流**不在**本 scope：每 carrier 另立一本账
    // （见 `drive_portal`），否则单条 carrier 结束只 drop 克隆、其子流泄漏到
    // 进程级 scope（GH #718）。
    let fx = Arc::new(FxScope::new());
    let carriers: Arc<std::sync::Mutex<Vec<Arc<ComponentScope>>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut backoff = PortalAcceptBackoff::new();
    let mut terminal_err: Option<io::Error> = None;
    tokio::pin!(shutdown);
    loop {
        let accepted = tokio::select! {
            biased;
            () = &mut shutdown => break,
            result = acceptor.accept() => result,
        };
        let (tcp, peer) = match accepted {
            Ok(v) => {
                backoff.reset();
                v
            },
            Err(e) => {
                if !is_transient_accept_error(&e) {
                    tracing::debug!(error = %e, "portal accept terminal error, closing");
                    terminal_err = Some(e);
                    break;
                }
                let wait = backoff.on_transient_error(&e);
                tokio::select! {
                    biased;
                    () = &mut shutdown => break,
                    () = tokio::time::sleep(wait) => {}
                }
                continue;
            },
        };
        tcp.set_nodelay(true).ok();

        let cb = Arc::clone(&on_stream);
        let carrier_list = Arc::clone(&carriers);
        // 内部 scope 无 close 调用：闸关不可达，拒发走 spawn_reaping 的 panic
        // 上报口径；任务寿命 = bridge TCP 连接，随 loop 结束显式关停。
        let _ = xray_frame::compat::spawn_reaping(
            &fx,
            &xray_frame::compat::log(),
            "portal bridge session",
            async move {
                tracing::debug!(peer = %peer, "portal bridge connected");
                let conn = yamux::Connection::new(
                    tcp.compat(),
                    yamux::Config::default(),
                    yamux::Mode::Server,
                );
                // 每 carrier 一本账（ADR-0004 §2.2 Q5 单账本）：owner 恒为本会话
                // 任务，子流决定不了它的寿命；登记进 carriers 供 portal 级停机
                // 显式排空（不只靠 Drop，GH #718）。
                let scope = Arc::new(ComponentScope::new(format!("reverse portal {peer}")));
                carrier_list.lock().unwrap().push(Arc::clone(&scope));
                drive_portal(conn, cb, scope.as_ref(), Some(&carrier_list)).await;
                tracing::debug!(peer = %peer, "portal bridge session done");
            },
        );
    }
    // portal 级停机：先关闸+等 bridge session（超时 abort 兜底），再显式排空
    // 每条 carrier 的子流账本（不再把「子流取消」只压在 Drop 上）。
    let report = fx.shutdown_timeout(CARRIER_DRAIN_TIMEOUT).await;
    if report.timed_out > 0 {
        tracing::warn!(
            unfinished = report.timed_out,
            "portal session shutdown timed out; residual tasks aborted"
        );
    }
    let scopes: Vec<Arc<ComponentScope>> = std::mem::take(&mut *carriers.lock().unwrap());
    for scope in scopes {
        let _ = scope.drain(CARRIER_DRAIN_TIMEOUT).await;
    }
    match terminal_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Portal 驱动：在单个 yamux 会话上接受子流，每个子流交给 `on_stream`。
///
/// 子流住 **carrier 自己的账本** `scope`（调用方每连接建一本）。返回前关闸 +
/// 有界排空 ⇒ carrier 结束即其子流归零，不跨 carrier 泄漏（GH #718）。
async fn drive_portal<F, Fut>(
    mut conn: yamux::Connection<CompatTcp>,
    on_stream: Arc<F>,
    scope: &ComponentScope,
    carriers: Option<&Arc<std::sync::Mutex<Vec<Arc<ComponentScope>>>>>,
) where
    F: Fn(MuxStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    loop {
        match std::future::poll_fn(|cx| conn.poll_next_inbound(cx)).await {
            None => break,
            Some(Err(e)) => {
                tracing::debug!(error = ?e, "portal yamux session error");
                break;
            },
            Some(Ok(stream)) => {
                let cb = Arc::clone(&on_stream);
                // §3.5.6 ①类托管：子流住 carrier 账本，任务体只持回调与子流
                // （不持账本 owner ⇒ 无自引用环，ADR-0004 §2.2 Q4）。
                if scope
                    .spawn(async move {
                        cb(stream.compat()).await;
                    })
                    .is_err()
                {
                    tracing::debug!("portal carrier scope closed, substream dropped");
                }
            },
        }
    }
    // carrier 结束：先放掉会话（此后子流已无对端），再关闸 + 有界排空。
    drop(conn);
    // 超时 / panic 由 `ComponentScope::drain` 自身上报，报告无后续消费者。
    let _ = scope.drain(CARRIER_DRAIN_TIMEOUT).await;
    // carrier 已排空：从 portal 级登记表摘除（停机表已取走时为空，无副作用）。
    if let Some(carriers) = carriers {
        let target: *const ComponentScope = scope;
        carriers.lock().unwrap().retain(|s| !std::ptr::eq(Arc::as_ptr(s), target));
    }
}

// ---------------------------------------------------------------------------
// 错误映射
// ---------------------------------------------------------------------------

/// yamux `ConnectionError` → `io::Error`。
fn map_yamux_err(e: yamux::ConnectionError) -> io::Error {
    io::Error::other(e)
}

// ---------------------------------------------------------------------------
// 测试
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[test]
    fn bridge_type_exists() {
        fn _assert_bridge(_b: YamuxBridge) {}
    }

    #[tokio::test]
    async fn portal_echo_single_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        xray_common::testing::spawn("portal-echo-single-stream-echo", async move {
            serve_portal(listener, |sock| async move {
                let (mut rd, mut wr) = tokio::io::split(sock);
                tokio::io::copy(&mut rd, &mut wr).await.ok();
            })
            .await
            .ok();
        });

        let bridge = YamuxBridge::connect(addr.to_string()).await.unwrap();
        let mut sock = bridge.open_stream().await.unwrap();
        sock.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        sock.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
    }

    /// 单 TCP 多流验证：3 个并发子流在同一个 bridge 连接上独立 echo。
    #[tokio::test]
    async fn portal_multiplex_multiple_streams() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        xray_common::testing::spawn("portal-multiplex-multiple-streams-echo", async move {
            serve_portal(listener, |sock| async move {
                let (mut rd, mut wr) = tokio::io::split(sock);
                tokio::io::copy(&mut rd, &mut wr).await.ok();
            })
            .await
            .ok();
        });

        let bridge = Arc::new(YamuxBridge::connect(addr.to_string()).await.unwrap());

        // 3 个并发子流，各自写不同 payload 并验证 echo 回环。
        let mut handles = Vec::new();
        for i in 0u8..3 {
            let b = Arc::clone(&bridge);
            handles.push(xray_common::testing::spawn(
                "portal-multiplex-multiple-streams-echo",
                async move {
                    let mut sock = b.open_stream().await.expect("open_stream");
                    let payload = vec![i + 1; 128];
                    sock.write_all(&payload).await.expect("write");
                    let mut buf = vec![0u8; 128];
                    sock.read_exact(&mut buf).await.expect("read");
                    assert_eq!(buf, payload, "stream {i} echo mismatch");
                },
            ));
        }
        for h in handles {
            h.await.unwrap();
        }
    }

    /// 验证多个 open_stream 复用同一 TCP：在 accept 层面计数，
    /// 3 个子流应只产生 1 次 TCP accept。
    #[tokio::test]
    async fn portal_streams_share_one_tcp() {
        use std::sync::atomic::{AtomicU32, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let tcp_count = Arc::new(AtomicU32::new(0));
        let tc = Arc::clone(&tcp_count);

        // 手动 accept 循环：计数 TCP 连接，每条建立 yamux server 会话。
        xray_common::testing::spawn("portal-streams-share-one-tcp-accept", async move {
            loop {
                let (tcp, _) = match listener.accept().await {
                    Ok(v) => v,
                    Err(_) => break,
                };
                tc.fetch_add(1, Ordering::SeqCst);
                let conn = yamux::Connection::new(
                    tcp.compat(),
                    yamux::Config::default(),
                    yamux::Mode::Server,
                );
                let scope = ComponentScope::new("portal-streams-share-one-tcp");
                xray_common::testing::spawn("portal-streams-share-one-tcp-echo", async move {
                    drive_portal(conn, Arc::new(echo_fn), &scope, None).await;
                });
            }
        });

        // bridge 只连接 1 次（= 1 TCP），然后开 3 个子流。
        let bridge = Arc::new(YamuxBridge::connect(addr.to_string()).await.unwrap());
        for i in 0u8..3 {
            let mut sock = bridge.open_stream().await.unwrap();
            sock.write_all(&[i]).await.unwrap();
            let mut buf = [0u8; 1];
            sock.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, [i]);
        }

        // 等待可能的额外 accept 注册（不应有）。
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
        assert_eq!(tcp_count.load(Ordering::SeqCst), 1, "single TCP for all substreams");
    }

    async fn echo_fn(sock: MuxStream) {
        let (mut rd, mut wr) = tokio::io::split(sock);
        tokio::io::copy(&mut rd, &mut wr).await.ok();
    }

    /// 子流任务存活计数：任务体 drop（含被 abort）即减一。
    struct ActiveGuard(Arc<AtomicUsize>);

    impl Drop for ActiveGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// 轮询等待条件成立（3s 上限，超时即失败）。
    async fn wait_until(what: &str, cond: impl Fn() -> bool) {
        for _ in 0..300 {
            if cond() {
                return;
            }
            tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;
        }
        panic!("timeout waiting for {what}");
    }

    /// GH #718：carrier 结束 ⇒ 其子流随账本排空（`in_flight` 归零），其他 carrier
    /// 的子流不受影响。
    #[tokio::test]
    async fn carrier_end_drains_only_its_own_substreams() {
        use std::sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering},
        };

        // 永不返回的子流：只能随 carrier 账本排空而终止（本测试的被测行为）。
        let active = Arc::new(AtomicUsize::new(0));
        let blocking_cb = {
            let active = Arc::clone(&active);
            move |_sock: MuxStream| {
                let active = Arc::clone(&active);
                async move {
                    active.fetch_add(1, Ordering::SeqCst);
                    let _guard = ActiveGuard(active);
                    std::future::pending::<()>().await;
                }
            }
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // 每条 carrier 一本账，按 accept 顺序记录（= bridge 连接顺序）。
        let scopes: Arc<Mutex<Vec<Arc<ComponentScope>>>> = Arc::new(Mutex::new(Vec::new()));
        {
            let scopes = Arc::clone(&scopes);
            let cb = Arc::new(blocking_cb);
            xray_common::testing::spawn("carrier-scope-accept", async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    let scope = Arc::new(ComponentScope::new("carrier-scope-echo"));
                    scopes.lock().unwrap().push(Arc::clone(&scope));
                    let conn = yamux::Connection::new(
                        tcp.compat(),
                        yamux::Config::default(),
                        yamux::Mode::Server,
                    );
                    let cb = Arc::clone(&cb);
                    xray_common::testing::spawn("carrier-scope-drive", async move {
                        drive_portal(conn, cb, &scope, None).await;
                    });
                }
            });
        }

        let bridge1 = Arc::new(YamuxBridge::connect(addr.to_string()).await.unwrap());
        let mut s1 = bridge1.open_stream().await.unwrap();
        // 写一个字节把子流的 SYN 刷出去（否则服务端可能在会话被驱动前看不到它）。
        s1.write_all(b"x").await.unwrap();
        wait_until("carrier 1 substream running", || active.load(Ordering::SeqCst) == 1).await;

        let bridge2 = Arc::new(YamuxBridge::connect(addr.to_string()).await.unwrap());
        let mut s2 = bridge2.open_stream().await.unwrap();
        s2.write_all(b"y").await.unwrap();
        wait_until("carrier 2 substream running", || active.load(Ordering::SeqCst) == 2).await;

        let (scope1, scope2) = {
            let scopes = scopes.lock().unwrap();
            assert_eq!(scopes.len(), 2, "每条 carrier 各一本账");
            (Arc::clone(&scopes[0]), Arc::clone(&scopes[1]))
        };
        assert_eq!(scope1.in_flight(), 1, "carrier 1 的子流在其自己的账本里");
        assert_eq!(scope2.in_flight(), 1, "carrier 2 的子流在其自己的账本里");

        // carrier 1 断开：只它自己的子流被取消。
        drop(bridge1);
        wait_until("carrier 1 substreams drained", || {
            scope1.in_flight() == 0 && active.load(Ordering::SeqCst) == 1
        })
        .await;
        assert_eq!(scope2.in_flight(), 1, "其他 carrier 的子流不受影响");

        // carrier 2 断开：归零。
        drop(bridge2);
        wait_until("carrier 2 substreams drained", || {
            scope2.in_flight() == 0 && active.load(Ordering::SeqCst) == 0
        })
        .await;
    }

    /// GH #718 生产入口：`serve_portal` accept 循环下，carrier 断开后其子流任务被
    /// 释放（计数器），其他 carrier 的子流不受影响。
    #[tokio::test]
    async fn serve_portal_releases_substreams_on_carrier_close() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let active = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        {
            let active = Arc::clone(&active);
            xray_common::testing::spawn("portal-carrier-release-echo", async move {
                serve_portal(listener, move |_sock| {
                    let active = Arc::clone(&active);
                    async move {
                        active.fetch_add(1, Ordering::SeqCst);
                        let _guard = ActiveGuard(active);
                        std::future::pending::<()>().await;
                    }
                })
                .await
                .ok();
            });
        }

        let bridge1 = Arc::new(YamuxBridge::connect(addr.to_string()).await.unwrap());
        let mut s1 = bridge1.open_stream().await.unwrap();
        // 写一个字节把子流的 SYN 刷出去（否则服务端可能在会话被驱动前看不到它）。
        s1.write_all(b"x").await.unwrap();
        wait_until("carrier 1 substream running", || active.load(Ordering::SeqCst) == 1).await;

        let bridge2 = Arc::new(YamuxBridge::connect(addr.to_string()).await.unwrap());
        let mut s2 = bridge2.open_stream().await.unwrap();
        s2.write_all(b"y").await.unwrap();
        wait_until("carrier 2 substream running", || active.load(Ordering::SeqCst) == 2).await;

        drop(bridge1);
        wait_until("carrier 1 substream released", || active.load(Ordering::SeqCst) == 1).await;

        drop(bridge2);
        wait_until("carrier 2 substream released", || active.load(Ordering::SeqCst) == 0).await;

        // 反复重连：每个 carrier 断开后子流计数回到基线（GH #718 验收）。
        for _ in 0..2 {
            let bridge = Arc::new(YamuxBridge::connect(addr.to_string()).await.unwrap());
            let mut sock = bridge.open_stream().await.unwrap();
            sock.write_all(b"x").await.unwrap();
            wait_until("reconnect substream running", || active.load(Ordering::SeqCst) == 1).await;
            drop(bridge);
            wait_until("reconnect substream released", || active.load(Ordering::SeqCst) == 0).await;
        }
    }

    /// GH #718：portal 级停机显式关停 bridge session 并排空在途 carrier 子流
    /// （不再只靠 Drop），子流回调任务全部取消归零。
    #[tokio::test]
    async fn serve_portal_shutdown_drains_active_carrier_substreams() {
        let active = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let active_cb = Arc::clone(&active);
        let portal = xray_common::testing::spawn("portal-shutdown-drain", async move {
            serve_portal_with_shutdown(
                listener,
                move |_sock| {
                    let active = Arc::clone(&active_cb);
                    async move {
                        active.fetch_add(1, Ordering::SeqCst);
                        let _guard = ActiveGuard(active);
                        std::future::pending::<()>().await;
                    }
                },
                async move {
                    let _ = shutdown_rx.await;
                },
            )
            .await
        });

        let bridge = Arc::new(YamuxBridge::connect(addr.to_string()).await.unwrap());
        let mut stream = bridge.open_stream().await.unwrap();
        stream.write_all(b"x").await.unwrap();
        wait_until("substream running before portal shutdown", || {
            active.load(Ordering::SeqCst) == 1
        })
        .await;

        shutdown_tx.send(()).expect("signal shutdown");
        let result = tokio::time::timeout(std::time::Duration::from_secs(10), portal)
            .await
            .expect("portal shutdown must complete within timeout")
            .expect("portal task join");
        result.expect("portal shutdown clean");
        wait_until("active substream drained on portal shutdown", || {
            active.load(Ordering::SeqCst) == 0
        })
        .await;
    }

    enum ScriptStep {
        Err(io::ErrorKind, &'static str),
        Pending,
        Real,
    }

    struct ScriptedState {
        steps: std::collections::VecDeque<ScriptStep>,
        attempts: Vec<tokio::time::Instant>,
        real_accepts: u64,
    }

    struct ScriptedAcceptor {
        listener: TcpListener,
        state: Arc<std::sync::Mutex<ScriptedState>>,
        entered: Arc<tokio::sync::Notify>,
        accepted: Arc<tokio::sync::Notify>,
    }

    impl ScriptedAcceptor {
        fn new(listener: TcpListener, steps: Vec<ScriptStep>) -> Self {
            Self {
                listener,
                state: Arc::new(std::sync::Mutex::new(ScriptedState {
                    steps: steps.into_iter().collect(),
                    attempts: Vec::new(),
                    real_accepts: 0,
                })),
                entered: Arc::new(tokio::sync::Notify::new()),
                accepted: Arc::new(tokio::sync::Notify::new()),
            }
        }

        fn state(&self) -> Arc<std::sync::Mutex<ScriptedState>> {
            Arc::clone(&self.state)
        }

        fn entered(&self) -> Arc<tokio::sync::Notify> {
            Arc::clone(&self.entered)
        }

        fn accepted(&self) -> Arc<tokio::sync::Notify> {
            Arc::clone(&self.accepted)
        }
    }

    impl PortalAcceptor for ScriptedAcceptor {
        async fn accept(&mut self) -> io::Result<(TcpStream, SocketAddr)> {
            let step = {
                let mut state = self.state.lock().unwrap();
                state.attempts.push(tokio::time::Instant::now());
                state.steps.pop_front()
            };
            self.entered.notify_one();
            match step {
                Some(ScriptStep::Err(kind, message)) => Err(io::Error::new(kind, message)),
                Some(ScriptStep::Pending) | None => std::future::pending().await,
                Some(ScriptStep::Real) => {
                    let result = TcpListener::accept(&self.listener).await;
                    if result.is_ok() {
                        self.state.lock().unwrap().real_accepts += 1;
                        self.accepted.notify_one();
                    }
                    result
                },
            }
        }
    }

    /// GH #719：注入永久 accept 错误，serve_portal 必须立即把原错误返回调用方，
    /// 不重试、不死循环。
    #[tokio::test(start_paused = true)]
    async fn portal_returns_on_terminal_accept_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let acceptor = ScriptedAcceptor::new(
            listener,
            vec![ScriptStep::Err(io::ErrorKind::InvalidInput, "listener permanently broken")],
        );
        let state = acceptor.state();
        let err = serve_portal_with_shutdown(
            acceptor,
            |_: MuxStream| async {},
            std::future::pending::<()>(),
        )
        .await
        .expect_err("terminal accept error must return to caller");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(err.to_string(), "listener permanently broken");
        assert_eq!(state.lock().unwrap().attempts.len(), 1, "terminal error must not retry");
    }

    /// GH #719：瞬时错误按指数退避重试、封顶有界，且原错误文本不会无限刷；最终
    /// 终态错误仍原样返回。
    #[tokio::test(start_paused = true)]
    async fn portal_transient_errors_use_bounded_backoff() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let acceptor = ScriptedAcceptor::new(
            listener,
            vec![
                ScriptStep::Err(io::ErrorKind::WouldBlock, "would block"),
                ScriptStep::Err(io::ErrorKind::Interrupted, "interrupted"),
                ScriptStep::Err(io::ErrorKind::ConnectionAborted, "aborted"),
                ScriptStep::Err(io::ErrorKind::ConnectionReset, "reset"),
                ScriptStep::Err(io::ErrorKind::TimedOut, "timed out"),
                ScriptStep::Err(io::ErrorKind::OutOfMemory, "out of memory"),
                ScriptStep::Err(io::ErrorKind::ResourceBusy, "resource busy"),
                ScriptStep::Err(io::ErrorKind::Other, "Too many open files"),
                ScriptStep::Err(io::ErrorKind::WouldBlock, "would block"),
                ScriptStep::Err(io::ErrorKind::Other, "fatal"),
            ],
        );
        let state = acceptor.state();
        let err = serve_portal_with_shutdown(
            acceptor,
            |_: MuxStream| async {},
            std::future::pending::<()>(),
        )
        .await
        .expect_err("terminal error after transient series must return");
        assert_eq!(err.to_string(), "fatal");
        let attempts = state.lock().unwrap().attempts.clone();
        assert_eq!(attempts.len(), 10, "9 transient attempts + 1 terminal attempt");
        let mut expected = PORTAL_ACCEPT_BACKOFF_INITIAL;
        for pair in attempts.windows(2) {
            let gap = pair[1] - pair[0];
            assert!(gap >= expected, "backoff gap {gap:?} shorter than expected {expected:?}");
            assert!(gap <= PORTAL_ACCEPT_BACKOFF_MAX, "backoff gap {gap:?} exceeds cap");
            expected = (expected * 2).min(PORTAL_ACCEPT_BACKOFF_MAX);
        }
    }

    /// GH #719：瞬时错误后恢复成功 accept 继续服务（连接成功路径）。
    #[tokio::test(start_paused = true)]
    async fn portal_recovers_after_transient_errors_and_accepts_bridge() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = ScriptedAcceptor::new(
            listener,
            vec![
                ScriptStep::Err(io::ErrorKind::WouldBlock, "would block"),
                ScriptStep::Err(io::ErrorKind::ConnectionAborted, "aborted"),
                ScriptStep::Real,
            ],
        );
        let state = acceptor.state();
        let accepted = acceptor.accepted();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let loop_task = xray_common::testing::spawn(
            "portal-transient-recover",
            serve_portal_with_shutdown(acceptor, |_: MuxStream| async {}, async move {
                let _ = shutdown_rx.await;
            }),
        );
        let connect = xray_common::testing::spawn("portal-transient-recover-connect", async move {
            let _ = TcpStream::connect(addr).await;
        });
        tokio::time::timeout(Duration::from_secs(1), accepted.notified())
            .await
            .expect("transient errors must eventually accept a real bridge connection");
        shutdown_tx.send(()).unwrap();
        let result = loop_task.await.unwrap();
        assert!(result.is_ok(), "shutdown after success returns Ok: {result:?}");
        connect.await.unwrap();
        let state = state.lock().unwrap();
        assert_eq!(state.real_accepts, 1);
        assert!(state.attempts.len() >= 3);
        let gap1 = state.attempts[1] - state.attempts[0];
        let gap2 = state.attempts[2] - state.attempts[1];
        assert!(gap1 >= PORTAL_ACCEPT_BACKOFF_INITIAL);
        assert!(gap2 >= PORTAL_ACCEPT_BACKOFF_INITIAL * 2);
    }

    /// GH #719：退避等待期间关闭，须立即唤醒返回而不等满退避时长。
    #[tokio::test(start_paused = true)]
    async fn portal_shutdown_cancels_backoff_wait_promptly() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let acceptor = ScriptedAcceptor::new(
            listener,
            vec![ScriptStep::Err(io::ErrorKind::WouldBlock, "would block")],
        );
        let state = acceptor.state();
        let entered = acceptor.entered();
        let start = tokio::time::Instant::now();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let loop_task = xray_common::testing::spawn(
            "portal-cancel-backoff",
            serve_portal_with_shutdown(acceptor, |_: MuxStream| async {}, async move {
                let _ = shutdown_rx.await;
            }),
        );
        entered.notified().await;
        shutdown_tx.send(()).unwrap();
        let result = tokio::time::timeout(Duration::from_millis(10), loop_task)
            .await
            .expect("shutdown must wake backoff wait promptly")
            .unwrap();
        assert!(result.is_ok());
        assert_eq!(state.lock().unwrap().attempts.len(), 1, "must not retry after shutdown");
        assert!(
            tokio::time::Instant::now() - start < PORTAL_ACCEPT_BACKOFF_INITIAL,
            "shutdown must not wait out the backoff delay"
        );
    }

    /// GH #719：阻塞在 accept 上时关闭，须立即唤醒退出。
    #[tokio::test(start_paused = true)]
    async fn portal_shutdown_wakes_blocked_accept_promptly() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let acceptor = ScriptedAcceptor::new(listener, vec![ScriptStep::Pending]);
        let state = acceptor.state();
        let entered = acceptor.entered();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let loop_task = xray_common::testing::spawn(
            "portal-cancel-accept",
            serve_portal_with_shutdown(acceptor, |_: MuxStream| async {}, async move {
                let _ = shutdown_rx.await;
            }),
        );
        entered.notified().await;
        shutdown_tx.send(()).unwrap();
        let result = tokio::time::timeout(Duration::from_millis(10), loop_task)
            .await
            .expect("shutdown must wake a blocked accept promptly")
            .unwrap();
        assert!(result.is_ok());
        assert_eq!(state.lock().unwrap().attempts.len(), 1);
    }
}
