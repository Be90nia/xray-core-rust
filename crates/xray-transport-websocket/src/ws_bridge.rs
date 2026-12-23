//! WebSocket 帧流 ↔ 字节流桥接。
//!
//! `tokio-tungstenite::WebSocketStream` 是消息语义（`Stream<Item=Message>` +
//! `Sink<Message>`），而代理协议期望字节语义（`AsyncRead + AsyncWrite`）。
//! [`WsConnection`] 把 split 后的 sink/stream 桥接到字节流，对应 Go
//! `transport/internet/websocket/connection.go` 的 `connection` 包装。
//!
//! ## 桥接语义（对齐 Go gorilla/websocket）
//!
//! - **写**：每次 `poll_write` 发一条 `Binary` 消息（与 Go `WriteMessage(BinaryMessage, b)`
//!   一致）。调用方若需合并小包应在调用前 buffer。 背压按 `AsyncWrite` 契约诚实上报：帧已交给
//!   tungstenite 但 flush 未完成时返 回 `Pending`，本次报文长度记在
//!   `write_queued`；调用方带同一批数据重试时只 推进 flush（不重复入队），flush 完成才回报
//!   `Ok(len)`。绝不能把未 flush 的 帧报成已写——底层持续背压时会把 tungstenite
//!   写缓冲积满并永久滞留尾部数据。
//! - **读**：从下一条 `Binary` 消息的字节流读取。一条消息可能跨多次 `poll_read`，
//!   多条消息的字节流也不可跨越（每条消息独立消费完才取下一条）。
//! - 控制帧（`Ping`/`Pong`/`Close`）由 tungstenite 自动处理；`Close` 后返回 EOF。
//! - `Text` 帧不接受（仅二进制代理流量）。
//!
//! # Security
//!
//! 切片2 不做消息大小限制（依赖 tungstenite `max_message_size`）；调用方应通过
//! `WebSocketConfig::max_message_size` 配置上限，避免恶意大帧 OOM。

use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Mutex,
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message, protocol::frame::coding::CloseCode},
};
use xray_transport::connection::Connection;

/// 桥接 WebSocket 帧流为字节流。
///
/// 包装已 split 的 `WebSocketStream` 两半，实现 `AsyncRead + AsyncWrite + Connection`。
/// `S` 是底层 IO 流（TCP / TLS）；一般通过 `tokio_tungstenite::connect_async*` 或
/// `accept_async` 得到 `WebSocketStream<S>`，调用 `.split()` 后传入。
pub struct WsConnection<S> {
    /// 读半部：从 WS 拿消息。
    pub(crate) read: SplitStreamOwned<S>,
    /// 写半部：发消息到 WS。`Arc<Mutex<..>>` 包装让心跳任务共享写权限
    /// （对应 Go `conn.WriteControl(PingMessage,...)` 共享底层 `*websocket.Conn`）。
    pub(crate) write: Arc<Mutex<SplitSinkOwned<S>>>,
    /// 当前未消费完的消息（一条 Binary 消息可能跨多次 poll_read）。
    pub(crate) read_msg: Option<Bytes>,
    /// `read_msg` 内已交付给调用方的字节数。
    pub(crate) read_pos: usize,
    /// 已 `start_send` 进 tungstenite、但对调用方尚未回报的消息长度。
    /// `Some(len)` = 有在途数据：下次 `poll_write` 只能推进 flush（绝不二次
    /// `start_send`），flush 完成后按 `len` 回报 `Ok`。见 `poll_write` 步骤 2。
    pub(crate) write_queued: Option<usize>,
    /// 对端地址（可由 PROXY protocol / X-Forwarded-For 覆盖，对应 Go `remoteAddr`）。
    pub(crate) remote: Option<SocketAddr>,
    /// 本端地址。
    pub(crate) local: Option<SocketAddr>,
    /// 心跳 ping 任务中止器（托管 spawn 句柄的取消面）；drop 时经此中止防泄漏
    /// （对应 Go heartbeat goroutine 生命周期）。
    pub(crate) heartbeat_abort: Option<Box<dyn Fn() + Send + Sync>>,
}

// 类型别名：让签名可读。tokio-tungstenite::WebSocketStream::split 返回：
//   SplitStream<WebSocketStream<S>>  -- Stream<Item=Result<Message, Error>>
//   SplitSink<WebSocketStream<S>, Message> -- Sink<Message>
// 使用 `futures_util::stream::SplitStream` / `sink::SplitSink` 类型。
// 为保持本 crate 不暴露内部类型，用泛型参数让 WsConnection 兼容任何 split 后的形态。
pub(crate) type SplitStreamOwned<S> = futures_util::stream::SplitStream<WebSocketStream<S>>;
pub(crate) type SplitSinkOwned<S> = futures_util::stream::SplitSink<WebSocketStream<S>, Message>;

impl<S> WsConnection<S> {
    /// 用 split 后的两半 + 地址构造。
    ///
    /// 一般通过 [`Self::from_stream`] 自动 split，本构造方法暴露给需要手动
    /// 控制 split 的场景（如自定义 WebSocketStream 子类）。
    pub fn new(
        read: SplitStreamOwned<S>,
        write: SplitSinkOwned<S>,
        remote: Option<SocketAddr>,
        local: Option<SocketAddr>,
    ) -> Self {
        Self {
            read,
            write: Arc::new(Mutex::new(write)),
            read_msg: None,
            read_pos: 0,
            write_queued: None,
            remote,
            local,
            heartbeat_abort: None,
        }
    }

    /// 从 `WebSocketStream` split 并构造（最常用路径）。
    pub fn from_stream(
        ws: WebSocketStream<S>,
        remote: Option<SocketAddr>,
        local: Option<SocketAddr>,
    ) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let (write, read) = ws.split(); // (sink, stream)
        Self::new(read, write, remote, local)
    }

    /// 设置对端地址（用于 PROXY protocol / X-Forwarded-For 覆盖）。
    pub fn set_remote_addr(&mut self, addr: Option<SocketAddr>) {
        self.remote = addr;
    }
}

impl<S> AsyncRead for WsConnection<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            // 1. 先吐上一条消息的剩余字节。`Bytes` 只按偏移前进、尾段不拷贝（GH #209）：
            //    整条消息消费完即 drop，大消息的底层分配随手释放，不在连接上留水位。
            if let Some(msg) = self.read_msg.take() {
                let n = std::cmp::min(msg.len() - self.read_pos, buf.remaining());
                buf.put_slice(&msg[self.read_pos..self.read_pos + n]);
                self.read_pos += n;
                if self.read_pos < msg.len() {
                    self.read_msg = Some(msg);
                } else {
                    self.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            // 2. 拉下一条消息。
            match self.read.poll_next_unpin(cx) {
                Poll::Ready(Some(msg)) => match msg {
                    Ok(Message::Binary(data)) => {
                        if data.is_empty() {
                            continue; // 空消息：跳过拿下一条
                        }
                        // 数据大时可一次填满 buf，剩余留在整条 `Bytes` 里按偏移读。
                        let n = std::cmp::min(data.len(), buf.remaining());
                        buf.put_slice(&data[..n]);
                        if n < data.len() {
                            self.read_msg = Some(data);
                            self.read_pos = n;
                        }
                        return Poll::Ready(Ok(()));
                    },
                    Ok(Message::Ping(_) | Message::Pong(_)) => {
                        // tungstenite 自动回 Pong；控制帧对字节流透明。
                        continue;
                    },
                    Ok(Message::Close(frame)) => {
                        // Go connection.go:49-55：正常关闭 1000 与无状态码（1005）= EOF，
                        // 其它关闭码保留错误语义（含码值）。
                        // 1005 只以"空关闭载荷"形态到达（None 分支）——tungstenite 的
                        // do_close 会把不合规码（含 CloseCode::Status）归一成 Protocol，
                        // 读路径上不会出现 Status 变体。
                        match frame {
                            None => return Poll::Ready(Ok(())),
                            Some(f) if f.code == CloseCode::Normal => return Poll::Ready(Ok(())),
                            Some(f) => {
                                return Poll::Ready(Err(io::Error::other(format!(
                                    "websocket closed with code {}: {}",
                                    u16::from(f.code),
                                    f.reason.as_str()
                                ))));
                            },
                        }
                    },
                    Ok(Message::Text(_)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "websocket text frame not supported (binary only)",
                        )));
                    },
                    Ok(Message::Frame(_)) => {
                        // 不该出现：tungstenite 已解码为高层 Message。
                        continue;
                    },
                    Err(e) => {
                        return Poll::Ready(Err(io::Error::other(e)));
                    },
                },
                Poll::Ready(None) => {
                    // 流结束 = EOF
                    return Poll::Ready(Ok(()));
                },
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S> AsyncWrite for WsConnection<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // 1. 获取写锁（心跳任务可能短暂持有）。try_lock 失败则 reschedule 重试。
        // ponytail: 心跳仅持有写锁一次 send（微秒级），wake_by_ref 重试开销极低。
        let mut guard = match this.write.try_lock() {
            Ok(g) => g,
            Err(_) => {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            },
        };
        // 2. 上一批已 start_send 但 flush 未完成：本轮只推进 flush，**绝不二次
        //    start_send**（同一批字节交给 tungstenite 两次 = 双发损坏）。flush 未完成就诚实
        //    Pending——`poll_flush` 已注册 waker，调用方会带同一批
        //    数据重试；完成后按已入队长度回报（数据已交付，调用方不必重写）。
        if let Some(queued) = this.write_queued {
            match guard.poll_flush_unpin(cx) {
                Poll::Ready(Ok(())) => {
                    this.write_queued = None;
                    return Poll::Ready(Ok(queued));
                },
                Poll::Ready(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
                Poll::Pending => return Poll::Pending,
            }
        }
        // 3. poll_ready → start_send → poll_flush（SinkExt _unpin 方法通过 DerefMut 调用到
        //    SplitKit）。
        match guard.poll_ready_unpin(cx) {
            Poll::Ready(Ok(())) => {},
            Poll::Ready(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
            Poll::Pending => return Poll::Pending,
        }
        // 票 lwwz：`buf.to_vec()` 的全量拷贝是 tungstenite 0.26 Sink API 的结构性
        // 成本，本 crate 侧无法消除（已核实 tungstenite-0.26.2 源码）：
        // ① `start_send` 持有 `Message::Binary(Bytes)` 直到 flush 完成，`&[u8]`
        //    必须转 owned——`Vec`→`Bytes` 接管分配、`BytesMut::freeze` 让出分配，
        //    缓冲复用均不可行；
        // ② tungstenite `format_into_buf`（frame/frame.rs）随后把 payload 再拷入
        //    自身 out_buffer 并就地掩码——第 2 次拷贝在其内部，无从旁路。
        // Go gorilla `WriteMessage` 仅 1 次拷入写缓冲+掩码，少的正是 ②；消除它
        // 需要 fork tungstenite 暴露写缓冲直写 API（收益 µs 级，不做）。
        if let Err(e) = guard.start_send_unpin(Message::binary(buf.to_vec())) {
            return Poll::Ready(Err(io::Error::other(e)));
        }
        // 4. 立刻 flush 一次让数据尽快上线（WS 代理语义：每条消息对应独立帧， 对齐 Go WriteMessage
        //    的即时发送）；未完成则记入队长度并诚实 Pending。
        //
        // bd mvw2：此处曾按「缓冲 sink」惯例在 Pending 时也报 `Ready(Ok(len))`——
        // 调用方以为已交付便继续灌新帧，tungstenite 写缓冲（默认 128 KiB）积压到
        // 满载后无人再驱动 flush，尾部永久滞留 ⇒ 底层持续背压时断流。
        // `AsyncWrite` 契约要求 Pending = 本轮未写入，故改为诚实 Pending +
        // `write_queued` 记账（重试只 flush，不重入队）。
        match guard.poll_flush_unpin(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(buf.len())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(io::Error::other(e))),
            Poll::Pending => {
                this.write_queued = Some(buf.len());
                Poll::Pending
            },
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut guard = match this.write.try_lock() {
            Ok(g) => g,
            Err(_) => {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            },
        };
        // 不清 `write_queued`：它记的是「欠调用方一次 Ok(len) 回报」，必须留给
        // 那次重试的 poll_write 消费（清早了 → 重试会二次 start_send = 双发）。
        // 这里 flush 成功只是把数据推到下一层，重试路径再 flush 一次是幂等空操作。
        guard.poll_flush_unpin(cx).map_err(io::Error::other)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut guard = match this.write.try_lock() {
            Ok(g) => g,
            Err(_) => {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            },
        };
        // 发 Close 帧再关 sink（对齐 Go connection.Close 行为）。
        // ponytail: tungstenite Sink::close 自动发 Close frame。
        guard.poll_close_unpin(cx).map_err(io::Error::other)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + Sync> Connection for WsConnection<S> {
    fn remote_addr(&self) -> io::Result<Option<SocketAddr>> {
        Ok(self.remote)
    }

    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        Ok(self.local)
    }
}

impl<S> WsConnection<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    /// 启动心跳 ping 任务（对应 Go `NewConnection` 的 `heartbeatPeriod` goroutine）。
    ///
    /// `period` 为 0 不启动；重复调用先 abort 旧任务再启新的。
    /// 对应 Go `conn.WriteControl(websocket.PingMessage, []byte{}, time.Time{})` 循环。
    pub fn start_heartbeat(&mut self, period: std::time::Duration) {
        if period.is_zero() {
            return;
        }
        let write = Arc::clone(&self.write);
        // §3.5.6 ①类托管：心跳循环归进程级托管 scope（compat::spawn）——寿命仍由
        // 本连接持有 abort 面绑定（Drop 拆任务）；闸关（进程收尾）即不启。
        match xray_frame::compat::spawn(async move {
            let mut interval = tokio::time::interval(period);
            // Go time.Ticker 丢 tick 不补发（Burst 是 tokio 默认）
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // 跳过首次立即 tick（对齐 Go time.Sleep 先睡后 ping）。
            interval.tick().await;
            loop {
                interval.tick().await;
                let mut guard = write.lock().await;
                // 发空 Ping 并 flush（对齐 Go WriteControl(PingMessage, []byte{})）。
                // send 失败（连接关闭/出错）即停止心跳（对齐 Go break）。
                if guard.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
        }) {
            Ok(handle) => {
                if let Some(old) = self.heartbeat_abort.take() {
                    old();
                }
                self.heartbeat_abort = Some(Box::new(move || handle.abort()));
            },
            Err(_) => {
                crate::LOG.debug("ws heartbeat: process scope closed at shutdown, not started");
            },
        }
    }
}

impl<S> Drop for WsConnection<S> {
    fn drop(&mut self) {
        if let Some(abort) = self.heartbeat_abort.take() {
            abort();
        }
    }
}

#[cfg(test)]
mod tests {
    //! 编译期 trait bound 验证 + 心跳 ping 运行时验证。
    use super::*;

    #[test]
    fn ws_connection_implements_connection_trait_bound() {
        // 编译期断言：WsConnection<TcpStream> 满足 Connection supertrait。
        fn _assert_connection<T: Connection>() {}
        _assert_connection::<WsConnection<tokio::net::TcpStream>>();
    }

    #[tokio::test]
    async fn start_heartbeat_sends_ping_frames_to_peer() {
        use std::time::Duration;

        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        // 1. TCP pair。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        #[allow(clippy::disallowed_methods, reason = "测试：ws mock server 任务")]
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let mut conn: WsConnection<tokio::net::TcpStream> =
                WsConnection::from_stream(ws, None, None);
            conn.start_heartbeat(Duration::from_millis(20));
            // 保活 200ms 让心跳发出几个 Ping。
            tokio::time::sleep(Duration::from_millis(200)).await;
            // conn 丢弃 → Drop::drop 中止 heartbeat 任务。
        });

        // 2. Client: 连接并读 Ping 帧。
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = "ws://localhost/".into_client_request().unwrap();
        let (ws_stream, _resp) = tokio_tungstenite::client_async(req, tcp).await.unwrap();
        let (_write, mut read) = ws_stream.split();

        let mut pings = 0u32;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(150);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(Ok(msg))) =
                tokio::time::timeout(Duration::from_millis(50), read.next()).await
            {
                if matches!(msg, Message::Ping(_)) {
                    pings += 1;
                }
            }
        }

        server.await.unwrap();
        assert!(pings >= 1, "expected at least one ping frame, got {pings}");
    }

    /// bd mvw2 回归床：底层持续背压（4 KiB duplex）下大载荷必须完整到达。
    ///
    /// 旧实现在 `poll_flush` 返回 `Pending` 时仍报 `Ready(Ok(len))`，调用方以为
    /// 已交付便继续灌新帧，尾部数据烂在 tungstenite 写缓冲里无人驱动 flush →
    /// 对端永久等不到最后一段（≤8 KiB 单帧看不出，因为缓冲装得下且后续写会
    /// 顺带 flush）。这里写 256 KiB 且**不显式 flush**，模拟上层 copy 循环——
    /// 修复前对端收不齐。两种形态各跑一遍：单帧 256 KiB（> tungstenite 默认
    /// 128 KiB 写缓冲）与 8 KiB 分段（32 次 poll_write，验跨帧顺序与不双发）。
    #[tokio::test]
    async fn poll_write_backpressured_large_payload_arrives_complete() {
        let payload: Vec<u8> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
        for chunk in [payload.len(), 8192] {
            let (got, frames) = transfer_in_chunks(&payload, chunk).await;
            assert_eq!(got.len(), payload.len(), "chunk={chunk}: payload truncated");
            assert_eq!(got, payload, "chunk={chunk}: payload corrupted (dup/reorder)");
            // 每次 poll_write = 一条 Binary 消息：帧数必须恰好等于调用次数。
            // 多出来的帧 = 重试路径二次 start_send（同一批字节双发）。
            assert_eq!(
                frames,
                payload.len().div_ceil(chunk),
                "chunk={chunk}: unexpected frame count (duplicate start_send)"
            );
        }
    }

    /// bd ldmmy（Go connection.go:49-55）：正常关闭 1000 与无状态码 1005 = EOF，
    /// 1001/1011 等其它码仍报错。旧实现一律 EOF（异常关闭被伪装成正常结束）。
    #[tokio::test]
    async fn close_code_normal_and_no_status_are_eof() {
        use std::time::Duration;

        use tokio::io::AsyncReadExt;
        use tokio_tungstenite::tungstenite::protocol::frame::{CloseFrame, coding::CloseCode};

        for frame in [
            Some(CloseFrame { code: CloseCode::Normal, reason: "".into() }),
            None, // 无状态码 = 1005
        ] {
            let mut conn = pair_with_peer_close(frame).await;
            let mut buf = [0u8; 16];
            let n = tokio::time::timeout(Duration::from_secs(5), conn.read(&mut buf))
                .await
                .expect("close frame must be delivered")
                .expect("1000/1005 close must be EOF, not an error");
            assert_eq!(n, 0, "EOF delivers 0 bytes");
        }
    }

    /// 对照：1001（Away）/1011（Error）不得伪装成 EOF——错误须带关闭码。
    #[tokio::test]
    async fn close_code_abnormal_surfaces_error_with_code() {
        use std::time::Duration;

        use tokio::io::AsyncReadExt;
        use tokio_tungstenite::tungstenite::protocol::frame::{CloseFrame, coding::CloseCode};

        for (code, expected) in [(CloseCode::Away, "1001"), (CloseCode::Error, "1011")] {
            let mut conn =
                pair_with_peer_close(Some(CloseFrame { code, reason: "bye".into() })).await;
            let mut buf = [0u8; 16];
            let err = tokio::time::timeout(Duration::from_secs(5), conn.read(&mut buf))
                .await
                .expect("close frame must be delivered")
                .expect_err("abnormal close must surface an error");
            let msg = err.to_string();
            assert!(msg.contains(expected), "error must carry close code {expected}: {msg}");
        }
    }

    /// 起一对 ws（duplex）：服务端握手后发 Close 帧（`None` = 无状态码），
    /// 返回客户端侧桥接连接。
    async fn pair_with_peer_close(
        frame: Option<tokio_tungstenite::tungstenite::protocol::frame::CloseFrame>,
    ) -> WsConnection<tokio::io::DuplexStream> {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        let (client_io, server_io) = tokio::io::duplex(4096);
        #[allow(clippy::disallowed_methods, reason = "测试：ws mock peer 任务")]
        let _server = tokio::spawn(async move {
            let ws = tokio_tungstenite::accept_async(server_io).await.unwrap();
            let (mut sink, _read) = ws.split();
            sink.send(Message::Close(frame)).await.unwrap();
            // 保 sink 存活到测试读完：提前 drop 会让底流 EOF 抢在 Close 消息之前。
            std::future::pending::<()>().await;
        });

        let req = "ws://localhost/".into_client_request().unwrap();
        let (ws, _resp) = tokio_tungstenite::client_async(req, client_io).await.unwrap();
        WsConnection::from_stream(ws, None, None)
    }

    /// 经 4 KiB duplex 的 ws 对端搬运 `payload`（每片一次 `poll_write`），
    /// 返回 (`收到的字节`, `收到的 Binary 帧数`)。
    async fn transfer_in_chunks(payload: &[u8], chunk: usize) -> (Vec<u8>, usize) {
        use std::time::Duration;

        use tokio::io::AsyncWriteExt;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        let len = payload.len();
        let (client_io, server_io) = tokio::io::duplex(4096);
        #[allow(clippy::disallowed_methods, reason = "测试：ws mock server 任务")]
        let server = tokio::spawn(async move {
            let ws = tokio_tungstenite::accept_async(server_io).await.unwrap();
            let (_sink, mut read) = ws.split(); // 保 sink 存活，别让对端收到 Close
            let mut got = Vec::with_capacity(len);
            let mut frames = 0usize;
            while got.len() < len {
                match read.next().await {
                    Some(Ok(Message::Binary(data))) => {
                        frames += 1;
                        got.extend_from_slice(&data);
                    },
                    Some(Ok(_)) => {},
                    Some(Err(e)) => panic!("peer read error at {}/{len}: {e}", got.len()),
                    None => break,
                }
            }
            (got, frames)
        });

        let req = "ws://localhost/".into_client_request().unwrap();
        let (ws, _resp) = tokio_tungstenite::client_async(req, client_io).await.unwrap();
        let mut conn: WsConnection<tokio::io::DuplexStream> =
            WsConnection::from_stream(ws, None, None);

        let written = tokio::time::timeout(Duration::from_secs(10), async {
            for piece in payload.chunks(chunk) {
                conn.write_all(piece).await.expect("write");
            }
        })
        .await;
        assert!(written.is_ok(), "write_all stalled: poll_write never drove flush");

        tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("peer never received the tail: data left in ws write buffer")
            .expect("server task")
    }

    /// GH #209：大 Binary 消息分多次读时，尾段按**原消息缓冲区 + 偏移**保留
    /// （零拷贝），整条消费完即刻释放，不在连接上留水位。
    ///
    /// 旧实现把尾段拷进 `VecDeque<u8>` 且容量留在连接生命周期上：一条大消息
    /// 之后的每条小消息连接都背着这份高水位分配。
    #[tokio::test]
    async fn large_binary_tail_retained_by_reference_then_released() {
        use std::time::Duration;

        use tokio::io::AsyncReadExt;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        const LARGE: usize = 1024 * 1024;
        let payload: Vec<u8> = (0..LARGE).map(|i| (i % 251) as u8).collect();

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let sent = payload.clone();
        #[allow(clippy::disallowed_methods, reason = "测试：ws mock peer 任务")]
        let _server = tokio::spawn(async move {
            let ws = tokio_tungstenite::accept_async(server_io).await.unwrap();
            let (mut sink, _read) = ws.split();
            sink.send(Message::Binary(Bytes::from(sent))).await.unwrap();
            sink.send(Message::binary("small")).await.unwrap();
            sink.flush().await.unwrap();
            // 保 sink 存活到测试读完（提前 drop 会 EOF 抢在消息之前）。
            std::future::pending::<()>().await;
        });

        let req = "ws://localhost/".into_client_request().unwrap();
        let (ws, _resp) = tokio_tungstenite::client_async(req, client_io).await.unwrap();
        let mut conn: WsConnection<tokio::io::DuplexStream> =
            WsConnection::from_stream(ws, None, None);

        // 首次只读 4 KiB：尾段必须仍指向整条消息（`Bytes` + 偏移），不是拷贝。
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(5), conn.read(&mut buf))
            .await
            .expect("read timeout")
            .expect("read");
        assert_eq!(n, buf.len(), "first read should fill the caller buffer");
        assert_eq!(&buf[..], &payload[..n]);
        assert_eq!(
            conn.read_msg.as_ref().expect("large tail must be retained").len(),
            LARGE,
            "tail must keep the original message buffer (no copy, offset instead)"
        );
        assert_eq!(conn.read_pos, n, "read position must track consumed bytes");

        let mut got = buf;
        let mut rest = vec![0u8; LARGE - n];
        tokio::time::timeout(Duration::from_secs(10), conn.read_exact(&mut rest))
            .await
            .expect("tail read timeout")
            .expect("tail read");
        got.extend_from_slice(&rest);
        assert_eq!(got, payload, "large message payload corrupted");
        assert!(conn.read_msg.is_none(), "consumed message must release its buffer");

        // 紧随其后的小消息照常读到，且不复制上一轮的任何残留。
        let mut small = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(5), conn.read_exact(&mut small))
            .await
            .expect("small read timeout")
            .expect("small read");
        assert_eq!(&small, b"small");
        assert!(conn.read_msg.is_none());
    }
}
