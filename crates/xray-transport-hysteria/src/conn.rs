//! Hysteria 连接抽象 —— interConn（QUIC stream TCP 客户端） + InterConn
//! （UDP session 抽象） + UdpSessionManager（QUIC datagram 多路复用）。
//!
//! Go 源：`transport/internet/hysteria/conn.go`。
//!
//! # IO 边界（trait + stub）
//!
//! QUIC stream / conn 操作通过 [`QuicStream`] / [`QuicConn`] trait 抽象。
//! 上层（quinn adapter）实现此 trait。hysteria 内部独立可测的部分是
//! InterConn 状态机 + UdpSessionManager 的 id 分配 + 清理逻辑。

use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::{BufMut, Bytes, BytesMut};
use parking_lot::Mutex;
use tokio::sync::{Mutex as TokioMutex, mpsc};
use xray_common::padding::validate_padding_len;
use xray_frame::scope::ComponentScope;

use crate::{
    config::{IDLE_CLEANUP_INTERVAL, TcpRequestPadding, UDP_MESSAGE_CHAN_SIZE},
    error::Result,
    quinn_adapter::ConnEnd,
};

/// Encode a QUIC varint.
#[must_use]
pub fn encode_varint(v: u64) -> Vec<u8> {
    if v < (1 << 6) {
        vec![v as u8]
    } else if v < (1 << 14) {
        vec![((v >> 8) as u8) | 0b0100_0000, v as u8]
    } else if v < (1 << 30) {
        vec![((v >> 24) as u8) | 0b1000_0000, (v >> 16) as u8, (v >> 8) as u8, v as u8]
    } else {
        vec![
            ((v >> 56) as u8) | 0b1100_0000,
            (v >> 48) as u8,
            (v >> 40) as u8,
            (v >> 32) as u8,
            (v >> 24) as u8,
            (v >> 16) as u8,
            (v >> 8) as u8,
            v as u8,
        ]
    }
}

/// Decode a QUIC varint from an async stream. This is used once at the server
/// boundary to peek/consume the Hysteria frame type before dispatching payload.
pub(crate) async fn read_varint_stream(stream: &dyn QuicStream) -> io::Result<u64> {
    let mut first = [0u8; 1];
    read_exact_stream(stream, &mut first).await?;
    let len = 1usize << (first[0] >> 6);
    if len == 1 {
        return Ok(u64::from(first[0]));
    }
    let mut rest = vec![0u8; len - 1];
    read_exact_stream(stream, &mut rest).await?;
    let mut value = u64::from(first[0] & 0x3f);
    for byte in rest {
        value = (value << 8) | u64::from(byte);
    }
    Ok(value)
}
/// Read exactly `n` bytes from the QUIC stream (loops on partial reads).
async fn read_exact_stream(stream: &dyn QuicStream, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let n = stream.read(buf).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "hysteria: stream closed mid-frame",
            ));
        }
        buf = &mut buf[n..];
    }
    Ok(())
}

/// Discard exactly `n` bytes from the QUIC stream (loops on partial reads).
async fn discard_exact_stream(stream: &dyn QuicStream, mut n: usize) -> io::Result<()> {
    let mut scratch = [0u8; 4096];
    while n > 0 {
        let take = n.min(scratch.len());
        read_exact_stream(stream, &mut scratch[..take]).await?;
        n -= take;
    }
    Ok(())
}

/// Read a QUIC varint from the stream byte-by-byte. Required because the QUIC
/// stream `read` call may return fewer bytes than requested — varint continuation
/// bytes must each arrive as a single read.
pub(crate) async fn read_varint_exact_stream(stream: &dyn QuicStream) -> io::Result<u64> {
    let mut first = [0u8; 1];
    read_exact_stream(stream, &mut first).await?;
    let prefix = first[0] >> 6;
    if prefix == 0 {
        return Ok(u64::from(first[0]));
    }
    let len = 1usize << prefix;
    let mut rest = vec![0u8; len - 1];
    // Rest bytes: read one byte at a time so each falls into its own `read` call.
    // quinn RecvStream::read returns whatever is available (>=1B on success or Ok(0));
    // reading a single byte per loop iteration is the only safe way to avoid
    // accidentally consuming bytes from a later frame.
    for slot in rest.iter_mut() {
        let mut b = [0u8; 1];
        read_exact_stream(stream, &mut b).await?;
        *slot = b[0];
    }
    let mut value = u64::from(first[0] & 0x3f);
    for byte in rest {
        value = (value << 8) | u64::from(byte);
    }
    Ok(value)
}

/// Read and validate the Hysteria TCPResponse frame (status + msg + padding).
///
/// Official apernet/hysteria v2 server writes this frame before relaying data on
/// each TCP stream; client (non-fast-open) must consume it before passing the
/// stream to the proxy. Without this, the response frame leaks into the
/// proxied bytes and the first client TLS handshake fails (SEC_E_INVALID_TOKEN
/// / "HTTP/0.9 when not allowed").
///
/// Format: status(1B) + varint(msg_len<=2048) + msg + varint(pad_len<=4096) + pad.
/// status==1 is dial failure; msg is returned to the caller as an error.
pub(crate) async fn read_tcp_response_stream(stream: &dyn QuicStream) -> io::Result<()> {
    use std::convert::TryFrom;
    const MAX_MSG: u64 = 2048;
    const MAX_PAD: u64 = 4096;

    let mut status = [0u8; 1];
    read_exact_stream(stream, &mut status).await?;
    let msg_len = read_varint_exact_stream(stream).await?;
    if msg_len > MAX_MSG {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("hysteria tcp response msg_len {msg_len} > {MAX_MSG}"),
        ));
    }
    let mut msg = vec![0u8; usize::try_from(msg_len).unwrap_or(0)];
    if msg_len > 0 {
        read_exact_stream(stream, &mut msg).await?;
    }
    let pad_len = read_varint_exact_stream(stream).await?;
    if validate_padding_len(pad_len, MAX_PAD).is_err() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("hysteria tcp response pad_len {pad_len} > {MAX_PAD}"),
        ));
    }
    let pad_usize = usize::try_from(pad_len).unwrap_or(0);
    if pad_usize > 0 {
        discard_exact_stream(stream, pad_usize).await?;
    }
    if status[0] != 0 {
        let msg_str = String::from_utf8_lossy(&msg).into_owned();
        return Err(io::Error::other(format!("hysteria tcp dial rejected by server: {msg_str}")));
    }
    Ok(())
}

/// Write the Hysteria TCP request body without its frame type (added by InterStreamConn).
#[must_use]
pub fn write_tcp_request_body(addr: &str) -> Vec<u8> {
    let padding = TcpRequestPadding.get().generate();
    let addr = addr.as_bytes();
    let padding_len = padding.len();
    let mut out = encode_varint(addr.len() as u64);
    out.extend_from_slice(addr);
    out.extend_from_slice(&encode_varint(padding_len as u64));
    out.extend_from_slice(padding.as_bytes());
    out
}

/// client TCP 首包的带前缀 payload（`varint(FrameTypeTCPRequest) ++ buf`）。
///
/// ponytail: 编码 QUIC varint 0x401（双字节形式：0b01xx_xxxx_xxxx_xxxx）。
fn tcp_request_first_payload(buf: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(8 + buf.len());
    payload.extend_from_slice(&encode_varint(crate::config::FrameTypeTCPRequest));
    payload.extend_from_slice(buf);
    payload
}

/// QUIC stream 抽象（对应 Go `*quic.Stream`）。
///
/// 异步方法用 `Pin<Box<dyn Future>>` 表达（避免引入 async_trait crate）。
pub trait QuicStream: Send + Sync + std::fmt::Debug {
    /// 读数据到 buf，返回字节数。
    ///
    /// 干净流结束（FIN）返回 `Ok(0)`（EOF），不得映射成错误；Reset/连接失败
    /// 才是 `Err`。调用方的 mid-frame 读用 `read_exact_stream` 显式识别 0。
    fn read<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<usize>> + Send + 'a>>;

    /// 写数据。
    fn write<'a>(
        &'a self,
        buf: &'a [u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<usize>> + Send + 'a>>;

    /// poll 式写直通（bd：HysteriaConn poll_write 零分配路径）。
    ///
    /// 单次同步 poll 把数据拷入底层发送缓冲（锁内无 await），避免 async 路径
    /// 的 `to_vec` + future 装箱。允许部分写（返回已写入 n）。
    fn poll_write(
        &self,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>>;

    /// cancel read（对应 Go `stream.CancelRead(code)`）。
    fn cancel_read(&self, code: u64);

    /// 关闭（对应 Go `stream.Close()`）。
    fn close(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send>>;

    /// 本地地址。
    fn local_addr(&self) -> SocketAddr;

    /// 远端地址。
    fn remote_addr(&self) -> SocketAddr;
}

/// QUIC conn 抽象（对应 Go `*quic.Conn`）。
pub trait QuicConn: Send + Sync {
    /// 发送 datagram（对应 Go `conn.SendDatagram`）。
    ///
    /// 收 owned [`Bytes`]（bd）：quinn `send_datagram` 接受 `impl Into<Bytes>`，
    /// 上游组包（InterConn::write）产出的 Bytes 直接 move 进 QUIC 栈，
    /// 免去 `&[u8]` 路径的 copy_from_slice。
    fn send_datagram(
        &self,
        data: Bytes,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send>>;

    /// 接收 datagram（对应 Go `conn.ReceiveDatagram`）。
    ///
    /// 返回 owned [`Bytes`]：quinn `read_datagram` 原生产出，零拷贝。连接结束时的错误
    /// 不折成字符串：quinn 实现内层 typed 保留原生 `quinn::ConnectionError`
    /// （`err.get_ref().and_then(|e| e.downcast_ref::<quinn::ConnectionError>())` 可取），
    /// 调用方按变体分类留痕（见 `quinn_adapter::classify_conn_close`）。
    fn receive_datagram(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<Bytes>> + Send>>;

    /// 关闭（对应 Go `conn.CloseWithError`）。
    fn close_with_error(&self, code: u64, reason: &str);

    /// 本地地址。
    fn local_addr(&self) -> SocketAddr;

    /// 远端地址。
    fn remote_addr(&self) -> SocketAddr;

    /// 尝试取内部 quinn::Connection 引用（用于 quinn adapter 实现 open_stream）。
    ///
    /// 默认 `None`；quinn adapter 实现返回 `Some`。
    /// ponytail: 不用 Any downcast——避免 trait 增加静态要求。adapter 接口扩展点。
    fn as_quinn_connection(&self) -> Option<&quinn::Connection> {
        None
    }
}

/// 客户端 TCPResponse 帧的延迟消费状态（bd pcvxs / GH #236）。
///
/// Go client 用 requestDone/responseDone 并发流水线：TCPRequest 与首包数据不等
/// 响应帧即可发出（TTFB 1×RTT）。Rust 旧实现在 `HysteriaClient::tcp` 同步等响应，
/// 把应用首包推迟一个 RTT；改为首个读消费响应帧，写腿立即流水线，拒绝错误在
/// 首个读 fail-visible。
#[derive(Debug)]
enum TcpResponseGate {
    /// 无需消费（服务端，或未启用的直连形态）。
    Done,
    /// 等待首个读消费并校验 TCPResponse 帧。
    Pending,
    /// 响应解析失败：后续读持续返回同一错误（fail-closed）。
    Failed { kind: io::ErrorKind, msg: String },
}

/// QUIC stream 包装的 TCP-style 连接（对应 Go `interConn`）。
///
/// client 模式下首包需在数据前加 `FrameTypeTCPRequest` 前缀（QUIC varint 编码）。
#[derive(Debug)]
pub struct InterStreamConn {
    pub(super) stream: Arc<dyn QuicStream>,
    local: SocketAddr,
    remote: SocketAddr,
    /// client 模式（首包加 frame type 前缀）。
    client_first: Mutex<bool>,
    /// 帧解析后回灌的预读字节（帧与首笔负载常被合并到同一次 read）。
    read_ahead: Mutex<Vec<u8>>,
    /// 客户端 TCPResponse 帧延迟消费状态（[`TcpResponseGate`]）。
    tcp_response: TokioMutex<TcpResponseGate>,
}

impl InterStreamConn {
    /// 构造（对应 Go `interConn{}` 字面量）。
    pub fn new(
        stream: Arc<dyn QuicStream>,
        local: SocketAddr,
        remote: SocketAddr,
        client: bool,
    ) -> Self {
        Self {
            stream,
            local,
            remote,
            client_first: Mutex::new(client),
            read_ahead: Mutex::new(Vec::new()),
            tcp_response: TokioMutex::new(TcpResponseGate::Done),
        }
    }

    /// 客户端：将 TCPResponse 帧消费延迟到首个读（由 `HysteriaClient::tcp` 调用）。
    ///
    /// 对应 Go `task.Run(ctx, requestDone, responseDone)` 流水线——TCPRequest 写出
    /// 后不等对端响应即可发送应用首包；响应帧由首个 [`Self::read`] 消费校验。
    pub(crate) async fn defer_tcp_response(&self) {
        *self.tcp_response.lock().await = TcpResponseGate::Pending;
    }

    /// 首个读先消费延迟的 TCPResponse 帧（bd pcvxs）。
    ///
    /// 解析失败后保持同一错误（fail-closed：后续读不得跳过校验直接读负载）。
    async fn ensure_tcp_response(&self) -> std::io::Result<()> {
        let mut state = self.tcp_response.lock().await;
        if matches!(&*state, TcpResponseGate::Done) {
            return Ok(());
        }
        if let TcpResponseGate::Failed { kind, msg } = &*state {
            return Err(io::Error::new(*kind, msg.clone()));
        }
        // Pending：持锁跨 await 保证只消费一次。
        match crate::conn::read_tcp_response_stream(&*self.stream).await {
            Ok(()) => {
                *state = TcpResponseGate::Done;
                Ok(())
            },
            Err(e) => {
                let kind = e.kind();
                let msg = e.to_string();
                *state = TcpResponseGate::Failed { kind, msg: msg.clone() };
                Err(io::Error::new(kind, msg))
            },
        }
    }

    /// 读（对应 Go `Read`）：先消费延迟的 TCPResponse 帧（如有），再排空帧解析
    /// 回灌的预读字节，最后走 QUIC stream。
    pub async fn read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.ensure_tcp_response().await?;
        let n = self.take_read_ahead(buf);
        if n > 0 {
            return Ok(n);
        }
        self.stream.read(buf).await
    }

    /// 排空预读字节（锁不跨 await——调用方 future 必须 Send）。
    fn take_read_ahead(&self, buf: &mut [u8]) -> usize {
        let mut pending = self.read_ahead.lock();
        let n = pending.len().min(buf.len());
        if n == 0 {
            return 0;
        }
        buf[..n].copy_from_slice(&pending[..n]);
        pending.drain(..n);
        n
    }

    /// 回灌帧解析时多读到的字节（保持字节序：下一次 `read` 先吐出它们）。
    ///
    /// QUIC stream 单次 `read` 返回「当前已到达的全部字节」，TCP 请求帧常与其
    /// 后的首笔负载合并到达；帧解析只消费帧本身，剩下的负载必须回灌，否则
    /// 整包丢失 → relay 等数据、对端等响应，双向空等（bd xuoef）。
    pub fn push_back(&self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let mut pending = self.read_ahead.lock();
        if pending.is_empty() {
            *pending = bytes.to_vec();
        } else {
            // 顺序：新回灌字节在原预读之前（调用方总是解析更早的数据）
            let mut merged = bytes.to_vec();
            merged.extend_from_slice(&pending);
            *pending = merged;
        }
    }

    /// 写（对应 Go `Write`）。
    ///
    /// client 模式首包：写 `varint(FrameTypeTCPRequest) ++ buf`。
    pub async fn write(&self, buf: &[u8]) -> std::io::Result<usize> {
        let need_prefix = {
            let mut g = self.client_first.lock();
            let was = *g;
            *g = false;
            was
        };
        if need_prefix {
            let payload = tcp_request_first_payload(buf);
            self.stream.write(&payload).await.map(|_| buf.len())
        } else {
            self.stream.write(buf).await
        }
    }

    /// 取走 client 首包前缀标记（HysteriaConn poll_write 直通路径用）：
    /// 返回 true 表示这是首包，调用方需走带前缀的 async 写路径。
    pub(super) fn take_client_first(&self) -> bool {
        let mut g = self.client_first.lock();
        let was = *g;
        *g = false;
        was
    }

    /// 关闭（对应 Go `Close`）。
    pub async fn close(&self) -> std::io::Result<()> {
        self.stream.cancel_read(0);
        self.stream.close().await
    }

    /// 本地地址。
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// 远端地址。
    #[must_use]
    pub fn remote_addr(&self) -> SocketAddr {
        self.remote
    }
}

/// 在途 read future：完成时交出 `(scratch, n)`——scratch 归还槽内复用（T17）。
type ReadFuture = Pin<Box<dyn Future<Output = std::io::Result<(BytesMut, usize)>> + Send>>;

/// 读侧槽：在途 read future + 可复用读缓冲。
///
/// T17（同 `KcpConn::read_scratch` 手法）：原实现每次起新读都
/// `vec![0u8; remaining]` 新分配，读进 tmp 再拷给调用方；scratch 现在常驻此槽，
/// 在途期由 future 持有（读出后随 `(scratch, n)` 归还），稳态零分配。
///
/// 存储走 `xray_buf` 分层池（bd 0ux3t C17）：块容量恒等 tier ⇒ 槽销毁时
/// `release` 可回收（归零点 = `Drop` 实现）。
struct ReadSlot {
    /// 在途 future（`None` = 无读在飞）。
    reading: Option<ReadFuture>,
    /// 复用读缓冲；在途期间被 future 借走（槽内留空）。
    scratch: BytesMut,
}

impl ReadSlot {
    fn new() -> Self {
        Self { reading: None, scratch: BytesMut::new() }
    }
}

impl Drop for ReadSlot {
    fn drop(&mut self) {
        // 归零点：连接销毁时 scratch 回分层池（容量恒等 tier 才回收，见 alloc::release）。
        // 在途 future 持有的那块拿不回来 —— 随 future 一起交还系统分配器。
        xray_buf::alloc::release(std::mem::take(&mut self.scratch));
    }
}

/// `InterStreamConn` → `xray_transport::connection::Connection` 适配器。
///
/// `InterStreamConn` 的 async read/write 是 `&self`（内部用 `Arc<dyn QuicStream>`），
/// 但 `Connection` 要求 `AsyncRead + AsyncWrite`（`&mut self` via Pin）。
/// 本适配器持有 `Arc<InterStreamConn>` 并通过 `Mutex<Option<Pin<Box<...>>>>` 缓存
/// 进行中的 read/write/close future，确保 `poll_read`/`poll_write` 在 `Pending` 后
/// 能重入同一 future。
pub struct HysteriaConn {
    inner: Arc<InterStreamConn>,
    /// 读侧槽（在途 future + 复用缓冲，T17）。
    read_state: parking_lot::Mutex<ReadSlot>,
    /// 缓存进行中的 write future。
    #[allow(clippy::type_complexity)] // 签名类型即业务语义，抽 type alias 反而更晦涩
    write_state: parking_lot::Mutex<
        Option<Pin<Box<dyn std::future::Future<Output = std::io::Result<usize>> + Send>>>,
    >,
    /// 缓存进行中的 close future。
    #[allow(clippy::type_complexity)] // 签名类型即业务语义，抽 type alias 反而更晦涩
    close_state: parking_lot::Mutex<
        Option<Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send>>>,
    >,
}

impl HysteriaConn {
    /// 构造。
    #[must_use]
    pub fn new(inner: Arc<InterStreamConn>) -> Self {
        Self {
            inner,
            read_state: parking_lot::Mutex::new(ReadSlot::new()),
            write_state: parking_lot::Mutex::new(None),
            close_state: parking_lot::Mutex::new(None),
        }
    }

    /// 内部引用。
    #[must_use]
    pub fn inner(&self) -> &Arc<InterStreamConn> {
        &self.inner
    }
}

impl std::fmt::Debug for HysteriaConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HysteriaConn").finish_non_exhaustive()
    }
}

impl tokio::io::AsyncRead for HysteriaConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let remaining = buf.remaining();
        if remaining == 0 {
            return std::task::Poll::Ready(Ok(()));
        }

        let mut state = self.read_state.lock();
        if state.reading.is_none() {
            // 创建新 read future（读入常驻 scratch，不借用 caller 的 buf）
            let inner = Arc::clone(&self.inner);
            let mut scratch = std::mem::take(&mut state.scratch);
            if scratch.capacity() < remaining {
                // 换更大的层块（旧块回池）：容量恒等 tier 才可回收
                xray_buf::alloc::release(scratch);
                scratch = xray_buf::alloc::alloc(remaining);
            }
            scratch.resize(remaining, 0);
            state.reading = Some(Box::pin(async move {
                let n = inner.read(&mut scratch[..remaining]).await?;
                Ok((scratch, n))
            }));
        }

        // state 一定有值：None 分支上方已装入
        let fut = state.reading.as_mut().expect("state set above when None");
        match fut.as_mut().poll(cx) {
            std::task::Poll::Ready(result) => {
                // 清除缓存
                state.reading = None;
                match result {
                    Ok((scratch, n)) => {
                        state.scratch = scratch;
                        if n == 0 {
                            // EOF
                            std::task::Poll::Ready(Ok(()))
                        } else {
                            buf.put_slice(&state.scratch[..n]);
                            std::task::Poll::Ready(Ok(()))
                        }
                    },
                    Err(e) => std::task::Poll::Ready(Err(e)),
                }
            },
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl tokio::io::AsyncWrite for HysteriaConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let mut state = self.write_state.lock();
        if let Some(fut) = state.as_mut() {
            // client 首包前缀 future 在飞：继续 poll 它保持字节序
            match fut.as_mut().poll(cx) {
                std::task::Poll::Ready(result) => {
                    *state = None;
                    std::task::Poll::Ready(result)
                },
                std::task::Poll::Pending => std::task::Poll::Pending,
            }
        } else if self.inner.take_client_first() {
            // client 首包：需要 varint 帧类型前缀，组装后走 async 写
            // （每连接一次，to_vec 可忽略）
            let stream = Arc::clone(&self.inner.stream);
            let payload = tcp_request_first_payload(buf);
            *state = Some(Box::pin(async move { stream.write(&payload).await }));
            match state.as_mut().expect("state set just above").as_mut().poll(cx) {
                std::task::Poll::Ready(result) => {
                    *state = None;
                    std::task::Poll::Ready(result)
                },
                std::task::Poll::Pending => std::task::Poll::Pending,
            }
        } else {
            // 常规路径：poll_write 直通（bd）——零 to_vec、零 future 装箱，
            // quinn poll_write 单次拷入发送缓冲（锁内无 await）
            drop(state);
            self.inner.stream.poll_write(cx, buf)
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // QUIC stream 无显式 flush
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let mut state = self.close_state.lock();
        if state.is_none() {
            let inner = Arc::clone(&self.inner);
            *state = Some(Box::pin(async move { inner.close().await }));
        }

        let fut = state.as_mut().expect("state set above when None");
        match fut.as_mut().poll(cx) {
            std::task::Poll::Ready(result) => {
                *state = None;
                std::task::Poll::Ready(result)
            },
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl xray_transport::connection::Connection for HysteriaConn {
    fn remote_addr(&self) -> std::io::Result<Option<SocketAddr>> {
        Ok(Some(self.inner.remote_addr()))
    }

    fn local_addr(&self) -> std::io::Result<Option<SocketAddr>> {
        Ok(Some(self.inner.local_addr()))
    }
}

/// 每 QUIC 连接所有 UDP session 接收队列的**聚合字节预算**（GH #218）。
///
/// 单 session 的结构性上界 = [`crate::config::UDP_MESSAGE_CHAN_SIZE`]（1024 条）×
/// 对端单包上限（[`crate::config::PEER_MAX_DATAGRAM_PAYLOAD`]）≈ 1.4 MiB，而 server
/// 侧允许 [`MAX_UDP_SESSIONS`]（4096）个 session ⇒ 理论滞留数 GiB（GH #218 实测口径）。
/// 本预算把整条连接的滞留字节钉在 4 MiB：
///
/// - **公平策略（显式）**：单 session 先撞自己的 1024 条队列上限（≈1.4 MiB < 4 MiB）， 故一个吵闹
///   session 吃不掉全部预算；跨 session 由本预算兜底。
/// - 超出预算的包**确定性丢弃**并计入 [`UdpQueueBudget::stats()`]（丢包账可见， 不静默扩容）。UDP
///   relay 有损语义，丢弃等价「内核缓冲满」。
/// - 惰性占用：只有实际入队的字节记账，常驻远小于上界。
pub const UDP_QUEUE_AGGREGATE_BUDGET_BYTES: usize = 4 * 1024 * 1024;

/// 单 QUIC 连接全部 UDP session 接收队列共享的字节预算（GH #218）。
///
/// 队列滞留字节在 `InterConn::feed` 入队前计入、在出队（[`InterConn::read`]）与
/// `InterConn` drop（channel 随句柄释放）时各释放一次——每个字节恰好记账一次，
/// idle 回收 / close / QUIC 断连都经同一 Drop 路径归还。超预算的包**确定性丢弃**
/// 并计入丢包账（UDP relay 有损语义；不静默扩容）。
pub struct UdpQueueBudget {
    limit: usize,
    queued: AtomicUsize,
    high_water: AtomicUsize,
    dropped_bytes: AtomicU64,
    dropped_packets: AtomicU64,
}

/// [`UdpQueueBudget`] 读数快照（GH #218 可观测面：drop / 当前 / 高水位）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UdpQueueBudgetStats {
    /// 当前已记账（已入队未取走）字节。
    pub queued_bytes: usize,
    /// 历史最高同时入队字节。
    pub high_water_bytes: usize,
    /// 因预算耗尽丢弃的字节累计。
    pub dropped_bytes: u64,
    /// 因预算耗尽丢弃的包累计。
    pub dropped_packets: u64,
    /// 预算上限（字节）。
    pub limit_bytes: usize,
}

impl UdpQueueBudget {
    /// 构造给定上限（字节）的预算。
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            queued: AtomicUsize::new(0),
            high_water: AtomicUsize::new(0),
            dropped_bytes: AtomicU64::new(0),
            dropped_packets: AtomicU64::new(0),
        }
    }

    /// 预算上限（字节）。
    #[must_use]
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// 计入 `bytes`：超上限则记丢包账并返回 `false`（调用方必须丢弃该包）。
    fn try_charge(&self, bytes: usize) -> bool {
        let mut cur = self.queued.load(Ordering::Relaxed);
        while let Some(next) = cur.checked_add(bytes).filter(|next| *next <= self.limit) {
            match self.queued.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => {
                    self.high_water.fetch_max(next, Ordering::Relaxed);
                    return true;
                },
                Err(actual) => cur = actual,
            }
        }
        self.dropped_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        self.dropped_packets.fetch_add(1, Ordering::Relaxed);
        false
    }

    /// 释放 `bytes`（饱和减：记账不变量破坏时不得回绕成超大占用）。
    fn release(&self, bytes: usize) {
        // fetch_update 在 1.99 改名 try_update；本仓 pin nightly-2026-05-28 无 try_update，
        // 待工具链 pin ≥1.99 后迁 try_update 并移除本豁免（bd vxts8）。
        #[allow(deprecated)]
        let _ = self
            .queued
            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |q| Some(q.saturating_sub(bytes)));
    }

    /// 读数快照。
    #[must_use]
    pub fn stats(&self) -> UdpQueueBudgetStats {
        UdpQueueBudgetStats {
            queued_bytes: self.queued.load(Ordering::Relaxed),
            high_water_bytes: self.high_water.load(Ordering::Relaxed),
            dropped_bytes: self.dropped_bytes.load(Ordering::Relaxed),
            dropped_packets: self.dropped_packets.load(Ordering::Relaxed),
            limit_bytes: self.limit,
        }
    }
}

/// UDP session 抽象（对应 Go `InterConn`）。
///
/// 通过 QUIC datagram 多路复用，每个 UDP flow 一个 InterConn，由 UdpSessionManager 分发。
pub struct InterConn {
    local: SocketAddr,
    remote: SocketAddr,
    id: u32,
    /// 接收队列（QUIC datagram 投递到此；Bytes 共享视图，feed 链零拷贝）。
    recv_rx: TokioMutex<mpsc::Receiver<Bytes>>,
    /// 接收 tx 用于关闭信号。
    recv_tx_close: Mutex<Option<mpsc::Sender<Bytes>>>,
    /// 本连接队列字节预算（同连接全部 session 共享，GH #218）。
    budget: Arc<UdpQueueBudget>,
    /// 本 session 已入队未取走的字节（enqueue 加、dequeue/drop 减）。
    queued_bytes: AtomicUsize,
    /// 入队失败（信道满 / 已关闭）丢弃的包数（GH #226：丢包可观测）。
    dropped_queue_full: AtomicU64,
    /// 最后活跃时间。
    last_active: Mutex<Instant>,
    /// 是否已关闭。
    closed: Mutex<bool>,
    /// 写回调（QUIC conn.SendDatagram）。
    #[allow(clippy::type_complexity)] // 签名类型即业务语义，抽 type alias 反而更晦涩
    write_fn: Mutex<
        Option<
            Arc<
                dyn Fn(
                        Bytes,
                    ) -> std::pin::Pin<
                        Box<dyn std::future::Future<Output = std::io::Result<()>> + Send>,
                    > + Send
                    + Sync,
            >,
        >,
    >,
    /// 关闭回调（清理 UdpSessionManager 中的 entry）。返回 future：manager 清理
    /// hook 需等待会话表锁（GH #239），锁竞争时等待而非 try_lock 丢弃。
    #[allow(clippy::type_complexity)] // 签名类型即业务语义，抽 type alias 反而更晦涩
    close_fn:
        Mutex<Option<Arc<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>>>,
}

impl std::fmt::Debug for InterConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InterConn")
            .field("local", &self.local)
            .field("remote", &self.remote)
            .field("id", &self.id)
            .field("closed", &self.closed.lock().clone())
            .finish_non_exhaustive()
    }
}

impl InterConn {
    /// 构造（对应 Go `&InterConn{...}`）。
    pub fn new(local: SocketAddr, remote: SocketAddr, id: u32, chan_size: usize) -> Self {
        Self::with_budget(
            local,
            remote,
            id,
            chan_size,
            Arc::new(UdpQueueBudget::new(UDP_QUEUE_AGGREGATE_BUDGET_BYTES)),
        )
    }

    /// 构造并挂到给定聚合预算上（同连接全部 session 共享一份，GH #218）。
    // 字段初始化在尾表达式位不可挂语句属性（E0658），allow 上移 fn 级。
    #[allow(
        clippy::disallowed_methods,
        reason = "UDP 会话活跃锚点（last_active 初始化）；Clock 端口注入待 bd 39hko"
    )]
    pub(crate) fn with_budget(
        local: SocketAddr,
        remote: SocketAddr,
        id: u32,
        chan_size: usize,
        budget: Arc<UdpQueueBudget>,
    ) -> Self {
        let (tx, rx) = mpsc::channel(chan_size);
        Self {
            local,
            remote,
            id,
            recv_rx: TokioMutex::new(rx),
            recv_tx_close: Mutex::new(Some(tx)),
            budget,
            queued_bytes: AtomicUsize::new(0),
            dropped_queue_full: AtomicU64::new(0),
            last_active: Mutex::new(Instant::now()),
            closed: Mutex::new(false),
            write_fn: Mutex::new(None),
            close_fn: Mutex::new(None),
        }
    }

    /// 最后活跃时间（对应 Go `Time()`）。
    pub fn last_active(&self) -> Instant {
        *self.last_active.lock()
    }

    /// 标记活跃（对应 Go `Update()`）。
    // 赋值表达式语句位挂属性在本工具链 E0658（无 stmt_expr_attributes），故挂 fn 位。
    #[allow(clippy::disallowed_methods, reason = "UDP 会话活跃锚点更新；Clock 端口注入待 bd 39hko")]
    pub fn touch(&self) {
        *self.last_active.lock() = Instant::now();
    }

    /// 读（对应 Go `Read`）。
    ///
    /// 从 channel 取一个 datagram，前 4 字节是 session id（写时已注入），
    /// 读时剥除。返回有效 payload 长度。
    pub async fn read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        let data = self
            .recv_rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "closed"))?;
        // 出队即释放预算（短缓冲路径同样丢包，一并归还）。
        self.release_queued(data.len());
        if buf.len() < data.len() {
            return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "short buffer"));
        }
        buf[..data.len()].copy_from_slice(&data);
        self.touch();
        Ok(data.len())
    }

    /// 写（对应 Go `Write`）。
    ///
    /// 注入 4 字节大端 session id 前缀，调 write_fn。
    /// 组装走 `BytesMut::freeze`——write_fn 直收 owned Bytes（bd：免闭包内 to_vec）。
    pub async fn write(&self, buf: &[u8]) -> std::io::Result<usize> {
        if *self.closed.lock() {
            return Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "closed"));
        }
        let mut payload = BytesMut::with_capacity(4 + buf.len());
        payload.put_slice(&self.id.to_be_bytes());
        payload.put_slice(buf);
        let write_fn = self.write_fn.lock().clone();
        if let Some(f) = write_fn {
            f(payload.freeze()).await?;
        }
        self.touch();
        Ok(buf.len())
    }

    /// 关闭（对应 Go `Close`）。
    pub async fn close(&self) -> std::io::Result<()> {
        // 关闭 channel + 调 close_fn
        if let Some(tx) = self.recv_tx_close.lock().take() {
            drop(tx);
        }
        {
            let mut closed = self.closed.lock();
            if *closed {
                return Ok(());
            }
            *closed = true;
        }
        let hook = self.close_fn.lock().clone();
        if let Some(f) = hook {
            f().await;
        }
        Ok(())
    }

    /// 设置写回调。
    pub fn set_write_fn<F, Fut>(&self, f: F)
    where
        F: Fn(Bytes) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = std::io::Result<()>> + Send + 'static,
    {
        *self.write_fn.lock() = Some(Arc::new(move |b: Bytes| Box::pin(f(b))));
    }

    /// 设置关闭回调。
    pub fn set_close_fn<F: Fn() + Send + Sync + 'static>(&self, f: F) {
        let f = Arc::new(f);
        *self.close_fn.lock() = Some(Arc::new(move || {
            let f = Arc::clone(&f);
            let fut: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async move {
                f();
            });
            fut
        }));
    }

    /// 设置可等待的关闭回调（manager 会话表清理 hook 用：等锁而非 try_lock 丢弃）。
    fn set_close_hook<F, Fut>(&self, f: F)
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        *self.close_fn.lock() = Some(Arc::new(move || {
            let fut: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(f());
            fut
        }));
    }

    /// 投递一个 datagram 到接收 channel（对应 Go `udpSessionManager.feed`）。
    ///
    /// 收 owned [`Bytes`]：上层 `slice(4..)` 剥 session id 后传入，零拷贝。
    ///
    /// GH #218：入队前向**连接级聚合预算**计入字节；预算耗尽或队列满（channel
    /// `try_send` 失败）一律丢弃该包并归还记账——不静默扩容、不留悬空账。
    ///
    /// GH #226：活跃时间只在 datagram **真正入队**时刷新。消费端 stalled /
    /// backpressured 期间被丢的包不算入站流量，否则对端只靠被丢弃的包就能把
    /// 会话钉在 idle 超时之外（按丢包队列持续发送即可）。
    pub fn feed(&self, data: Bytes) {
        let len = data.len();
        if !self.budget.try_charge(len) {
            return;
        }
        // 先记账再加入 channel：并发出队（read）只可能看到已入队且已记账的消息，
        // 故 release 永远不会先于 charge 发生。
        self.queued_bytes.fetch_add(len, Ordering::AcqRel);
        let tx = self.recv_tx_close.lock().clone();
        if tx.is_some_and(|tx| tx.try_send(data).is_ok()) {
            self.touch();
        } else {
            self.release_queued(len);
            self.dropped_queue_full.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// 释放本 session 的 `bytes` 记账并从连接级预算退还（每个字节恰好一次）。
    fn release_queued(&self, bytes: usize) {
        // fetch_update 在 1.99 改名 try_update；本仓 pin nightly-2026-05-28 无 try_update，
        // 待工具链 pin ≥1.99 后迁 try_update 并移除本豁免（bd vxts8）。
        #[allow(deprecated)]
        let _ = self
            .queued_bytes
            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |q| Some(q.saturating_sub(bytes)));
        self.budget.release(bytes);
    }

    /// 是否已关闭。
    #[must_use]
    pub fn is_closed(&self) -> bool {
        *self.closed.lock()
    }

    /// 因接收队列满 / 已关闭而入队失败的包数（GH #226 丢包可观测面）。
    #[must_use]
    pub fn dropped_queue_full(&self) -> u64 {
        self.dropped_queue_full.load(Ordering::Relaxed)
    }

    /// 本地地址。
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// 远端地址。
    #[must_use]
    pub fn remote_addr(&self) -> SocketAddr {
        self.remote
    }

    /// Session ID。
    #[must_use]
    pub fn id(&self) -> u32 {
        self.id
    }
}

impl Drop for InterConn {
    fn drop(&mut self) {
        // 队列里滞留的包随 channel 释放（同一份内存）⇒ 在此一次性归还聚合预算。
        // idle 回收 / close / QUIC 断连最终都走本 Drop，无需各路径各写一遍。
        let pending = self.queued_bytes.swap(0, Ordering::AcqRel);
        if pending > 0 {
            self.budget.release(pending);
        }
    }
}

/// UdpSessionManager —— QUIC datagram 多路复用 UDP session（对应 Go
/// `udpSessionManager`）。
///
/// 每个 QUIC conn 一个 manager，接收 datagram → 按 session id 路由到 InterConn。
pub struct UdpSessionManager {
    /// 会话表锁。临界区均为同步短操作、绝不跨 await 持锁——session close hook
    /// 会等待此锁移除表项（GH #239），若持锁 await 将死锁。
    inner: Arc<TokioMutex<UdpSessionInner>>,
    /// 本连接全部 session 共享的接收队列字节预算（GH #218，读数见
    /// [`UdpSessionManager::queue_budget`]）。
    budget: Arc<UdpQueueBudget>,
    /// §3.5.6 ①类托管口（bd fsdbw）：UDP idle 清理循环归本账本（寿命 =
    /// manager）。**无 close 面**（ADR-0004 §2.2 Q1）：`close_all` 置 `inner.closed`
    /// 后循环在下一 tick 自终；最后一份强引用归零时 `FxScope` drop 连带 abort 在途
    /// （udf 语义）。
    scope: ComponentScope,
    /// 后台 recv 任务句柄（②豁免：数据面 datagram 接收泵）。
    #[allow(dead_code)] // 任务生命周期随 manager
    run_handle: parking_lot::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

struct UdpSessionInner {
    sessions: std::collections::HashMap<u32, Arc<InterConn>>,
    next_id: u32,
    closed: bool,
    /// `start()` 已完成标记（GH #227）：start 幂等且取消安全——只有锁内一次
    /// 同步翻转，之后（无 await 点）才 spawn 泵与清理循环。
    started: bool,
    /// 接收 datagram 后，对新 session id 调用（注入到 dispatcher）。
    on_new_session: Option<Arc<dyn Fn(Arc<InterConn>) + Send + Sync>>,
    udp_idle_timeout: Duration,
    /// QUIC conn 引用（server feed 路径建 session 时注入 write_fn，回包链用）。
    conn: Option<Arc<dyn QuicConn>>,
    /// 本连接全部 session 共享的队列字节预算（GH #218）。
    budget: Arc<UdpQueueBudget>,
    /// 超上限丢弃的新 session id 计数（bd n6jqu F4：可见的丢包账）。
    dropped_over_cap: u64,
}

/// 单连接 UDP 会话数上限（bd n6jqu F4，对齐 `MAX_UDP_SESSIONS=4096` 口径）。
///
/// 原实现只靠 idle 超时回收、无条数上限：对端拿随机 4 字节 id 就能按包建 session
/// （每 session 一个 InterConn + 队列 + 出口），单连接可按住无界内存。
pub const MAX_UDP_SESSIONS: usize = 4096;

impl std::fmt::Debug for UdpSessionManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpSessionManager").finish_non_exhaustive()
    }
}

impl UdpSessionManager {
    /// 构造（对应 Go `&udpSessionManager{...}`）。
    pub fn new(
        udp_idle_timeout: Duration,
        on_new_session: Option<Arc<dyn Fn(Arc<InterConn>) + Send + Sync>>,
    ) -> Arc<Self> {
        let budget = Arc::new(UdpQueueBudget::new(UDP_QUEUE_AGGREGATE_BUDGET_BYTES));
        let inner = Arc::new(TokioMutex::new(UdpSessionInner {
            sessions: std::collections::HashMap::new(),
            next_id: 1,
            closed: false,
            started: false,
            on_new_session,
            udp_idle_timeout,
            conn: None,
            budget: Arc::clone(&budget),
            dropped_over_cap: 0,
        }));
        Arc::new(Self {
            inner,
            budget,
            scope: ComponentScope::new("xray_frame::transport::hysteria:udp-idle-clean"),
            run_handle: parking_lot::Mutex::new(None),
        })
    }

    /// 本连接的 UDP 队列字节预算读数（GH #218：当前 / 高水位 / 丢弃账）。
    #[must_use]
    pub fn queue_budget(&self) -> Arc<UdpQueueBudget> {
        Arc::clone(&self.budget)
    }

    /// 启动后台清理 + recv 任务（对应 Go `go udpSM.clean(); go udpSM.run()`）。
    ///
    /// GH #227：**幂等且取消安全**。锁获取是唯一 await 点；`started` 翻转与两个
    /// 任务 spawn 都在同一同步段内完成（锁释放后无 await，future 不可能在中间被
    /// 取消）。调用方可在首次 start 被取消后安全重试，重复调用是 no-op。
    pub async fn start(
        self: &Arc<Self>,
        conn: Arc<dyn QuicConn>,
        local: SocketAddr,
        remote: SocketAddr,
    ) {
        {
            let mut g = self.inner.lock().await;
            if g.started {
                return;
            }
            g.started = true;
            g.conn = Some(Arc::clone(&conn));
        }
        let clean_inner = Arc::clone(&self.inner);
        // §3.5.6 ①类托管（bd fsdbw）：清理循环缺席 ⇒ idle 会话不回收（缓增长）。
        // 拒发分流（预期停机 DEBUG / 容量限频 WARN / NoRuntime ERROR）与计数
        // 归持有件（R3/S7 共享件）——启动期本站闸未关，拒发只会是容量触顶，
        // 持有件限频 WARN 是唯一留痕（本站不重复落日志）。
        let _ = self.scope.spawn(async move {
            let mut ticker = tokio::time::interval(IDLE_CLEANUP_INTERVAL);
            // Go time.Ticker 丢 tick 不补发（Burst 是 tokio 默认）
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                let Some(expired) = Self::expired_sessions(&clean_inner).await else {
                    return;
                };
                for (id, sess) in expired {
                    // GH #219：快照与移除之间同 id 可能已被新 session 顶替
                    // （server 路径 id 由对端提供 ⇒ ABA），只移除身份相同的表项。
                    if let Some(s) = Self::remove_if_identical(&clean_inner, id, &sess).await {
                        let _ = s.close().await;
                    }
                }
            }
        });

        let run_inner = Arc::clone(&self.inner);
        let run_conn = Arc::clone(&conn);
        let run_local = local;
        let run_remote = remote;
        #[allow(
            clippy::disallowed_methods,
            reason = "②豁免（bd kwevg · §3.5.6）：数据面连接任务（QUIC datagram 接收泵）；数据面泵：寿命 = 该 QUIC 连接（datagram 接收泵随连接关闭自终），坑约束⑫ 数据面零改动红线，不迁托管口"
        )]
        let run_handle = tokio::spawn(async move {
            loop {
                let datagram = match run_conn.receive_datagram().await {
                    Ok(d) => d,
                    Err(e) => {
                        // 连接结束（任一方向 close / reset / idle 超时）：泵退出后下面兜底关
                        // 全部 session。留痕按原因分类：常规关闭（对端正常关闭 / 本端停机）
                        // 只做 DEBUG 事实陈述，其余 WARN + 原因——静默 break 之后 session 被
                        // 清空而无线索，而把每次正常断连都记成失败会把真失败淹掉。
                        match crate::quinn_adapter::classify_conn_close(&e) {
                            ConnEnd::Routine { variant, why } => crate::LOG.debug(format!(
                                "closed={variant} remote={run_remote} hysteria udp datagram pump ended（{why}）"
                            )),
                            ConnEnd::Abnormal => crate::LOG.warn(format!(
                                "error={e} remote={run_remote} hysteria udp datagram pump ended"
                            )),
                        }
                        break;
                    },
                };
                if datagram.len() < 4 {
                    continue;
                }
                let id = u32::from_be_bytes([datagram[0], datagram[1], datagram[2], datagram[3]]);
                run_inner.lock().await.feed(&run_inner, id, datagram, run_local, run_remote);
            }
            // bd w06sd(d)：锁内只 drain，逐个 close 在锁外做（原实现持锁跨 N 次 await）。
            let sessions: Vec<_> = {
                let mut g = run_inner.lock().await;
                g.closed = true;
                g.sessions.drain().map(|(_, v)| v).collect()
            };
            for s in sessions {
                let _ = s.close().await;
            }
        });
        *self.run_handle.lock() = Some(run_handle);
    }

    /// 空闲清理快照：返回已超 idle 超时的 `(id, session)`；`None` = manager 已关闭
    /// （清理循环据此退出）。
    ///
    /// 只读锁内做快照，close 留给 `remove_if_identical` 的调用方在锁外做。
    async fn expired_sessions(
        inner: &Arc<TokioMutex<UdpSessionInner>>,
    ) -> Option<Vec<(u32, Arc<InterConn>)>> {
        let g = inner.lock().await;
        if g.closed {
            return None;
        }
        #[allow(
            clippy::disallowed_methods,
            reason = "UDP idle 清理墙钟取时；Clock 端口注入待 bd 39hko"
        )]
        let now = Instant::now();
        Some(
            g.sessions
                .iter()
                .filter(|(_, s)| now.duration_since(s.last_active()) > g.udp_idle_timeout)
                .map(|(id, s)| (*id, Arc::clone(s)))
                .collect(),
        )
    }

    /// 给 session 安装 manager 会话表移除 hook。
    ///
    /// GH #239：等锁而非 try_lock 丢弃；GH #219：按身份（Weak→ptr_eq）仅移除自己，
    /// Weak 同时避免 manager↔session 引用环。
    fn install_removal_close_hook(sess: &Arc<InterConn>, inner: &Arc<TokioMutex<UdpSessionInner>>) {
        let weak_inner = Arc::downgrade(inner);
        let weak_sess = Arc::downgrade(sess);
        let id = sess.id();
        sess.set_close_hook(move || {
            let weak_inner = weak_inner.clone();
            let weak_sess = weak_sess.clone();
            async move {
                let (Some(inner), Some(sess)) = (weak_inner.upgrade(), weak_sess.upgrade()) else {
                    return;
                };
                let _ = UdpSessionManager::remove_if_identical(&inner, id, &sess).await;
            }
        });
    }

    /// 仅当表项仍是快照里的**同一个** session（同一 `Arc`）才移除。
    ///
    /// GH #219 ABA 防护：server 路径 session id 由对端提供，快照与移除之间旧 session
    /// 可能已被移除、同 id 的新 session 被插入——按 id 盲删会关掉活跃会话。
    async fn remove_if_identical(
        inner: &TokioMutex<UdpSessionInner>,
        id: u32,
        sess: &Arc<InterConn>,
    ) -> Option<Arc<InterConn>> {
        let mut g = inner.lock().await;
        if !g.sessions.get(&id).is_some_and(|cur| Arc::ptr_eq(cur, sess)) {
            return None;
        }
        g.sessions.remove(&id)
    }

    /// 创建一个新 UDP session（对应 Go `udpSessionManager.udp()`）。
    ///
    /// 仅 client 端使用（生成新 id）。server 端在 `feed` 路径自动创建。
    pub async fn create_session(
        self: &Arc<Self>,
        conn: Arc<dyn QuicConn>,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<Arc<InterConn>> {
        let mut g = self.inner.lock().await;
        if g.closed {
            return Err(crate::error::HysteriaError::ConnectionClosed);
        }
        let id = g.next_id;
        g.next_id = g.next_id.wrapping_add(1);
        let sess = Arc::new(InterConn::with_budget(
            local,
            remote,
            id,
            UDP_MESSAGE_CHAN_SIZE,
            Arc::clone(&self.budget),
        ));
        // 设置 write_fn 调 conn.send_datagram（Bytes 所有权 move 进 future，bd 免 to_vec）
        let conn_for_write = Arc::clone(&conn);
        sess.set_write_fn(move |payload: Bytes| {
            let conn = Arc::clone(&conn_for_write);
            Box::pin(async move { conn.send_datagram(payload).await })
        });
        Self::install_removal_close_hook(&sess, &self.inner);
        g.sessions.insert(id, Arc::clone(&sess));
        Ok(sess)
    }

    /// 关闭所有 session + 标记 closed（对应 Go `udpSessionManager.run()` 末尾）。
    ///
    /// bd w06sd(d)：原实现持会话表锁跨 N 次 `close().await` ⇒ 与 feed/create 串行化。
    /// 现在锁内只 drain（`closed` 置位 + 取出列表），逐个 close 在锁外做。
    pub async fn close_all(&self) {
        let sessions: Vec<_> = {
            let mut g = self.inner.lock().await;
            g.closed = true;
            g.sessions.drain().map(|(_, v)| v).collect()
        };
        for s in sessions {
            let _ = s.close().await;
        }
    }

    /// 当前活跃 session 数。
    pub async fn session_count(&self) -> usize {
        self.inner.lock().await.sessions.len()
    }

    /// 超会话上限被丢弃的新 session id 累计数（bd n6jqu F4：丢包账的可观测面）。
    pub async fn dropped_over_cap(&self) -> u64 {
        self.inner.lock().await.dropped_over_cap
    }
}

impl UdpSessionInner {
    fn feed(
        &mut self,
        inner: &Arc<TokioMutex<UdpSessionInner>>,
        id: u32,
        datagram: Bytes,
        local: SocketAddr,
        remote: SocketAddr,
    ) {
        // 已存在的 session：投递（slice(4..) 剥 session id 前缀，零拷贝）
        if let Some(sess) = self.sessions.get(&id) {
            sess.feed(datagram.slice(4..));
            return;
        }
        // 新 id（server 路径）：创建 InterConn 并 on_new_session。
        // write_fn/close_fn 对齐 client 的 create_session——回包经 conn.send_datagram 出去。
        //
        // bd n6jqu F4：会话表无条数上限（只有 idle 超时）⇒ 对端拿随机 id 按包建
        // session 即可按住无界内存。超限丢包并计数（有损语义，绝不静默扩表）。
        if self.sessions.len() >= MAX_UDP_SESSIONS {
            self.dropped_over_cap = self.dropped_over_cap.saturating_add(1);
            // 首次与 2 的幂次留痕（洪水下不刷屏），计数本身可观测。
            if self.dropped_over_cap.is_power_of_two() {
                crate::LOG.warn(format!(
                    "udp session table full (max {MAX_UDP_SESSIONS}): dropping new session id={id} (total dropped={})",
                    self.dropped_over_cap
                ));
            }
            return;
        }
        let on_new = self.on_new_session.clone();
        let sess = Arc::new(InterConn::with_budget(
            local,
            remote,
            id,
            UDP_MESSAGE_CHAN_SIZE,
            Arc::clone(&self.budget),
        ));
        if let Some(conn) = &self.conn {
            let conn_for_write = Arc::clone(conn);
            sess.set_write_fn(move |payload: Bytes| {
                let conn = Arc::clone(&conn_for_write);
                Box::pin(async move { conn.send_datagram(payload).await })
            });
        }
        UdpSessionManager::install_removal_close_hook(&sess, inner);
        sess.feed(datagram.slice(4..));
        self.sessions.insert(id, Arc::clone(&sess));
        if let Some(f) = on_new {
            f(sess);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 测试用 QuicConn：send_datagram 捕获到共享缓冲，receive_datagram 永久挂起。
    struct NoopConn {
        local: SocketAddr,
        remote: SocketAddr,
        sent: parking_lot::Mutex<Vec<Vec<u8>>>,
    }
    impl QuicConn for NoopConn {
        fn send_datagram(
            &self,
            data: Bytes,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send>>
        {
            self.sent.lock().push(data.to_vec());
            Box::pin(async { Ok(()) })
        }

        fn receive_datagram(
            &self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<Bytes>> + Send>>
        {
            Box::pin(async {
                std::future::pending::<()>().await;
                unreachable!()
            })
        }

        fn close_with_error(&self, _code: u64, _reason: &str) {}

        fn local_addr(&self) -> SocketAddr {
            self.local
        }

        fn remote_addr(&self) -> SocketAddr {
            self.remote
        }
    }

    #[test]
    fn encode_varint_one_byte() {
        assert_eq!(encode_varint(0x3F), vec![0x3F]);
    }

    #[test]
    fn encode_varint_frame_type_tcp_request() {
        // FrameTypeTCPRequest = 0x401 → 2 字节形式：0b01_000100_00000001 = 0x44 0x01
        let v = encode_varint(0x401);
        assert_eq!(v, vec![0x44, 0x01]);
    }

    #[test]
    fn encode_varint_two_byte_boundary() {
        assert_eq!(encode_varint(0x3FFF).len(), 2);
    }

    #[test]
    fn encode_varint_four_bytes() {
        assert_eq!(encode_varint(0x4000).len(), 4);
    }

    #[test]
    fn encode_varint_eight_bytes() {
        assert_eq!(encode_varint(0x4000_0000).len(), 8);
    }

    #[test]
    fn inter_stream_conn_constructs() {
        // 用 mock stream 验证构造
        #[derive(Debug)]
        struct MockStream {
            local: SocketAddr,
            remote: SocketAddr,
        }
        impl QuicStream for MockStream {
            fn read<'a>(
                &'a self,
                _buf: &'a mut [u8],
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = std::io::Result<usize>> + Send + 'a>,
            > {
                Box::pin(async { Ok(0) })
            }

            fn write<'a>(
                &'a self,
                buf: &'a [u8],
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = std::io::Result<usize>> + Send + 'a>,
            > {
                let len = buf.len();
                Box::pin(async move { Ok(len) })
            }

            fn poll_write(
                &self,
                _cx: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                std::task::Poll::Ready(Ok(buf.len()))
            }

            fn cancel_read(&self, _code: u64) {}

            fn close(
                &self,
            ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send>>
            {
                Box::pin(async { Ok(()) })
            }

            fn local_addr(&self) -> SocketAddr {
                self.local
            }

            fn remote_addr(&self) -> SocketAddr {
                self.remote
            }
        }
        let local: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let stream: Arc<dyn QuicStream> = Arc::new(MockStream { local, remote });
        let c = InterStreamConn::new(stream, local, remote, false);
        assert_eq!(c.local_addr(), local);
        assert_eq!(c.remote_addr(), remote);
    }

    #[tokio::test]
    async fn inter_conn_create_and_close() {
        let local: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let conn = InterConn::new(local, remote, 42, UDP_MESSAGE_CHAN_SIZE);
        assert_eq!(conn.id(), 42);
        assert!(!conn.is_closed());
        let _ = conn.close().await;
        assert!(conn.is_closed());
    }

    #[tokio::test]
    async fn inter_conn_read_returns_fed_data() {
        let local: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let conn = Arc::new(InterConn::new(local, remote, 1, UDP_MESSAGE_CHAN_SIZE));
        conn.feed(Bytes::from_static(&[1, 2, 3, 4]));
        let mut buf = [0u8; 16];
        let n = conn.read(&mut buf).await.unwrap();
        assert_eq!(n, 4);
        assert_eq!(&buf[..4], &[1, 2, 3, 4]);
    }

    #[tokio::test]
    async fn inter_conn_write_with_id_prefix_and_callback() {
        let local: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let conn = InterConn::new(local, remote, 100, UDP_MESSAGE_CHAN_SIZE);
        let captured: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let cap_clone = Arc::clone(&captured);
        conn.set_write_fn(move |payload: Bytes| {
            let cap = Arc::clone(&cap_clone);
            Box::pin(async move {
                cap.lock().extend_from_slice(&payload);
                Ok(())
            })
        });
        let n = conn.write(&[10, 20, 30]).await.unwrap();
        assert_eq!(n, 3);
        let got = captured.lock().clone();
        // 前 4 字节是 session id (100 big-endian)
        assert_eq!(&got[..4], &[0, 0, 0, 100]);
        assert_eq!(&got[4..], &[10, 20, 30]);
    }

    /// §3.5.6 ①类托管（bd fsdbw）：UDP idle 清理循环住 manager 账本、任务体不持
    /// owner 强引用；`close_all` 置 closed 后循环在下一 tick 自终（账本排空）。
    #[tokio::test(start_paused = true)]
    async fn idle_cleanup_loop_is_hosted_and_stops_on_close() {
        let local: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let conn: Arc<dyn QuicConn> =
            Arc::new(NoopConn { local, remote, sent: parking_lot::Mutex::new(Vec::new()) });
        let mgr = UdpSessionManager::new(Duration::from_secs(60), None);
        assert_eq!(mgr.scope.in_flight(), 0, "构造期无任务");

        mgr.start(conn, local, remote).await;
        assert_eq!(mgr.scope.in_flight(), 1, "清理循环入托管账本（recv 泵为②豁免不入账）");
        assert_eq!(mgr.scope.live_refs(), 1, "任务体不持 owner ⇒ 无自引用环");

        mgr.close_all().await;
        tokio::time::advance(IDLE_CLEANUP_INTERVAL).await;
        for _ in 0..32 {
            if mgr.scope.in_flight() == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(mgr.scope.in_flight(), 0, "closed 后清理循环自终，账本排空");
    }

    #[tokio::test]
    async fn udp_session_manager_create_assigns_incrementing_ids() {
        let local: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let conn: Arc<dyn QuicConn> =
            Arc::new(NoopConn { local, remote, sent: parking_lot::Mutex::new(Vec::new()) });
        let mgr = UdpSessionManager::new(Duration::from_secs(60), None);
        let s1 = mgr.create_session(Arc::clone(&conn), local, remote).await.unwrap();
        let s2 = mgr.create_session(Arc::clone(&conn), local, remote).await.unwrap();
        assert_eq!(s1.id(), 1);
        assert_eq!(s2.id(), 2);
        assert_eq!(mgr.session_count().await, 2);
    }

    /// GH #227：start() 幂等且取消安全——锁被占时取消首次 start 不留「已发布但未
    /// 启动」状态；重试能真正启动泵，重复 start 不再 spawn 第二个泵/清理循环。
    #[tokio::test]
    async fn udp_session_manager_start_is_cancellation_safe_and_idempotent() {
        let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let conn: Arc<dyn QuicConn> = Arc::new(RecvErrConn {
            local,
            remote,
            make_err: Arc::new(|| io::Error::other("stop pump")),
            calls: Arc::clone(&calls),
        });
        let mgr = UdpSessionManager::new(Duration::from_secs(60), None);

        // 占住 inner 锁 ⇒ 首个 start 挂在 lock().await 上；取消（drop future）不得
        // 留下任何「已启动」状态。
        let g = mgr.inner.lock().await;
        let mut first = Box::pin(mgr.start(Arc::clone(&conn), local, remote));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(
            std::future::Future::poll(first.as_mut(), &mut cx).is_pending(),
            "锁被占时 start 必须挂起"
        );
        drop(first);
        drop(g);

        // 重试启动：泵恰好运行一次。
        mgr.start(Arc::clone(&conn), local, remote).await;
        tokio::time::timeout(Duration::from_secs(1), async {
            while calls.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("重试 start 必须真正启动 datagram 泵");
        assert_eq!(mgr.scope.in_flight(), 1, "清理循环只 spawn 一次");

        // 重复 start：no-op（不 spawn 第二个泵）。
        mgr.start(Arc::clone(&conn), local, remote).await;
        tokio::task::yield_now().await;
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1, "重复 start 不得再起泵");
        assert_eq!(mgr.scope.in_flight(), 1, "重复 start 不得再起清理循环");
        mgr.close_all().await;
    }

    /// GH #239 公开 API 行为探针：start() 泵喂 datagram 建会话 + 并发多次 close，
    /// 会话最终从表移除（不依赖 idle 超时）。
    #[tokio::test]
    async fn public_api_concurrent_close_removes_session_eventually() {
        struct ScriptedConn {
            local: SocketAddr,
            remote: SocketAddr,
            rx: Arc<tokio::sync::Mutex<mpsc::UnboundedReceiver<Bytes>>>,
        }
        impl QuicConn for ScriptedConn {
            fn send_datagram(
                &self,
                _data: Bytes,
            ) -> Pin<Box<dyn Future<Output = std::io::Result<()>> + Send>> {
                Box::pin(async { Ok(()) })
            }

            fn receive_datagram(
                &self,
            ) -> Pin<Box<dyn Future<Output = std::io::Result<Bytes>> + Send>> {
                let rx = Arc::clone(&self.rx);
                Box::pin(async move {
                    match rx.lock().await.recv().await {
                        Some(d) => Ok(d),
                        None => std::future::pending::<std::io::Result<Bytes>>().await,
                    }
                })
            }

            fn close_with_error(&self, _code: u64, _reason: &str) {}

            fn local_addr(&self) -> SocketAddr {
                self.local
            }

            fn remote_addr(&self) -> SocketAddr {
                self.remote
            }
        }

        let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let (dg_tx, dg_rx) = mpsc::unbounded_channel::<Bytes>();
        let conn: Arc<dyn QuicConn> =
            Arc::new(ScriptedConn { local, remote, rx: Arc::new(tokio::sync::Mutex::new(dg_rx)) });
        let (sess_tx, mut sess_rx) = mpsc::unbounded_channel::<Arc<InterConn>>();
        let mgr = UdpSessionManager::new(
            Duration::from_secs(3600),
            Some(Arc::new(move |s| {
                let _ = sess_tx.send(s);
            })),
        );
        mgr.start(Arc::clone(&conn), local, remote).await;

        dg_tx.send(Bytes::from_static(&[0, 0, 0, 7, 0xAA])).unwrap();
        let sess = sess_rx.recv().await.expect("datagram pump 建会话");
        assert_eq!(mgr.session_count().await, 1);

        let mut closes = Vec::new();
        for _ in 0..4 {
            let s = Arc::clone(&sess);
            closes.push(tokio::spawn(async move { s.close().await }));
        }
        for c in closes {
            c.await.unwrap().unwrap();
        }

        let removed = tokio::time::timeout(Duration::from_secs(1), async {
            while mgr.session_count().await != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(removed.is_ok(), "并发 close 后会话最终必须出表（不等 idle 超时）");
        mgr.close_all().await;
    }

    /// GH #239：close 回调不得在 manager 锁竞争时静默放弃——持锁期间 close，
    /// 锁释放后条目必须被移除（不等 idle 超时）。
    #[tokio::test]
    async fn close_under_contended_manager_lock_removes_session_promptly() {
        let local: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let conn: Arc<dyn QuicConn> =
            Arc::new(NoopConn { local, remote, sent: parking_lot::Mutex::new(Vec::new()) });
        let mgr = UdpSessionManager::new(Duration::from_secs(3600), None);
        let sess = mgr.create_session(Arc::clone(&conn), local, remote).await.unwrap();
        assert_eq!(mgr.session_count().await, 1);

        // 确定性地占住 manager 锁，同时让 close 跑到回调处
        let g = mgr.inner.lock().await;
        let s = Arc::clone(&sess);
        let close = tokio::spawn(async move { s.close().await.unwrap() });
        tokio::task::yield_now().await;
        drop(g);

        tokio::time::timeout(Duration::from_secs(1), close).await.expect("close 不得挂起").unwrap();
        assert_eq!(mgr.session_count().await, 0, "锁释放后条目必须及时移除（不等 idle 超时）");
    }

    /// GH #239 / #219：陈旧 close 回调只移除自己（按身份校验），不得删掉同 id 新会话。
    #[tokio::test]
    async fn stale_close_callback_does_not_remove_replacement_session() {
        let local: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let conn: Arc<dyn QuicConn> =
            Arc::new(NoopConn { local, remote, sent: parking_lot::Mutex::new(Vec::new()) });
        let mgr = UdpSessionManager::new(Duration::from_secs(3600), None);
        let old = mgr.create_session(Arc::clone(&conn), local, remote).await.unwrap();
        let id = old.id();

        // 旧会话已被移出表、同 id 新会话顶替（ABA）
        let replacement = Arc::new(InterConn::new(local, remote, id, UDP_MESSAGE_CHAN_SIZE));
        {
            let mut g = mgr.inner.lock().await;
            g.sessions.insert(id, Arc::clone(&replacement));
        }

        // 旧会话的延迟 close 回调此刻才跑：身份不匹配 ⇒ 不得移除替换会话
        old.close().await.unwrap();
        assert_eq!(mgr.session_count().await, 1);
        let live = mgr.inner.lock().await.sessions.get(&id).cloned().expect("新会话仍在表内");
        assert!(Arc::ptr_eq(&live, &replacement), "陈旧 close 回调不得移除替换会话");
    }

    /// GH #239：server 路径会话 close 后立即出表，同 id 可建全新会话。
    #[tokio::test]
    async fn server_session_close_removes_entry_and_allows_id_reuse() {
        let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel::<Arc<InterConn>>();
        let mgr = UdpSessionManager::new(
            Duration::from_secs(3600),
            Some(Arc::new(move |s| {
                let _ = tx.send(s);
            })),
        );
        {
            let mut g = mgr.inner.lock().await;
            g.feed(&mgr.inner, 7, Bytes::from_static(&[0, 0, 0, 7, 0xAA]), local, remote);
        }
        let first = rx.recv().await.unwrap();
        assert_eq!(mgr.session_count().await, 1);

        first.close().await.unwrap();
        assert_eq!(mgr.session_count().await, 0, "server 会话 close 后必须从表中移除");

        // 同 id 新会话可重新建立并正常收包
        {
            let mut g = mgr.inner.lock().await;
            g.feed(&mgr.inner, 7, Bytes::from_static(&[0, 0, 0, 7, 0xBB]), local, remote);
        }
        let second = rx.recv().await.unwrap();
        assert!(!Arc::ptr_eq(&first, &second), "同 id 关闭后应建全新会话");
        let mut buf = [0u8; 8];
        let n = second.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &[0xBB]);
    }

    /// GH #239：close 成功后会话上限名额立即归还。
    #[tokio::test]
    async fn close_returns_session_cap_slot_immediately() {
        let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let mgr = UdpSessionManager::new(Duration::from_secs(3600), None);
        let last_id = MAX_UDP_SESSIONS as u32 - 1;
        {
            let mut g = mgr.inner.lock().await;
            for id in 0..last_id {
                g.sessions.insert(id, Arc::new(InterConn::new(local, remote, id, 1)));
            }
            g.feed(&mgr.inner, last_id, Bytes::from_static(&[0, 0, 0, 0, 0x01]), local, remote);
        }
        assert_eq!(mgr.session_count().await, MAX_UDP_SESSIONS);
        let filled =
            mgr.inner.lock().await.sessions.get(&last_id).cloned().expect("上限占满的最后一条");
        {
            let mut g = mgr.inner.lock().await;
            g.feed(&mgr.inner, last_id + 1, Bytes::from_static(&[0, 0, 0, 0, 0x02]), local, remote);
        }
        assert_eq!(mgr.dropped_over_cap().await, 1, "满表时新 id 被丢弃");

        filled.close().await.unwrap();
        assert_eq!(mgr.session_count().await, MAX_UDP_SESSIONS - 1, "close 立即释放名额");

        {
            let mut g = mgr.inner.lock().await;
            g.feed(&mgr.inner, last_id + 1, Bytes::from_static(&[0, 0, 0, 0, 0x02]), local, remote);
        }
        assert_eq!(mgr.session_count().await, MAX_UDP_SESSIONS, "名额归还后新会话可建立");
        assert_eq!(mgr.dropped_over_cap().await, 1, "成功建立不计丢包");
    }

    /// GH #239：close 与 idle 清理并发竞争时表最终为空（恰有一次真正移除）。
    #[tokio::test]
    async fn close_and_idle_cleanup_race_ends_empty() {
        let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let mgr = UdpSessionManager::new(Duration::from_secs(3600), None);
        {
            let mut g = mgr.inner.lock().await;
            g.feed(&mgr.inner, 7, Bytes::from_static(&[0, 0, 0, 7, 0xA1]), local, remote);
        }
        let sess = mgr.inner.lock().await.sessions.get(&7).cloned().expect("id 7 在表内");

        let (closed, _removed) = tokio::join!(
            sess.close(),
            UdpSessionManager::remove_if_identical(&mgr.inner, 7, &sess),
        );
        closed.unwrap();
        // 两条路径按身份移除同一表项：先到者移除，另一条无操作；最终表为空
        assert_eq!(mgr.session_count().await, 0);

        // 旧会话已关闭；同 id 新会话不受影响
        {
            let mut g = mgr.inner.lock().await;
            g.feed(&mgr.inner, 7, Bytes::from_static(&[0, 0, 0, 7, 0xB2]), local, remote);
        }
        let live = mgr.inner.lock().await.sessions.get(&7).cloned().expect("新会话在表内");
        assert!(!Arc::ptr_eq(&live, &sess));
        let mut buf = [0u8; 8];
        let n = live.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &[0xB2]);
    }

    #[tokio::test]
    async fn server_feed_path_creates_session_with_write_fn() {
        // server 路径：未知 id 的 datagram → 自动建 session + on_new_session 回调，
        // 回包 write 注入 4B session id 信封后经 conn.send_datagram 出去。
        let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let noop = Arc::new(NoopConn { local, remote, sent: parking_lot::Mutex::new(Vec::new()) });
        let conn: Arc<dyn QuicConn> = Arc::clone(&noop) as Arc<dyn QuicConn>;
        let (tx, mut rx) = mpsc::unbounded_channel::<Arc<InterConn>>();
        let mgr = UdpSessionManager::new(
            Duration::from_secs(60),
            Some(Arc::new(move |s| {
                let _ = tx.send(s);
            })),
        );
        mgr.start(Arc::clone(&conn), local, remote).await;

        // 模拟 client 上行 datagram：[id=7 BE][body...]
        {
            let mut g = mgr.inner.lock().await;
            g.feed(&mgr.inner, 7, Bytes::from_static(&[0, 0, 0, 7, 0xAA, 0xBB]), local, remote);
        }
        let sess = rx.recv().await.expect("on_new_session fired");
        assert_eq!(sess.id(), 7);
        assert_eq!(mgr.session_count().await, 1);

        // session 读到的是剥除 4B 信封后的 body
        let mut buf = [0u8; 16];
        let n = sess.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &[0xAA, 0xBB]);

        // 回包：write 注入 4B 信封 → conn.send_datagram（write_fn 注入验证）
        sess.write(&[0x11]).await.unwrap();
        let out = noop.sent.lock();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], vec![0, 0, 0, 7, 0x11]);
    }

    /// 会话读缓冲上限 = 传输层 datagram 物理上限（GH #246）：满帧可读回全部；
    /// 调用方缓冲短于 datagram → typed `WriteZero`（不截断、不静默丢字节）。
    #[tokio::test]
    async fn udp_session_read_bounds_match_transport_datagram_limit() {
        let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let conn = Arc::new(InterConn::new(local, remote, 3, 8));

        // quinn 收包窗口允许的最大 body（feed 调用方已剥 4B session id 信封）
        let body = vec![0xABu8; crate::config::PEER_MAX_DATAGRAM_PAYLOAD - 4];
        conn.feed(Bytes::from(body.clone()));
        let mut buf = [0u8; crate::config::PEER_MAX_DATAGRAM_PAYLOAD];
        let n = conn.read(&mut buf).await.unwrap();
        assert_eq!(n, body.len(), "满帧必须完整读出");
        assert_eq!(&buf[..n], body.as_slice());

        // 短缓冲：typed 错误（不截断）
        conn.feed(Bytes::from_static(&[1, 2, 3]));
        let mut short = [0u8; 2];
        let err = conn.read(&mut short).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::WriteZero);
    }

    /// bd n6jqu F4：会话表满 ⇒ 新 id 丢包并计数，已有 session 不受影响。
    #[tokio::test]
    async fn feed_drops_new_ids_over_session_cap() {
        let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let mgr = UdpSessionManager::new(Duration::from_secs(60), None);
        // 直接填到上限：4096 次真实建 session 只为占位，不参与断言
        {
            let mut g = mgr.inner.lock().await;
            for id in 0..MAX_UDP_SESSIONS as u32 {
                g.sessions.insert(id, Arc::new(InterConn::new(local, remote, id, 1)));
            }
        }
        assert_eq!(mgr.session_count().await, MAX_UDP_SESSIONS);

        // 超限：新 id 不建 session，丢包计数递增（不得静默扩表）
        let over_id = MAX_UDP_SESSIONS as u32;
        {
            let mut g = mgr.inner.lock().await;
            for id in over_id..over_id + 2 {
                g.feed(&mgr.inner, id, Bytes::from_static(&[0, 0, 0, 0, 0xEE]), local, remote);
            }
        }
        assert_eq!(mgr.session_count().await, MAX_UDP_SESSIONS, "超限不得扩表");
        assert_eq!(mgr.dropped_over_cap().await, 2, "丢包必须计数");

        // 已有 session 不受影响：同 id 的后续包照常投递，且不计丢包
        let existing =
            { mgr.inner.lock().await.sessions.get(&7).cloned().expect("id 7 在表内") };
        {
            let mut g = mgr.inner.lock().await;
            g.feed(&mgr.inner, 7, Bytes::from_static(&[0, 0, 0, 7, 0xAA, 0xBB]), local, remote);
        }
        let mut buf = [0u8; 8];
        let n = existing.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &[0xAA, 0xBB]);
        assert_eq!(mgr.dropped_over_cap().await, 2, "命中已有 session 不计丢包");
    }

    #[test]
    fn inter_conn_touch_updates_last_active() {
        let local: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let conn = InterConn::new(local, remote, 1, 8);
        let before = conn.last_active();
        std::thread::sleep(Duration::from_millis(5));
        conn.touch();
        let after = conn.last_active();
        assert!(after > before);
    }

    /// 测试用 QuicStream：从缓冲顺序喂字节（read_exact_stream 数据源）。
    #[derive(Debug)]
    struct FeedStream {
        data: std::sync::Mutex<Vec<u8>>,
        local: SocketAddr,
        remote: SocketAddr,
    }
    impl QuicStream for FeedStream {
        fn read<'a>(
            &'a self,
            buf: &'a mut [u8],
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<usize>> + Send + 'a>>
        {
            Box::pin(async move {
                let mut data = self.data.lock().unwrap();
                let n = buf.len().min(data.len());
                buf[..n].copy_from_slice(&data[..n]);
                data.drain(..n);
                Ok(n)
            })
        }

        fn write<'a>(
            &'a self,
            buf: &'a [u8],
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<usize>> + Send + 'a>>
        {
            let len = buf.len();
            Box::pin(async move { Ok(len) })
        }

        fn poll_write(
            &self,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn cancel_read(&self, _code: u64) {}

        fn close(
            &self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send>>
        {
            Box::pin(async { Ok(()) })
        }

        fn local_addr(&self) -> SocketAddr {
            self.local
        }

        fn remote_addr(&self) -> SocketAddr {
            self.remote
        }
    }

    #[tokio::test]
    async fn tcp_response_stream_rejects_oversize_pad_len() {
        // bd p67v 收敛点：pad_len 声明值超 4096 必须在读 padding 前拒绝。
        let mut frame = vec![0u8]; // status=0
        frame.extend(encode_varint(0)); // msg_len=0
        frame.extend(encode_varint(4097)); // pad_len 超界
        let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let stream = FeedStream { data: std::sync::Mutex::new(frame), local, remote: local };
        let err = read_tcp_response_stream(&stream).await.unwrap_err();
        assert!(err.to_string().contains("pad_len 4097 > 4096"), "got {err}");
    }

    /// bd 2jxr8：干净 EOF 上的 varint 帧类型读必须报 UnexpectedEof（不得把空读
    /// 当成 varint 0 继续解析）。
    #[tokio::test]
    async fn read_varint_stream_eof_is_unexpected_eof() {
        let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let empty = FeedStream { data: std::sync::Mutex::new(Vec::new()), local, remote: local };
        let err = read_varint_stream(&empty).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
        // 多字节 varint 首字节到达后 EOF：同样必须报错，不得补 0 拼出错误值。
        let trunc = FeedStream { data: std::sync::Mutex::new(vec![0x44]), local, remote: local };
        let err = read_varint_stream(&trunc).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    /// T17：`poll_read` 复用常驻 scratch（原每次 `vec![0u8; remaining]`），
    /// 且数据/EOF 语义不变。
    #[tokio::test]
    async fn hysteria_conn_poll_read_reuses_scratch_and_keeps_eof() {
        use tokio::io::AsyncReadExt;

        let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let stream = FeedStream {
            data: std::sync::Mutex::new(b"hello world".to_vec()),
            local,
            remote: local,
        };
        let inner = Arc::new(InterStreamConn::new(Arc::new(stream), local, local, false));
        let mut conn = HysteriaConn::new(inner);

        let mut first = [0u8; 5];
        conn.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"hello");
        assert!(conn.read_state.lock().scratch.len() >= 5, "读缓冲必须留在槽里供复用（T17）");

        let mut rest = [0u8; 6];
        conn.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b" world");
        assert_eq!(conn.read_state.lock().scratch.len(), 6, "复用同一块缓冲（按最大请求增长）");

        let mut tail = [0u8; 4];
        assert_eq!(conn.read(&mut tail).await.unwrap(), 0, "数据耗尽 = EOF（不得回填残留字节）");
    }

    /// 测试用 QuicConn：`receive_datagram` 立即返工厂给出的终态错误（datagram 泵退出路径；
    /// `io::Error` 不是 `Clone`，故每次调用现造）。
    struct RecvErrConn {
        local: SocketAddr,
        remote: SocketAddr,
        make_err: Arc<dyn Fn() -> io::Error + Send + Sync>,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl QuicConn for RecvErrConn {
        fn send_datagram(
            &self,
            _data: Bytes,
        ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send>> {
            Box::pin(async { Ok(()) })
        }

        fn receive_datagram(&self) -> Pin<Box<dyn Future<Output = io::Result<Bytes>> + Send>> {
            let calls = Arc::clone(&self.calls);
            let make_err = Arc::clone(&self.make_err);
            Box::pin(async move {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Err(make_err())
            })
        }

        fn close_with_error(&self, _code: u64, _reason: &str) {}

        fn local_addr(&self) -> SocketAddr {
            self.local
        }

        fn remote_addr(&self) -> SocketAddr {
            self.remote
        }
    }

    /// 起一个 datagram 泵并等它退出（1s 预算），返回留痕行（含级别前缀）。
    async fn pump_exit_traces(make_err: Arc<dyn Fn() -> io::Error + Send + Sync>) -> Vec<String> {
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

        let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let (_guard, logs) = crate::test_log::capture();
        let calls = Arc::new(AtomicUsize::new(0));
        let conn: Arc<dyn QuicConn> =
            Arc::new(RecvErrConn { local, remote, make_err, calls: Arc::clone(&calls) });
        let mgr = UdpSessionManager::new(Duration::from_secs(60), None);
        mgr.start(conn, local, remote).await;

        let handle = mgr.run_handle.lock().take().expect("泵句柄");
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("连接结束后泵必须退出（1s 未退 = 挂死）")
            .expect("泵任务不得 panic");
        assert_eq!(calls.load(AtomicOrdering::SeqCst), 1, "终态错误不得重试（原 break 语义）");
        logs.lines()
    }

    /// 留痕行里属于 datagram 泵退出的那一条（每连接恰一条）。
    fn pump_exit_trace(lines: &[String]) -> String {
        let traces: Vec<&str> = lines
            .iter()
            .filter(|m| m.contains("datagram pump ended"))
            .map(String::as_str)
            .collect();
        assert_eq!(traces.len(), 1, "每连接恰一条，实际: {lines:?}");
        traces[0].to_string()
    }

    /// 异常结束必须 WARN 留痕含 `error=` 并退出（不重试/不自旋）：来源不明的 io 错误与
    /// typed 的 `reset by peer` 同待遇——修前 `Err(_) => break` 静默退出、日志为空。
    #[tokio::test]
    async fn datagram_pump_logs_error_and_exits() {
        type ErrFactory = Arc<dyn Fn() -> io::Error + Send + Sync>;
        for (make_err, needle) in [
            (
                Arc::new(|| io::Error::new(io::ErrorKind::ConnectionReset, "injected pump error"))
                    as ErrFactory,
                "injected pump error",
            ),
            // 与 `QuinnQuicConn::receive_datagram` 同形态：内层 typed 保留 quinn 连接错误。
            (Arc::new(|| io::Error::other(quinn::ConnectionError::Reset)) as ErrFactory, "error="),
        ] {
            let lines = pump_exit_traces(Arc::clone(&make_err)).await;
            let trace = pump_exit_trace(&lines);
            assert!(
                trace.starts_with("WARN")
                    && trace.contains("error=")
                    && trace.contains(needle)
                    && trace.contains("127.0.0.1:50000"),
                "异常结束必须 WARN 留痕（含错误原因与 remote），实际: {trace:?}"
            );
        }
    }

    /// 常规关闭不是失败：对端正常关闭（ApplicationClosed）/ 本端停机（LocallyClosed）只做
    /// DEBUG 事实陈述，不得带 `error=`、不得 WARN——否则繁忙服务端每次断连一条 WARN、
    /// 停机时每条在途连接再一条，把真失败淹掉。
    #[tokio::test]
    async fn datagram_pump_routine_close_is_debug_fact_not_warn() {
        for (err, variant) in [
            (
                quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
                    error_code: 0u32.into(),
                    reason: Bytes::new(),
                }),
                "ApplicationClosed",
            ),
            (quinn::ConnectionError::LocallyClosed, "LocallyClosed"),
        ] {
            let lines = pump_exit_traces(Arc::new(move || io::Error::other(err.clone()))).await;
            let trace = pump_exit_trace(&lines);
            assert!(
                trace.starts_with("DEBUG")
                    && trace.contains(&format!("closed={variant}"))
                    && trace.contains("127.0.0.1:50000"),
                "常规关闭必须 DEBUG 陈述变体与 remote，实际: {trace:?}"
            );
            assert!(!trace.contains("error="), "常规关闭不是失败，不得带 error=：{trace:?}");
        }
    }

    /// GH #218：跨 session 的队列字节预算——入队计入、出队/Drop 各释放一次，
    /// 超预算确定性丢弃并计数（停留字节永不超过上限）。
    #[tokio::test]
    async fn udp_queue_budget_bounds_aggregate_retained_bytes() {
        let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let budget = Arc::new(UdpQueueBudget::new(1000));
        let a = InterConn::with_budget(local, remote, 1, 8, Arc::clone(&budget));
        let b = InterConn::with_budget(local, remote, 2, 8, Arc::clone(&budget));

        a.feed(Bytes::from(vec![1u8; 600]));
        a.feed(Bytes::from(vec![2u8; 600])); // 600+600 > 1000 ⇒ 丢
        b.feed(Bytes::from(vec![3u8; 400])); // 恰好 1000
        b.feed(Bytes::from_static(&[4u8])); // 再 1 字节 ⇒ 丢

        let st = budget.stats();
        assert_eq!(st.queued_bytes, 1000, "聚合滞留字节不得超上限");
        assert_eq!(st.high_water_bytes, 1000);
        assert_eq!(st.dropped_packets, 2);
        assert_eq!(st.dropped_bytes, 601);

        // 出队释放
        let mut buf = [0u8; 1024];
        assert_eq!(a.read(&mut buf).await.unwrap(), 600);
        assert_eq!(budget.stats().queued_bytes, 400);

        // 短缓冲：typed 错误路径也归还记账（不泄漏预算）
        a.feed(Bytes::from_static(&[9, 9, 9]));
        assert_eq!(budget.stats().queued_bytes, 403);
        assert_eq!(a.read(&mut [0u8; 1]).await.unwrap_err().kind(), std::io::ErrorKind::WriteZero);
        assert_eq!(budget.stats().queued_bytes, 400);

        // Drop 释放队列剩余（b 里还有 400）——idle 回收 / close / 断连同路径
        drop(b);
        assert_eq!(budget.stats().queued_bytes, 0);
    }

    /// GH #218 公平策略（显式）：单 session 先撞自己的 channel 条数上限，
    /// 吃不掉整条连接的预算；其余 session 仍可入队。
    #[tokio::test]
    async fn noisy_session_cannot_consume_whole_queue_budget() {
        let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let budget = Arc::new(UdpQueueBudget::new(UDP_QUEUE_AGGREGATE_BUDGET_BYTES));
        let slots = 64usize;
        let noisy = InterConn::with_budget(local, remote, 1, slots, Arc::clone(&budget));
        let quiet = InterConn::with_budget(local, remote, 2, slots, Arc::clone(&budget));

        let frame = Bytes::from(vec![0xCDu8; crate::config::PEER_MAX_DATAGRAM_PAYLOAD]);
        for _ in 0..slots {
            noisy.feed(frame.clone());
        }
        let noisy_queued = slots * frame.len();
        assert_eq!(budget.stats().queued_bytes, noisy_queued);
        assert!(noisy_queued < budget.limit(), "单 session 结构性上限必须先于聚合预算生效");

        // channel 已满 ⇒ 后续包丢弃且不占预算
        noisy.feed(frame.clone());
        assert_eq!(budget.stats().queued_bytes, noisy_queued);

        // 预算余量仍可给安静 session
        quiet.feed(frame.clone());
        assert_eq!(budget.stats().queued_bytes, noisy_queued + frame.len());
    }

    /// GH #218 接线：manager 建的所有 session 共享同一份预算（读数可观测）。
    #[tokio::test]
    async fn manager_sessions_share_one_queue_budget() {
        let local: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let conn: Arc<dyn QuicConn> =
            Arc::new(NoopConn { local, remote, sent: parking_lot::Mutex::new(Vec::new()) });
        let mgr = UdpSessionManager::new(Duration::from_secs(60), None);
        let s1 = mgr.create_session(Arc::clone(&conn), local, remote).await.unwrap();
        let s2 = mgr.create_session(Arc::clone(&conn), local, remote).await.unwrap();

        s1.feed(Bytes::from_static(&[1, 2, 3]));
        s2.feed(Bytes::from_static(&[4, 5]));
        assert_eq!(mgr.queue_budget().stats().queued_bytes, 5);

        let mut buf = [0u8; 8];
        s1.read(&mut buf).await.unwrap();
        assert_eq!(mgr.queue_budget().stats().queued_bytes, 2, "出队经同一账本释放");
        assert_eq!(mgr.queue_budget().limit(), UDP_QUEUE_AGGREGATE_BUDGET_BYTES);
    }

    /// GH #219：idle 清理按**身份**移除，不是按快照里的过期 id 盲删——server 路径
    /// session id 由对端提供，快照与移除之间旧 session 可能已被同 id 新 session 顶替。
    #[tokio::test]
    async fn idle_cleanup_removes_by_identity_not_stale_id() {
        let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let mgr = UdpSessionManager::new(Duration::ZERO, None);
        {
            let mut g = mgr.inner.lock().await;
            g.feed(&mgr.inner, 7, Bytes::from_static(&[0, 0, 0, 7, 0xA1]), local, remote);
        }
        std::thread::sleep(Duration::from_millis(2));

        // 清理器快照过期会话后"暂停"（此处即暂停点：快照已出、移除未做）
        let expired = UdpSessionManager::expired_sessions(&mgr.inner).await.expect("未关闭");
        assert_eq!(expired.len(), 1, "过期会话应被快照");
        let (id, stale) = expired.into_iter().next().unwrap();
        assert_eq!(id, 7);

        // 暂停期间：旧 session 被移除，同 id 新 session 插入（ABA）
        mgr.inner.lock().await.sessions.remove(&id);
        {
            let mut g = mgr.inner.lock().await;
            g.feed(&mgr.inner, 7, Bytes::from_static(&[0, 0, 0, 7, 0xB2]), local, remote);
        }

        // 恢复清理：id 相同但身份不同 ⇒ 不得移除新会话
        assert!(
            UdpSessionManager::remove_if_identical(&mgr.inner, id, &stale).await.is_none(),
            "身份不匹配不得移除"
        );
        assert!(!stale.is_closed(), "快照到的旧会话不得在快照后被关闭");

        let live = mgr.inner.lock().await.sessions.get(&7).cloned().expect("新会话仍在表内");
        let mut buf = [0u8; 8];
        let n = live.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &[0xB2], "新会话必须仍可用");
    }

    /// GH #219 正常路径不回归：过期会话被移除并恰好 close 一次。
    #[tokio::test]
    async fn idle_cleanup_closes_expired_session_exactly_once() {
        let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let mgr = UdpSessionManager::new(Duration::ZERO, None);
        let sess = Arc::new(InterConn::new(local, remote, 9, 8));
        let closes = Arc::new(AtomicU64::new(0));
        sess.set_close_fn({
            let closes = Arc::clone(&closes);
            move || {
                closes.fetch_add(1, Ordering::SeqCst);
            }
        });
        mgr.inner.lock().await.sessions.insert(9, Arc::clone(&sess));
        std::thread::sleep(Duration::from_millis(2));

        let expired = UdpSessionManager::expired_sessions(&mgr.inner).await.expect("未关闭");
        assert_eq!(expired.len(), 1);
        let (id, snapshot) = expired.into_iter().next().unwrap();
        let removed = UdpSessionManager::remove_if_identical(&mgr.inner, id, &snapshot)
            .await
            .expect("同一身份应被移除");
        removed.close().await.unwrap();
        assert_eq!(mgr.session_count().await, 0);
        assert_eq!(closes.load(Ordering::SeqCst), 1, "close 恰好一次");

        // 再跑一次：表里已无该 id ⇒ 不得二次关闭
        assert!(UdpSessionManager::remove_if_identical(&mgr.inner, id, &snapshot).await.is_none());
        assert_eq!(closes.load(Ordering::SeqCst), 1, "close 恰好一次");
    }

    /// GH #226：活跃时间随**真正入队**的 datagram 刷新（消费端 stalled 也续命）；
    /// 入队失败的包不刷新（否则对端持续发送被丢弃的包即可阻止 idle 回收）。
    #[tokio::test]
    async fn feed_refreshes_activity_only_for_accepted_datagrams() {
        let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let conn = InterConn::new(local, remote, 1, 2); // 2 槽接收队列，消费端不读
        let created = conn.last_active();
        std::thread::sleep(Duration::from_millis(2));

        conn.feed(Bytes::from_static(&[1]));
        let first_accepted = conn.last_active();
        assert!(first_accepted > created, "入队的 datagram 必须刷新活跃时间");

        conn.feed(Bytes::from_static(&[2])); // 队列满（2 槽 2 包）
        assert_eq!(conn.dropped_queue_full(), 0, "入队成功不计丢包");
        let full_at = conn.last_active();

        std::thread::sleep(Duration::from_millis(2));
        conn.feed(Bytes::from_static(&[3])); // 队列满 ⇒ 丢
        assert_eq!(conn.dropped_queue_full(), 1, "队列满的丢包必须可观测");
        assert_eq!(conn.last_active(), full_at, "被丢弃的 datagram 不得刷新活跃时间");

        // 消费端读走后腾出槽位：新包重新计入活跃
        let mut buf = [0u8; 8];
        assert_eq!(conn.read(&mut buf).await.unwrap(), 1);
        conn.feed(Bytes::from_static(&[4]));
        assert_eq!(conn.dropped_queue_full(), 1, "腾出槽位后入队不再丢包");
        assert!(conn.last_active() > full_at, "读与新入队的包都刷新活跃");
    }
}
