//! WireGuard outbound → DialBridge 适配器。
//!
//! 把 [`WireguardOutboundHandler`] 接入 dispatcher 的 `DialBridge`。
//!
//! ## 桥接架构
//!
//! smoltcp TCP/UDP socket 不直接 impl `AsyncRead/AsyncWrite`，需要中继：
//!
//! ```text
//! [上层 Link] ←→ [WireguardConnection (duplex half)] ←→ [中继 task] ←→ [smoltcp TCP/UDP socket]
//! ```
//!
//! 中继 task 持有 duplex 另一端 + `Arc<AsyncMutex<WgNetStack>>` + socket handle，
//! 用 `tokio::select!` 同时等待 duplex 可读 + 下行事件 + 定时器兜底，驱动 smoltcp socket IO。
//! UDP 走 XUDP 帧约定（对应 Go `client.go` 的 `udpConnClient`——逐帧 UDP target）。
//!
//! 中继完全事件驱动：smoltcp per-socket waker 唤醒收发，协议定时器（RTO / TIME-WAIT 等）
//! 按 `PacketStack::poll_delay` 给出的截止时间等待，无固定周期轮询（bd ncb44 / fc9sa）。
//! TCP socket 关闭 Nagle 与延迟 ACK，对齐 Go gVisor netstack 缺省（避免 10ms ACK 延迟
//! 让 Nagle 扣住的尾部残段再等一拍）。

use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Duration,
};

use skeleton::clock::{Clock, SystemClock};
use smoltcp::socket::tcp;
use std_ext::cache::TtlCache;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Mutex as AsyncMutex, Notify, OnceCell},
};
use xray_app_dispatcher::default::DialFn;
use xray_app_dns::DnsService;
use xray_common::net::{address::Address, destination::Destination, network::Network};
use xray_frame::PluginContext;
use xray_transport::connection::Connection;
use xray_xudp::packet::{PacketWriter, ParsedFrame, classify_frame};

use crate::{config::DeviceConfig, netstack::WgNetStack, outbound::WireguardOutboundHandler};

/// duplex 缓冲大小。
const DUPLEX_BUF: usize = 64 * 1024;

/// 收尾排空时限：`close()` 后等残留数据/FIN 被对端确认的上限，超时即移除
/// （同 inbound.rs::FINISH_DRAIN_TIMEOUT，票 97ng/2npn6）。
const FINISH_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// 连接建立总时限（含握手期 RST 重试）。
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// 握手期被回 RST（socket 即时 Closed）的重试次数上限（bd zw1t8 B③）。
///
/// 典型诱因 = 服务端 per-tuple 监听上限在一个 accept 节拍内被打满、多出的 SYN 被回 RST，
/// 稍后重发即有归宿。超时不是重试对象（重发只会再超时）；重试共用同一总时限。
const CONNECT_REFUSED_RETRIES: u32 = 2;

/// 握手期 RST 后的重试间隔（给对端留出重整监听表的时间）。
const CONNECT_RETRY_DELAY: Duration = Duration::from_millis(50);

/// smoltcp per-socket 事件 → tokio 唤醒桥（bd jgan9 阶段二）。
///
/// smoltcp 在 `poll` 内于 socket 状态变化处调用已注册的 waker：下行数据入缓冲、
/// socket 关闭、对端 ACK 腾出 tx 空间。按 socket 各自注册 ⇒ 唤醒只落在对应连接上
/// （栈级广播会让每个入站包唤醒全部连接）。`Notify` 的 permit 语义消除「recv 返回 0
/// 之后、await 之前数据到达」的丢唤醒窗——注册与 recv/发送在同一段栈锁内完成，
/// 释放锁后才 await。
pub(crate) struct SocketWakes {
    /// 下行数据到达 / socket 关闭。
    pub(crate) rx: Arc<Notify>,
    /// tx 缓冲腾出空间 / socket 关闭。
    pub(crate) tx: Arc<Notify>,
    pub(crate) rx_waker: Waker,
    pub(crate) tx_waker: Waker,
}

/// 包 `Notify` 的 waker：smoltcp 在栈锁内同步调用，只做非阻塞通知。
struct NotifyWaker(Arc<Notify>);

impl std::task::Wake for NotifyWaker {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }
}

impl SocketWakes {
    pub(crate) fn new() -> Self {
        let (rx, rx_waker) = notify_waker();
        let (tx, tx_waker) = notify_waker();
        Self { rx, tx, rx_waker, tx_waker }
    }
}

/// 新建一对 `Notify` + 桥接它的 waker（accept loop 与中继共用）：把 waker 注册到 smoltcp
/// socket 上，socket 事件即 `notify_one()`，等这个 `Notify` 的任务被唤醒。`Notify` 的
/// permit 语义消除「事件先于 await」的丢唤醒窗。
pub(crate) fn notify_waker() -> (Arc<Notify>, Waker) {
    let notify = Arc::new(Notify::new());
    let waker = Waker::from(Arc::new(NotifyWaker(Arc::clone(&notify))));
    (notify, waker)
}
/// smoltcp 下一条协议定时器（RTO / TIME-WAIT 等）距现在的时间；`None` = 只需等事件。
/// 中继用它替代固定周期轮询：事件走 [`SocketWakes`]，定时器按 smoltcp 自己的
/// 截止时间驱动。
pub(crate) async fn next_poll_delay(netstack: &Arc<AsyncMutex<WgNetStack>>) -> Option<Duration> {
    let mut stack = netstack.lock().await;
    stack.poll_delay(smoltcp::time::Instant::now())
}

/// 等到 `next_poll_delay` 给出的截止时间；`None` = 永不超时（只等 select 里的事件分支）。
pub(crate) async fn wait_poll_delay(delay: Option<Duration>) {
    match delay {
        Some(delay) => tokio::time::sleep(delay).await,
        None => std::future::pending().await,
    }
}

/// WireGuard 连接——包装 tokio duplex 的一半。
///
/// 上层通过 `AsyncRead/AsyncWrite` 读写 duplex，中继 task 在另一端
/// 桥接 smoltcp TCP socket。
pub struct WireguardConnection {
    read: tokio::io::DuplexStream,
    write: tokio::io::DuplexStream,
}

impl WireguardConnection {
    fn new(read: tokio::io::DuplexStream, write: tokio::io::DuplexStream) -> Self {
        Self { read, write }
    }
}

impl AsyncRead for WireguardConnection {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().read).poll_read(cx, buf)
    }
}

impl AsyncWrite for WireguardConnection {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().write).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_shutdown(cx)
    }
}

impl Connection for WireguardConnection {
    fn remote_addr(&self) -> io::Result<Option<SocketAddr>> {
        Ok(None)
    }

    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        Ok(None)
    }
}

/// [`TcpRelay::recv_from_smoltcp`] 的三态结果（GH #142 半关闭语义）。
enum TcpRecv {
    /// socket 正常（可能搬了数据）。
    Alive,
    /// 对端 FIN 已收（CloseWait）：EOF 已向用户发出，socket 保留以继续接收用户数据。
    PeerFin,
    /// socket 已死（RST/全关）或用户侧写失败——立即收尾。
    Dead,
}

/// smoltcp TCP socket ↔ tokio duplex 中继 task。
///
/// 用 `tokio::select!` 同时等待 duplex 可读 + 下行事件 + 定时器兜底，驱动 smoltcp socket IO。
struct TcpRelay {
    /// duplex 远端——从 WireguardConnection 侧读取用户数据。
    from_client: tokio::io::DuplexStream,
    /// duplex 远端——向 WireguardConnection 侧写入 smoltcp 数据。
    to_client: tokio::io::DuplexStream,
    /// smoltcp 网栈。
    netstack: Arc<AsyncMutex<WgNetStack>>,
    /// smoltcp TCP socket handle。
    handle: smoltcp::iface::SocketHandle,
}

impl TcpRelay {
    /// 运行中继循环直到 socket 关闭或出错。
    ///
    /// GH #142 方向独立：对端 FIN 只关「对端→用户」方向（`to_client.shutdown()` 一次），
    /// socket 留 CloseWait 继续把用户上行写入发往对端；用户关闭写半只发本端 FIN
    /// （`close()`）并继续把对端响应搬给用户直到终态/排空超时；I/O 错立即 abort。
    async fn run(mut self) {
        let wake = SocketWakes::new();

        // 上/下行 scratch 缓冲在循环外复用（bd m6pkl-N6：曾每轮 `vec![0u8;8192]`，
        // tick 5ms ⇒ 空转期每连接 200 次/s 分配；内容每次被覆盖，无需清零）。
        // down_buf 提到 64KiB 与 smoltcp 接收窗等大：单拍排空整个接收缓冲（bd jgan9）。
        let mut user_buf = vec![0u8; 8192];
        let mut down_buf = vec![0u8; 64 * 1024];
        let mut upstream_eof = false;

        loop {
            // 先排空接收侧再等待（bd jgan9 阶段二）：排空的同时在栈锁内注册下行 waker，
            // 注册恒在等待之前——数据在锁释放后到达也会经 permit 唤醒。
            match self.recv_from_smoltcp(&mut down_buf, &wake, &mut upstream_eof).await {
                TcpRecv::Dead => {
                    self.abort_and_remove().await;
                    return;
                },
                TcpRecv::Alive | TcpRecv::PeerFin => {},
            }
            let delay = next_poll_delay(&self.netstack).await;

            tokio::select! {
                // 用户数据到达（从 WireguardConnection 写入 → from_client 可读）
                result = tokio::io::AsyncReadExt::read(&mut self.from_client, &mut user_buf) => {
                    match result {
                        Ok(0) => {
                            // 用户侧关闭写半（半关闭）：只发本端 FIN，反方向继续把对端
                            // 响应搬给用户直到对端 FIN/终态或排空超时（GH #142）。
                            self.close_send_half_and_drain(&mut down_buf, &wake, &mut upstream_eof)
                                .await;
                            return;
                        }
                        Ok(n) => {
                            // 发送等待中的排空发现连接已死或用户侧写失败，
                            // 立即 abort 收尾，不留在半死状态（bd be294）。
                            if self
                                .send_to_smoltcp(
                                    &user_buf[..n],
                                    &mut down_buf,
                                    &wake,
                                    &mut upstream_eof,
                                )
                                .await
                            {
                                let _ = tokio::io::AsyncWriteExt::shutdown(&mut self.to_client)
                                    .await;
                                self.abort_and_remove().await;
                                return;
                            }
                        }
                        Err(e) => {
                            crate::WG_LOG.warn(format!(
                                "wg tcp relay: uplink read failed, aborting error={e} handle={}",
                                self.handle
                            ));
                            let _ = tokio::io::AsyncWriteExt::shutdown(&mut self.to_client).await;
                            self.abort_and_remove().await;
                            return;
                        }
                    }
                }
                // 下行事件（bd jgan9 阶段二）：数据入缓冲 / socket 关闭即唤醒
                _ = wake.rx.notified() => {}
                // 对端 ACK 腾出 tx 空间 / 关闭态：唤醒重 poll（排空 / 收尾）
                _ = wake.tx.notified() => {}
                // 协议定时器（RTO / TIME-WAIT 等）按 smoltcp 给出的截止时间驱动
                _ = wait_poll_delay(delay) => {}
            }
        }
    }

    /// 发送用户数据到 smoltcp TCP socket。
    ///
    /// `send_slice` 只接受 tx 缓冲当前空闲空间（SOCKET_BUF_SIZE=64KB），必须循环
    /// 写完为止：缓冲满期间释放 netstack 锁等待——driver drain_tx 把数据
    /// 发上线路、worker ingest 对端 ACK 后空间才腾出；不释放会饿死唯一能推进
    /// 发送的 task。单次调用丢弃残余会让上行恰好在 64KB 处静默截断（票 gmhe）。
    ///
    /// `scratch`：等待发送空间期间排空接收侧用的缓冲（调用方循环外复用，bd navyq）。
    ///
    /// 返回 `true` = 排空期间发现连接已死或用户侧写失败（bd be294），
    /// 调用方按 abort 路径收尾。
    #[must_use = "关闭信号必须交给调用方收尾，忽略即连接留在半死状态（bd be294）"]
    async fn send_to_smoltcp(
        &mut self,
        mut data: &[u8],
        scratch: &mut [u8],
        wake: &SocketWakes,
        upstream_eof: &mut bool,
    ) -> bool {
        let mut stack = self.netstack.lock().await;
        while !data.is_empty() {
            stack.poll(smoltcp::time::Instant::now());
            let (written, active) = stack.with_tcp_socket(self.handle, |s| {
                // 先注册再试写（bd jgan9 阶段二）：缓冲仍满时，对端 ACK 腾出空间
                // （poll 内 wake）即唤醒下方等待，不必干等一拍。
                s.register_send_waker(&wake.tx_waker);
                let written = if s.may_send() { s.send_slice(data).unwrap_or(0) } else { 0 };
                (written, s.is_active())
            });
            data = &data[written..];
            if !data.is_empty() && !active {
                // 对端已复位/关闭：残余无处可去，交由 run 循环的关闭路径收尾
                return false;
            }
            if !data.is_empty() {
                drop(stack);
                // 等发送空间期间也必须收包：停收会让本端接收环堆满 ⇒ 向对端通告零窗口
                // ⇒ 对端中继同样停在发送等待，双向卡死（bd navyq）。排空发现连接已死
                // 或用户侧写失败即返回（bd be294）；对端 FIN（CloseWait）只关下行，
                // 上行仍可发送，继续等待空间。
                if matches!(
                    self.recv_from_smoltcp(scratch, wake, upstream_eof).await,
                    TcpRecv::Dead
                ) {
                    return true;
                }
                // ACK 腾出空间走事件分支；RTO 等协议定时器按 poll_delay 兜底
                let delay = next_poll_delay(&self.netstack).await;
                tokio::select! {
                    _ = wake.tx.notified() => {},
                    _ = wait_poll_delay(delay) => {},
                }
                stack = self.netstack.lock().await;
            }
        }
        stack.poll(smoltcp::time::Instant::now());
        false
    }

    /// 从 smoltcp TCP socket 接收数据，写入 duplex（对端→用户方向）。
    ///
    /// 循环 `recv_slice` 直到排空（bd jgan9）：一次把整窗（≤64KiB）交给 duplex，
    /// 不再一拍 8KiB——旧形态下纯下载被 `8KiB / 5ms 轮询` 钉死。每轮取数前
    /// `poll`：出队腾出的接收窗立即以窗口更新入 tx，driver 事件唤醒出线。
    ///
    /// 三态（GH #142）：`Closed/TimeWait/RST` ⇒ Dead；对端 FIN（CloseWait，缓冲
    /// 读尽）⇒ PeerFin，EOF 经 `to_client.shutdown()` 发一次给用户、socket 保留
    /// 继续接收用户上行；写失败 ⇒ Dead（立即 abort）。
    ///
    /// `scratch` 由调用方循环外复用（bd m6pkl-N6）；本函数只写 `scratch[..n]`，
    /// 零分配把数据交给 `write_all`。
    async fn recv_from_smoltcp(
        &mut self,
        scratch: &mut [u8],
        wake: &SocketWakes,
        upstream_eof: &mut bool,
    ) -> TcpRecv {
        let mut peer_fin = false;
        loop {
            let (recv_len, dead, is_peer_fin, remote) = {
                let mut stack = self.netstack.lock().await;
                stack.poll(smoltcp::time::Instant::now());
                let r = stack.with_tcp_socket(self.handle, |s| {
                    // 先注册再取数（bd jgan9 阶段二）：同一把栈锁内没有 poll，二者之间
                    // 不可能有数据入缓冲；锁释放后到达的数据经 rx_waker → Notify permit
                    // 唤醒下一次等待。tx waker 同批重注册，供主循环等 ACK 释放空间。
                    s.register_recv_waker(&wake.rx_waker);
                    s.register_send_waker(&wake.tx_waker);
                    let n = s.recv_slice(scratch).unwrap_or(0);
                    (
                        n,
                        !s.is_active(),
                        s.state() == smoltcp::socket::tcp::State::CloseWait,
                        s.remote_endpoint(),
                    )
                });
                stack.poll(smoltcp::time::Instant::now());
                r
            };

            if recv_len > 0 {
                // 数据已从 smoltcp recv 缓冲 dequeue，半途 partial write = 丢数据；
                // write_all 阻塞即背压（duplex 满 → smoltcp recv 窗口收窄 → 对端节流），
                // 对应 Go io.Copy 全量转发语义。写失败 = Link 消费端已关，连接无法再
                // 推进（bd be294：旧形态 `let _ =` 吞错且无日志，连接留在半死状态）。
                if let Err(e) =
                    tokio::io::AsyncWriteExt::write_all(&mut self.to_client, &scratch[..recv_len])
                        .await
                {
                    crate::WG_LOG.warn(format!(
                        "wg tcp relay: downlink write failed, closing connection error={e} remote={remote:?}"
                    ));
                    return TcpRecv::Dead;
                }
            }
            if is_peer_fin {
                peer_fin = true;
            }
            if dead {
                return TcpRecv::Dead;
            }
            if recv_len == 0 {
                break;
            }
        }
        if peer_fin && !*upstream_eof {
            *upstream_eof = true;
            let _ = tokio::io::AsyncWriteExt::shutdown(&mut self.to_client).await;
            crate::WG_LOG
                .debug(format!("wg tcp relay: peer FIN → EOF to user handle={:?}", self.handle));
            return TcpRecv::PeerFin;
        }
        TcpRecv::Alive
    }

    /// 用户关闭写半（半关闭）：发本端 FIN 后继续把对端响应搬给用户，直到 socket
    /// 到终态（对端 FIN 确认 / Closed）或排空超时再摘除（GH #142 / 票 2npn6）。
    ///
    /// 不 shutdown `to_client`：对端仍可能发送响应字节；对端 FIN 到达时由
    /// [`Self::recv_from_smoltcp`] 发 EOF。
    ///
    /// 排空超时（对端不确认，残留数据随摘除丢弃）必须留痕 warn（bd 2npn6 评审 F1）。
    async fn close_send_half_and_drain(
        &mut self,
        scratch: &mut [u8],
        wake: &SocketWakes,
        upstream_eof: &mut bool,
    ) {
        {
            let mut stack = self.netstack.lock().await;
            stack.with_tcp_socket(self.handle, |s| {
                s.close();
            });
        }
        let deadline = xray_frame::compat::clock().now_instant() + FINISH_DRAIN_TIMEOUT;
        loop {
            // 继续交付对端响应；Dead = 终态（Closed/TimeWait/RST）或用户侧写失败。
            match self.recv_from_smoltcp(scratch, wake, upstream_eof).await {
                TcpRecv::Dead => break,
                TcpRecv::Alive | TcpRecv::PeerFin => {},
            }
            if xray_frame::compat::clock().now_instant() >= deadline {
                // 排空超时：对端未确认（死链路，或对端只 ACK 我方 FIN 而自己不 FIN
                // ⇒ 停在 FinWait2）。此刻摘除 = 残留未 ACK 数据被丢弃 ⇒ 留痕。
                let remote = {
                    let mut stack = self.netstack.lock().await;
                    stack.with_tcp_socket(self.handle, |s| s.remote_endpoint())
                };
                crate::WG_LOG.warn(format!(
                    "wg tcp relay: close drain timeout, residual data may be dropped \
                     handle={} remote={remote:?} error=peer ack timeout",
                    self.handle
                ));
                break;
            }
            // 释放锁让位给 driver drain_tx；对端 ACK/FIN 走事件，协议定时器与排空
            // 截止时间取较早者。
            let remaining =
                deadline.saturating_duration_since(xray_frame::compat::clock().now_instant());
            let delay = next_poll_delay(&self.netstack).await;
            let wait = delay.map_or(remaining, |delay| delay.min(remaining));
            tokio::select! {
                _ = wake.tx.notified() => {},
                _ = wake.rx.notified() => {},
                _ = wait_poll_delay(Some(wait)) => {},
            }
        }
        let mut stack = self.netstack.lock().await;
        stack.remove_socket(self.handle);
    }

    /// 异常收尾（I/O 错或 socket 已死）：立即 abort + shutdown 用户读端 + 摘除。
    async fn abort_and_remove(&mut self) {
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut self.to_client).await;
        let mut stack = self.netstack.lock().await;
        stack.with_tcp_socket(self.handle, |s| s.abort());
        stack.poll(smoltcp::time::Instant::now());
        stack.remove_socket(self.handle);
    }
}

/// smoltcp UDP socket ↔ tokio duplex 中继 task（XUDP 帧约定）。
///
/// 对应 Go `client.go:225-244` 的 UDP 分支：`DialUDPAddrPort` + `udpConnClient`。
/// - 上行：duplex 字节流解 XUDP 帧 → 逐帧 UDP target `send_slice`
/// - 下行：smoltcp `recv_slice`（源地址）→ XUDP 帧（target=源地址）写回 duplex
struct UdpRelay {
    from_client: tokio::io::DuplexStream,
    to_client: tokio::io::DuplexStream,
    netstack: Arc<AsyncMutex<WgNetStack>>,
    handle: smoltcp::iface::SocketHandle,
    /// dial 目标（XUDP 帧缺 target 时的默认值；帧 target 优先，Go `b.UDP` 语义）。
    dest: Destination,
    /// 半帧累积缓冲（一次 read 可能不含完整 XUDP 帧）。
    acc: Vec<u8>,
}

impl UdpRelay {
    async fn run(mut self) {
        let wake = SocketWakes::new();

        // 上/下行 scratch 缓冲在循环外复用（bd m6pkl-N6，同 TcpRelay）。
        let mut user_buf = vec![0u8; 8192];
        let mut down_buf = vec![0u8; 65535];

        loop {
            if let Some(frame) =
                pump_udp_to_client(&self.netstack, self.handle, &self.dest, &mut down_buf, &wake)
                    .await
            {
                let _ = tokio::io::AsyncWriteExt::write_all(&mut self.to_client, &frame).await;
            }

            tokio::select! {
                result = tokio::io::AsyncReadExt::read(&mut self.from_client, &mut user_buf) => {
                    let ended = match result {
                        // link EOF / 读错误 / 流结束帧（End）：同一路径收尾
                        Ok(0) | Err(_) => true,
                        Ok(n) => {
                            pump_client_to_udp(
                                &self.netstack,
                                self.handle,
                                &user_buf[..n],
                                &self.dest,
                                &mut self.acc,
                            )
                            .await
                        }
                    };
                    if ended {
                        let mut stack = self.netstack.lock().await;
                        stack.remove_socket(self.handle);
                        return;
                    }
                }
                // 隧道内 UDP 回包到达即唤醒（pump 已在栈锁内注册 rx waker）
                _ = wake.rx.notified() => {}
            }
        }
    }
}

/// 上行泵：duplex 字节 → XUDP 帧 → smoltcp UDP socket 发送。
///
/// `acc` 跨调用保持未消费的半帧字节。坏帧丢弃已累积字节重同步。
/// 返回 `true` = 读到流结束帧（XUDP End）：上行 EOF 收尾，调用方按 link EOF 同路径处理。
pub(crate) async fn pump_client_to_udp(
    netstack: &Arc<AsyncMutex<WgNetStack>>,
    handle: smoltcp::iface::SocketHandle,
    bytes: &[u8],
    default_dest: &Destination,
    acc: &mut Vec<u8>,
) -> bool {
    if bytes.is_empty() {
        return false;
    }
    acc.extend_from_slice(bytes);

    // 消费游标（GH #202）：一次读可含多条合帧，逐帧 `drain` 会把未消费后缀反复
    // 前移 = O(n²)。游标只前进，函数返回前压缩一次。
    let mut off = 0;
    loop {
        let pkt = match classify_frame(&acc[off..]) {
            ParsedFrame::Frame(pkt) => pkt,
            // 流结束帧（XUDP End）：与 link EOF 同路径收尾，不得继续等更多字节
            ParsedFrame::Ended => return true,
            // 半帧：等更多字节
            ParsedFrame::NeedMore => break,
            // 坏帧：记日志后丢弃全部已累积字节重同步
            ParsedFrame::Invalid(e, _) => {
                crate::WG_LOG.warn(format!(
                    "wg outbound: invalid XUDP frame, dropping accumulated bytes: {e}"
                ));
                acc.clear();
                off = 0;
                break;
            },
        };
        // 载荷借用 acc：最后一次使用之后再清理已消费字节
        let dest = pkt.target.as_ref().unwrap_or(default_dest);
        match destination_to_endpoint(dest) {
            Some(endpoint) => {
                let mut stack = netstack.lock().await;
                stack.poll(smoltcp::time::Instant::now());
                stack.with_udp_socket(handle, |sock| {
                    // 发送失败（队列满/无路由）落 WARN：可观测丢弃（对齐 masque，bd i43c3）
                    if let Err(e) = sock.send_slice(pkt.data, endpoint) {
                        crate::WG_LOG.warn(format!(
                            "wg outbound: dropping XUDP frame (udp send failed: {e}) dest={dest}"
                        ));
                    }
                });
                stack.poll(smoltcp::time::Instant::now());
            },
            None => {
                // Go dispatchMessage 走 per-frame resolveFunc；此处域名 target
                // 无法进 smoltcp（仅 IP），静默丢改为可观测告警（bd 7v0k④）。
                crate::WG_LOG.warn(format!(
                    "wg outbound: dropping XUDP frame with domain target dest={dest}"
                ));
            },
        }
        off += pkt.consumed;
    }
    acc.drain(..off);
    false
}

/// 下行泵：smoltcp UDP socket 接收 → XUDP 帧字节。
///
/// 返回 `None` 表示无数据。帧 target = 回包源地址（Go `udpConnClient.ReadMultiBuffer`
/// 的 `b.UDP = addr` 语义）。
///
/// `scratch` 由调用方循环外复用（bd m6pkl-N6：曾每次调用 `vec![0u8;65535]`，
/// tick 5ms ⇒ 空转期每连接 200 次/s 分配）。
pub(crate) async fn pump_udp_to_client(
    netstack: &Arc<AsyncMutex<WgNetStack>>,
    handle: smoltcp::iface::SocketHandle,
    default_dest: &Destination,
    scratch: &mut [u8],
    wake: &SocketWakes,
) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let received = {
            let mut stack = netstack.lock().await;
            stack.poll(smoltcp::time::Instant::now());
            stack.with_udp_socket(handle, |sock| {
                // 先注册再取数（同 TCP 中继）：锁释放后到达的回包经 rx permit 唤醒泵。
                sock.register_recv_waker(&wake.rx_waker);
                match sock.recv_slice(scratch) {
                    Ok((n, meta)) => Some((n, meta.endpoint)),
                    Err(_) => None,
                }
            })
        };
        let Some((n, remote)) = received else { break };
        let target = endpoint_to_destination(&remote).unwrap_or_else(|| default_dest.clone());
        // ponytail: 每帧独立 writer（New 帧）——读端 New/Keep 均接受，语义等价。
        // 数据直接从 scratch 装帧，不再经中转 Vec（bd m6pkl-N6）。
        let mut writer = PacketWriter::new(Vec::new(), default_dest.clone(), [0u8; 8]);
        let _ = writer.write_packet_with_udp_target(&scratch[..n], &target);
        out.extend_from_slice(&writer.into_inner());
    }
    (!out.is_empty()).then_some(out)
}

/// 目标域名解析（本地 app DNS 路径，peer endpoint 用）。
///
/// Go efc9e6da 后 `resolveLocal`（client.go:373-377）：双栈 `LookupIP`，无 WG
/// `domainStrategy`（已删除）；接口地址族约束（`hasIPv4/6`）由查询与出口过滤共同施加。
pub(crate) async fn resolve_dest_domain(
    domain: &str,
    has_v4: bool,
    has_v6: bool,
    dns: &Arc<DnsService>,
) -> Result<std::net::IpAddr, String> {
    use rand::Rng;
    use xray_app_dns::config::IpOption;

    let prefer = IpOption { ipv4_enable: has_v4, ipv6_enable: has_v6, fake_enable: false };
    let result = dns.lookup_ip(domain, prefer).await;
    match result {
        Ok((ips, _)) if !ips.is_empty() => {
            let usable = filter_by_interface_family(ips, has_v4, has_v6);
            if usable.is_empty() {
                return Err(
                    "wireguard: no DNS candidate matches interface address families".to_string()
                );
            }
            #[allow(deprecated)] // 存量清零批次
            let idx = rand::thread_rng().gen_range(0..usable.len());
            Ok(usable[idx])
        },
        Ok(_) => Err("wireguard: empty DNS response".to_string()),
        Err(e) => Err(format!("wireguard: DNS lookup failed: {e}")),
    }
}

/// 按接口地址族过滤候选 IP（保持原有顺序）。
///
/// smoltcp 接口只配了 v4（或只配了 v6）地址时，选中另一族目标会让 connect
/// 进入无源地址的 SynSent——SYN 无响应直到 `wait_tcp_connected` 超时。
/// 上游 DNS（`xray-app-dns` serial/parallel_query 当前丢弃顶层 IpOption，
/// 返回混合族列表）无法依赖，故在此出口处强制约束。
#[must_use]
fn filter_by_interface_family(
    ips: Vec<std::net::IpAddr>,
    has_v4: bool,
    has_v6: bool,
) -> Vec<std::net::IpAddr> {
    ips.into_iter()
        .filter(|ip| match ip {
            std::net::IpAddr::V4(_) => has_v4,
            std::net::IpAddr::V6(_) => has_v6,
        })
        .collect()
}

/// Destination（仅 IP）→ smoltcp IpEndpoint。
fn destination_to_endpoint(dest: &Destination) -> Option<smoltcp::wire::IpEndpoint> {
    let addr = match dest.address() {
        Address::IPv4(v4) => smoltcp::wire::IpAddress::Ipv4(v4.octets().into()),
        Address::IPv6(v6) => smoltcp::wire::IpAddress::Ipv6(v6.octets().into()),
        Address::Domain(_) => return None,
    };
    Some(smoltcp::wire::IpEndpoint::new(addr, dest.port().value()))
}

/// smoltcp IpEndpoint → Destination（UDP）。
fn endpoint_to_destination(ep: &smoltcp::wire::IpEndpoint) -> Option<Destination> {
    let addr = match ep.addr {
        smoltcp::wire::IpAddress::Ipv4(v4) => Address::from_ipv4_bytes(v4.octets()),
        smoltcp::wire::IpAddress::Ipv6(v6) => Address::from_ipv6_bytes(v6.octets()),
    };
    Some(Destination::new(addr, xray_common::net::port::Port::new(ep.port), Network::UDP))
}

/// WireGuard 包头 reserved 字段——发送侧写入（Go `bind.go:184-186`）。
///
/// Cloudflare Warp 用这 3 字节区分客户端；`reserved` 长度非 3 时不动。
pub(crate) fn apply_reserved(pkt: &mut [u8], reserved: &[u8]) {
    if pkt.len() > 3 && reserved.len() == 3 {
        pkt[1..4].copy_from_slice(reserved);
    }
}

/// WireGuard 包头 reserved 字段——接收侧清零（Go `bind.go:145-149`）。
pub(crate) fn clear_reserved(pkt: &mut [u8]) {
    if pkt.len() > 3 {
        pkt[1] = 0;
        pkt[2] = 0;
        pkt[3] = 0;
    }
}

/// 构造 DialBridge 用的 DialFn 闭包（lazy init 模式）。
///
/// 闭包捕获 `DeviceConfig` + 可选 DNS 服务 + 可选 system dialer。首次 dial 时
/// 通过 `OnceCell` lazy init `WireguardOutboundHandler`（含 driver task + smoltcp
/// netstack）。
///
/// - `system_dialer`：`Some` 时 WG 自身 UDP 经此拨号出站（Go `client.go:94-143` processWireGuard 的
///   `internet.Dialer`——UDP 可经 socks 等出站链）； `None` 直连（Go 无 ProxySettings 时的 raw UDP）
/// - 域名目标：走隧道内 DNS（remoteDNS 服务器或默认四址；Go efc9e6da 后语义）
/// - UDP 目标：smoltcp UDP socket + XUDP 帧中继（Go `client.go:225-244`）
///
/// # Panics
/// 不会 panic；任何错误以 `Err(String)` 返回。
pub fn make_wireguard_dial_fn(
    config: DeviceConfig,
    dns: Option<Arc<DnsService>>,
    system_dialer: Option<DialFn>,
    ctx: Arc<PluginContext>,
) -> DialFn {
    let handler: Arc<OnceCell<WireguardOutboundHandler>> = Arc::new(OnceCell::new());
    let config_clone = config.clone();
    let dns_clone = dns.clone();
    // interface 地址族（Go parseEndpoints 的 hasIPv4/hasIPv6）——约束 DNS 解析族
    let (has_v4, has_v6) = endpoint_families(&config);
    // 域名解析 TTL 缓存（Go Handler.cache，c7e569b0；endpoint 与目标域名共享）。
    // 时间源契约（P1-12 同 dns cache_controller 先例）：TTL 判定与查询 deadline
    // 统一走 skeleton::clock——生产 SystemClock，测试注 MockClock 得确定性时间线。
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let dns_cache = Arc::new(TtlDnsCache::new(Arc::clone(&clock)));

    Arc::new(move |dest: &Destination| {
        let dest = dest.clone();
        let config = config_clone.clone();
        let dns = dns_clone.clone();
        let system_dialer = system_dialer.clone();
        let handler_cell = Arc::clone(&handler);
        let dns_cache = Arc::clone(&dns_cache);
        let clock = Arc::clone(&clock);
        let ctx = Arc::clone(&ctx);

        Box::pin(async move {
            // lazy init WireguardOutboundHandler（含 driver task）
            let handler = handler_cell
                .get_or_try_init(|| async {
                    WireguardOutboundHandler::new_with_dialer(
                        "wireguard",
                        &config,
                        dns.as_ref(),
                        system_dialer.as_ref().cloned(),
                        Some(Arc::clone(&dns_cache)),
                        Arc::clone(&ctx),
                    )
                    .await
                })
                .await
                .map_err(|e| format!("wireguard handler init: {e}"))?;

            let netstack = handler.netstack();

            // 域名目标 → 缓存（Go Handler.cache TTL 内随机取一）→ 未命中走隧道内
            // DNS（服务器列表来自 remoteDNS 或默认四址；"local" 已废弃，resolve_dns
            // 内警告回落）→ 写回缓存（Go efc9e6da 后 client.go 语义）。
            let dest = match dest.address() {
                Address::Domain(domain) => {
                    let ip = resolve_dest_ip_cached(
                        domain,
                        netstack,
                        has_v4,
                        has_v6,
                        &config,
                        &dns_cache,
                        clock.as_ref(),
                    )
                    .await?;
                    let addr = match ip {
                        std::net::IpAddr::V4(v4) => Address::IPv4(v4),
                        std::net::IpAddr::V6(v6) => Address::IPv6(v6),
                    };
                    Destination::new(addr, dest.port(), dest.network())
                },
                _ => dest,
            };

            match dest.network() {
                Network::TCP => {
                    let ip = match dest.address() {
                        Address::IPv4(v4) => smoltcp::wire::IpAddress::Ipv4(
                            #[allow(clippy::incompatible_msrv)]
                            // 工作区实际工具链新于 MSRV=1.85，该 API 受控使用
                            smoltcp::wire::Ipv4Address::from_octets(v4.octets()),
                        ),
                        Address::IPv6(v6) => smoltcp::wire::IpAddress::Ipv6(
                            #[allow(clippy::incompatible_msrv)]
                            // 工作区实际工具链新于 MSRV=1.85，该 API 受控使用
                            smoltcp::wire::Ipv6Address::from_octets(v6.octets()),
                        ),
                        Address::Domain(_) => unreachable!("resolved above"),
                    };
                    let port = dest.port().value();
                    let handle = connect_tcp(netstack, ip, port, clock.as_ref()).await?;

                    spawn_relay(&ctx, |from_client, to_client| {
                        UdpOrTcpRelay::Tcp(TcpRelay {
                            from_client,
                            to_client,
                            netstack: Arc::clone(netstack),
                            handle,
                        })
                    })
                    .await
                },
                Network::UDP => {
                    // Go client.go:226 DialUDPAddrPort —— smoltcp UDP socket（bind 0 随机端口）
                    let handle = {
                        let mut stack = netstack.lock().await;
                        let handle = stack.add_udp_socket();
                        stack.with_udp_socket(handle, |sock| {
                            bind_ephemeral(sock);
                        });
                        handle
                    };

                    spawn_relay(&ctx, |from_client, to_client| {
                        UdpOrTcpRelay::Udp(UdpRelay {
                            from_client,
                            to_client,
                            netstack: Arc::clone(netstack),
                            handle,
                            dest: dest.clone(),
                            acc: Vec::new(),
                        })
                    })
                    .await
                },
                Network::Unix => Err("wireguard outbound does not support Unix socket".to_string()),
            }
        })
    })
}

/// 目标域名解析（缓存包装）。Go efc9e6da 后语义：TTL 内命中随机取一；未命中走
/// 隧道内 DNS（服务器列表来自 remoteDNS 或默认四址）后写回。"local" 模式已删除
/// （resolve_dns 内警告回落 Default）。
async fn resolve_dest_ip_cached(
    domain: &str,
    netstack: &Arc<AsyncMutex<WgNetStack>>,
    has_v4: bool,
    has_v6: bool,
    config: &DeviceConfig,
    cache: &TtlDnsCache,
    clock: &dyn Clock,
) -> Result<std::net::IpAddr, String> {
    if let Some(ip) = cache.get(domain) {
        return Ok(ip);
    }
    let (ips, ttl) = match config.resolve_dns() {
        Ok(crate::config::DnsConfig::Default) => {
            resolve_domain_in_tunnel(netstack, domain, has_v4, has_v6, &TUNNEL_DNS_SERVERS, clock)
                .await?
        },
        Ok(crate::config::DnsConfig::Servers(servers)) => {
            resolve_domain_in_tunnel(netstack, domain, has_v4, has_v6, &servers, clock).await?
        },
        Err(e) => return Err(e.to_string()),
    };
    cache.put(domain, ips, ttl);
    cache.get(domain).ok_or_else(|| "wireguard outbound: dns cache write failed".to_string())
}

/// 中继类型（统一 spawn 模板用）。
enum UdpOrTcpRelay {
    Tcp(TcpRelay),
    Udp(UdpRelay),
}

impl UdpOrTcpRelay {
    async fn run(self) {
        match self {
            Self::Tcp(relay) => relay.run().await,
            Self::Udp(relay) => relay.run().await,
        }
    }
}

/// 创建 duplex pair 并 spawn 中继 task，返回 client 侧 Connection。
#[allow(deprecated)] // 存量清零批次：deprecated
async fn spawn_relay<F>(ctx: &PluginContext, make: F) -> Result<Box<dyn Connection>, String>
where
    F: FnOnce(tokio::io::DuplexStream, tokio::io::DuplexStream) -> UdpOrTcpRelay,
{
    // ponytail: 两个 duplex——tokio::io::duplex 单向（client→relay / relay→client 各一）
    let (client_to_relay, relay_from_client) = tokio::io::duplex(DUPLEX_BUF);
    let (relay_to_client, client_from_relay) = tokio::io::duplex(DUPLEX_BUF);
    let conn = WireguardConnection::new(client_from_relay, client_to_relay);
    let relay = make(relay_from_client, relay_to_client);
    // 拒发（闸关停机 / 容量触顶）typed 上抛：中继缺位 = 连接无数据面，禁 panic。
    ctx.spawn_conn(async move {
        relay.run().await;
    })
    .map_err(|err| format!("wireguard relay spawn rejected: {err}"))?;
    Ok(Box::new(conn))
}

/// smoltcp UDP socket 绑定临时端口（1024-65535 随机，冲突重试）。
///
/// smoltcp `bind(0)` 拒绝零端口（BindError::Unaddressable）；Go
/// `DialUDPAddrPort(netip.AddrPort{}, ...)` 的随机端口语义在此手动实现。
pub(crate) fn bind_ephemeral(sock: &mut smoltcp::socket::udp::Socket<'static>) {
    use rand::Rng;
    for _ in 0..16 {
        #[allow(deprecated)] // 存量清零批次
        let port: u16 = rand::thread_rng().gen_range(1024..65535);
        if sock.bind(port).is_ok() {
            return;
        }
    }
}

/// DeviceConfig.endpoint 的地址族（Go `parseEndpoints` 的 hasIPv4/hasIPv6）。
pub(crate) fn endpoint_families(config: &DeviceConfig) -> (bool, bool) {
    let mut has_v4 = false;
    let mut has_v6 = false;
    for s in &config.endpoint {
        // Go netstack.go:89-92 按地址本体 Is4/Is6 判族——掩码段不参与
        // （rsplit 取尾段会把 "fd00::1/128" 的 "128" 误判为 v4，bd thc9）。
        let addr = s.split('/').next().unwrap_or(s);
        match addr.parse::<std::net::IpAddr>() {
            Ok(ip) if ip.is_ipv4() => has_v4 = true,
            Ok(_) => has_v6 = true,
            Err(_) => {},
        }
    }
    (has_v4, has_v6)
}

/// Go client.go:88-97 CreateNetTUN 的默认 dnsServers（c7e569b0 后为 `remoteDNS`
/// 未配置时的默认值，client.go:113-115）——隧道内 DNS 查询目标（bd p06j）。
const TUNNEL_DNS_SERVERS: [std::net::IpAddr; 4] = [
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 0, 0, 1)),
    std::net::IpAddr::V6(std::net::Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
    std::net::IpAddr::V6(std::net::Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001)),
];

/// DNS 记录缺省 TTL（Go netstack.go `ttl := uint32(300)`，c7e569b0）。
pub(crate) const DEFAULT_DNS_TTL_SECS: u32 = 300;

/// 域名解析 TTL 缓存（Go `Handler.cache` + `resolveDomain`，client.go:53-56,
/// 388-446，c7e569b0）。键 = 域名，值 = 策略过滤后的 IP 列表。
///
/// §3.5.2 判定：TTL 缓存本体直接用 udf `std_ext::cache::TtlCache`（逐条
/// expire-after-write + 注入 `skeleton::clock` 单调面），无本地副本；本结构
/// 仅承载 wireguard 特有面——`parking_lot::Mutex` 包单线程件（并发纪律）+
/// 命中随机取一 IP（Go `dice.Roll`）+ ttl=0 立即过期的 Go 语义吸收。
pub(crate) struct TtlDnsCache {
    inner: parking_lot::Mutex<TtlCache<String, Vec<std::net::IpAddr>>>,
}

/// 容量上界。Go 侧 cache 无界（TODO cache cleanup loop，client.go 同债）；udf
/// TtlCache 构造签名强制上限必填，取实践不可触的宽松值兜底——挤出 = 下次
/// miss 重查，语义无害。
const DNS_CACHE_CAP: usize = 1024;

impl Default for TtlDnsCache {
    fn default() -> Self {
        Self::new(Arc::new(SystemClock))
    }
}

impl TtlDnsCache {
    /// 注入时间源构造（生产 [`SystemClock`]，测试 [`skeleton::clock::MockClock`]）。
    pub(crate) fn new(clock: Arc<dyn Clock>) -> Self {
        Self { inner: parking_lot::Mutex::new(TtlCache::new(clock, DNS_CACHE_CAP)) }
    }

    /// 命中未过期条目 → 随机取一 IP（Go `dice.Roll(len(entry.got))`）；过期条目
    /// 惰性回收并返回 None（Go client.go:399-406，TtlCache 触碰即回收）。
    pub(crate) fn get(&self, host: &str) -> Option<std::net::IpAddr> {
        use rand::Rng;
        let mut inner = self.inner.lock();
        // udf TtlCache 查询面是精确 `&K`（同 fakedns 头注差异口径）——键物化。
        let ips = inner.get(&host.to_string())?;
        #[allow(deprecated)] // 存量清零批次
        let idx = rand::thread_rng().gen_range(0..ips.len());
        Some(ips[idx])
    }

    /// 写回缓存（`ttl_secs` 秒有效）；空列表不缓存（Go 只在 len(got)>0 后写）。
    pub(crate) fn put(&self, host: &str, ips: Vec<std::net::IpAddr>, ttl_secs: u32) {
        if ips.is_empty() {
            return;
        }
        let ttl = Duration::from_secs(u64::from(ttl_secs));
        let mut inner = self.inner.lock();
        if ttl.is_zero() {
            // udf TtlCache 对 ttl==0 fail-closed panic（恒过期条目=调用方 bug）；
            // Go 语义 ttl=0 = 写入即时过期条目（既有测试钉住），等价实现为
            // 摘除旧条目——后续 get 恒 None，可观察行为一致。
            let _ = inner.remove(&host.to_string());
            return;
        }
        inner.insert(host.to_string(), ips, ttl);
    }
}

/// 隧道内 DNS 单 server 查询超时。
const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(3);

/// 隧道内域名解析（Go client.go:351-360 `resolveRemote` → `tnet.LookupHost`）。
/// 接口地址族约束查询类型（v4-only 栈只发 A）；双栈 A/AAAA 各查合并后按族过滤。
/// 返回（可用 IP 列表，记录最小 TTL 秒）——c7e569b0 的 TTL 遵循。
/// 取舍：不走本地 DnsService（Go resolveRemote 同样绕过 app/dns）、TC 截断
/// 响应不重试 TCP（公共 DNS A/AAAA 答案极少超 1400 MTU）。
pub(crate) async fn resolve_domain_in_tunnel(
    netstack: &Arc<AsyncMutex<WgNetStack>>,
    domain: &str,
    has_v4: bool,
    has_v6: bool,
    servers: &[std::net::IpAddr],
    clock: &dyn Clock,
) -> Result<(Vec<std::net::IpAddr>, u32), String> {
    use rand::Rng;
    if !has_v4 && !has_v6 {
        return Err("wireguard outbound: interface has no address family for tunnel DNS".into());
    }
    let domain = domain.trim_end_matches('.');
    // 查询类型序列：v4-only→[A]；v6-only→[AAAA]；双栈→[A, AAAA]（族约束过滤兜底）
    let qtypes: Vec<bool> = match (has_v4, has_v6) {
        (true, false) => vec![true],
        (false, true) => vec![false],
        _ => vec![true, false],
    };
    let handle = {
        let mut stack = netstack.lock().await;
        let h = stack.add_udp_socket();
        stack.with_udp_socket(h, bind_ephemeral);
        h
    };

    let wake = SocketWakes::new();
    let mut last_err = String::from("wireguard tunnel dns: no query attempted");
    let mut found: Vec<std::net::IpAddr> = Vec::new();
    let mut best_ttl = DEFAULT_DNS_TTL_SECS;
    'qtypes: for want_a in qtypes {
        #[allow(deprecated)] // 存量清零批次
        let req_id: u16 = rand::thread_rng().random();
        let query = dns_build_query(domain, want_a, req_id)?;
        for server in servers.iter().filter(|ip| ip.is_ipv4() == want_a) {
            let target = smoltcp::wire::IpEndpoint::new(
                match server {
                    std::net::IpAddr::V4(v4) => smoltcp::wire::IpAddress::Ipv4(
                        #[allow(clippy::incompatible_msrv)]
                        // 工作区实际工具链新于 MSRV=1.85，该 API 受控使用
                        smoltcp::wire::Ipv4Address::from_octets(v4.octets()),
                    ),
                    std::net::IpAddr::V6(v6) => smoltcp::wire::IpAddress::Ipv6(
                        #[allow(clippy::incompatible_msrv)]
                        // 工作区实际工具链新于 MSRV=1.85，该 API 受控使用
                        smoltcp::wire::Ipv6Address::from_octets(v6.octets()),
                    ),
                },
                53,
            );
            {
                let mut stack = netstack.lock().await;
                stack.poll(smoltcp::time::Instant::now());
                stack.with_udp_socket(handle, |sock| {
                    let _ = sock.send_slice(&query, target);
                });
                stack.poll(smoltcp::time::Instant::now());
            }
            let deadline = clock.now_instant() + DNS_QUERY_TIMEOUT;
            loop {
                let received = {
                    let mut stack = netstack.lock().await;
                    stack.poll(smoltcp::time::Instant::now());
                    let mut buf = vec![0u8; 4096];
                    stack.with_udp_socket(handle, |sock| {
                        // 先注册再取数：锁释放后到达的响应经 rx waker 唤醒等待。
                        sock.register_recv_waker(&wake.rx_waker);
                        sock.recv_slice(&mut buf)
                            .ok()
                            .map(|(n, meta)| (buf[..n].to_vec(), meta.endpoint))
                    })
                };
                if let Some((data, _from)) = received {
                    match dns_parse_ips(&data, req_id) {
                        Ok((ips, ttl)) if !ips.is_empty() => {
                            found = ips;
                            best_ttl = ttl;
                            break 'qtypes;
                        },
                        Ok(_) => {}, // rcode 错误 / 截断空答——换下一 server
                        Err(e) => last_err = e,
                    }
                }
                let remaining = deadline.saturating_duration_since(clock.now_instant());
                if remaining.is_zero() {
                    last_err = format!("wireguard tunnel dns: timeout querying {server}");
                    break;
                }
                // 响应到达走事件唤醒；查询截止时间取剩余时长（无固定轮询）。
                tokio::select! {
                    _ = wake.rx.notified() => {},
                    _ = tokio::time::sleep(remaining) => {},
                }
            }
        }
    }

    {
        let mut stack = netstack.lock().await;
        stack.remove_socket(handle);
    }
    let usable = filter_by_interface_family(found, has_v4, has_v6);
    if usable.is_empty() {
        return Err(last_err);
    }
    Ok((usable, best_ttl))
}

/// 构造 DNS 查询（RFC 1035）：单 question，`want_a` 选 A / AAAA，RD=1。
fn dns_build_query(name: &str, want_a: bool, req_id: u16) -> Result<Vec<u8>, String> {
    if name.is_empty() || name.len() > 253 {
        return Err(format!("wireguard tunnel dns: invalid name length: {name}"));
    }
    let mut buf = Vec::with_capacity(17 + name.len());
    buf.extend_from_slice(&req_id.to_be_bytes());
    buf.extend_from_slice(&[0x01, 0x00]); // flags: RD=1
    buf.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // QD=1 AN=NS=AR=0
    for label in name.split('.') {
        let len = label.len();
        if len == 0 || len > 63 {
            return Err(format!("wireguard tunnel dns: invalid label in {name}"));
        }
        buf.push(len as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(if want_a { &[0, 1] } else { &[0, 28] }); // QTYPE
    buf.extend_from_slice(&[0, 1]); // QCLASS=IN
    Ok(buf)
}

/// 解析 DNS 响应：提取全部 A/AAAA 记录 + 记录最小 TTL（Go netstack.go
/// LookupContextHost：`ttl := uint32(300)` 起步，逐记录 `min(ttl, h.TTL)`，
/// c7e569b0）。`req_id` 不匹配报错；rcode!=0 或无答案返回空（调用方换 server）。
fn dns_parse_ips(payload: &[u8], req_id: u16) -> Result<(Vec<std::net::IpAddr>, u32), String> {
    if payload.len() < 12 {
        return Err("wireguard tunnel dns: short response".into());
    }
    if u16::from_be_bytes([payload[0], payload[1]]) != req_id {
        return Err("wireguard tunnel dns: req id mismatch".into());
    }
    if payload[3] & 0x0F != 0 {
        return Ok((Vec::new(), DEFAULT_DNS_TTL_SECS)); // 非 NOERROR
    }
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
    let ancount = u16::from_be_bytes([payload[6], payload[7]]);
    let mut pos = 12;
    for _ in 0..qdcount {
        dns_skip_name(payload, &mut pos)?;
        pos += 4; // qtype + qclass
    }
    let mut ips = Vec::new();
    let mut ttl = DEFAULT_DNS_TTL_SECS;
    for _ in 0..ancount {
        dns_skip_name(payload, &mut pos)?;
        if pos + 10 > payload.len() {
            break;
        }
        let rtype = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let record_ttl = u32::from_be_bytes([
            payload[pos + 2],
            payload[pos + 3],
            payload[pos + 4],
            payload[pos + 5],
        ]);
        let rdlength = usize::from(u16::from_be_bytes([payload[pos + 8], payload[pos + 9]]));
        pos += 10;
        if pos + rdlength > payload.len() {
            break;
        }
        match (rtype, rdlength) {
            (1, 4) => {
                ips.push(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                    payload[pos],
                    payload[pos + 1],
                    payload[pos + 2],
                    payload[pos + 3],
                )));
                ttl = ttl.min(record_ttl);
            },
            (28, 16) => {
                let mut o = [0u8; 16];
                o.copy_from_slice(&payload[pos..pos + 16]);
                ips.push(std::net::IpAddr::V6(std::net::Ipv6Addr::from(o)));
                ttl = ttl.min(record_ttl);
            },
            _ => {},
        }
        pos += rdlength;
    }
    Ok((ips, ttl))
}

/// 跳过 name 字段（标签序列或 `0xC0` 压缩指针，RFC 1035 §4.1.4）。
fn dns_skip_name(payload: &[u8], pos: &mut usize) -> Result<(), String> {
    loop {
        let Some(&len) = payload.get(*pos) else {
            return Err("wireguard tunnel dns: truncated name".into());
        };
        if len & 0xC0 == 0xC0 {
            *pos += 2;
            return Ok(());
        }
        if len == 0 {
            *pos += 1;
            return Ok(());
        }
        *pos += 1 + usize::from(len);
    }
}

/// 等待 smoltcp TCP socket 连接建立（轮询），到 `deadline` 为止。
///
/// 713x6：轮询截止走注入 Clock（P1-12 时间源契约——调用方 dial 闭包持
/// `clock: Arc<dyn Clock>`，生产 SystemClock / 测试 MockClock 可冻结时间线）。
///
/// 握手期 socket 即时 Closed / CloseWait（对端回了 RST）也返回 `false`，调用方据剩余
/// 时限决定是否重试。
async fn wait_tcp_connected(
    netstack: &Arc<AsyncMutex<WgNetStack>>,
    handle: smoltcp::iface::SocketHandle,
    deadline: std::time::Instant,
    clock: &dyn Clock,
) -> bool {
    let wake = SocketWakes::new();

    loop {
        // 截止时间已到先返回，不再 poll：避免超时后仍推进 SYN 重传（MockClock
        // 场景下虚拟时间已过期、真实 RTO 未到，poll 会多发一只 SYN）。
        if clock.now_instant() >= deadline {
            return false;
        }
        let (state, delay) = {
            let mut stack = netstack.lock().await;
            let now = smoltcp::time::Instant::now();
            stack.poll(now);
            let state = stack.with_tcp_socket(handle, |s| {
                // 先注册再查状态：锁释放后的握手状态变化经 waker/Notify permit 唤醒。
                s.register_recv_waker(&wake.rx_waker);
                s.register_send_waker(&wake.tx_waker);
                s.state()
            });
            (state, stack.poll_delay(now))
        };
        if state == tcp::State::Established {
            return true;
        }
        if state == tcp::State::Closed || state == tcp::State::CloseWait {
            return false;
        }

        let remaining = deadline.saturating_duration_since(clock.now_instant());
        if remaining.is_zero() {
            return false;
        }
        // SYN 重传等协议定时器按 poll_delay，总时限按剩余时间，取较早者。
        let wait = delay.map_or(remaining, |delay| delay.min(remaining));
        tokio::select! {
            _ = wake.rx.notified() => {},
            _ = wake.tx.notified() => {},
            _ = wait_poll_delay(Some(wait)) => {},
        }
    }
}

/// 经 smoltcp 栈发起 TCP 连接：握手期被回 RST 时有界重试（bd zw1t8 B③）。
///
/// # Errors
///
/// smoltcp 拒绝 connect；或总时限内未建连（超时，或 RST 重试用尽）。
async fn connect_tcp(
    netstack: &Arc<AsyncMutex<WgNetStack>>,
    ip: smoltcp::wire::IpAddress,
    port: u16,
    clock: &dyn Clock,
) -> Result<smoltcp::iface::SocketHandle, String> {
    let deadline = clock.now_instant() + CONNECT_TIMEOUT;
    for attempt in 0..=CONNECT_REFUSED_RETRIES {
        let handle = {
            let mut stack = netstack.lock().await;
            let handle = stack.add_tcp_socket();
            // Go gVisor netstack 缺省无 Nagle、无延迟 ACK：保留默认值会让非 MSS 对齐的
            // 尾部残段被 Nagle 扣住，再等一拍 10ms 延迟 ACK（旧形态 15ms 尾延迟）。
            stack.with_tcp_socket(handle, |s| {
                s.set_nagle_enabled(false);
                s.set_ack_delay(None);
            });
            stack.tcp_connect(handle, ip, port).map_err(|e| format!("smoltcp tcp_connect: {e}"))?;
            handle
        };

        if wait_tcp_connected(netstack, handle, deadline, clock).await {
            return Ok(handle);
        }
        netstack.lock().await.remove_socket(handle);

        // 超时不是重试对象（重发只会再超时）：重试必须整段落在总时限内。
        if attempt == CONNECT_REFUSED_RETRIES
            || clock.now_instant() + CONNECT_RETRY_DELAY >= deadline
        {
            break;
        }
        tokio::time::sleep(CONNECT_RETRY_DELAY).await;
    }
    Err("wireguard outbound: tcp connect timeout or failed".to_string())
}

#[cfg(test)]
mod tests {
    use parking_lot::Mutex as ParkMutex;
    use xray_xudp::packet::PacketReader;

    use super::*;

    /// 中继回归用例共用的防挂死兜底：到达即判红，不是对时序的断言。
    const HANG_GUARD: Duration = Duration::from_secs(5);

    /// TCP FIN 标志位（`test_packets` 只导出 SYN / ACK）。
    const TCP_FIN: u8 = 0x01;

    /// 捕获 WARN 及以上事件（thread-local default subscriber + RAII guard）。只断言
    /// 「留痕且带错误本体」，不断言输出格式；模式同 xray-core 测试（源自 xray-tls）。
    #[derive(Clone, Default)]
    struct WarnCapture(Arc<ParkMutex<Vec<String>>>);

    impl tracing::Subscriber for WarnCapture {
        fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
            meta.level() <= &tracing::Level::WARN
        }

        fn new_span(&self, _attrs: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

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

    #[test]
    fn wireguard_connection_satisfies_traits() {
        fn assert_async_read<T: AsyncRead>() {}
        fn assert_async_write<T: AsyncWrite>() {}
        fn assert_connection<T: Connection>() {}

        assert_async_read::<WireguardConnection>();
        assert_async_write::<WireguardConnection>();
        assert_connection::<WireguardConnection>();
    }

    #[tokio::test]
    async fn duplex_bridge_basic_io() {
        // 验证 duplex pair 基本读写
        let (client_to_relay, mut relay_from_client) = tokio::io::duplex(DUPLEX_BUF);
        let (mut relay_to_client, client_from_relay) = tokio::io::duplex(DUPLEX_BUF);

        let mut conn = WireguardConnection::new(client_from_relay, client_to_relay);

        // 写入到 conn（通过 write half）
        let write_data = b"hello wireguard";
        tokio::io::AsyncWriteExt::write(&mut conn.write, write_data).await.expect("write to conn");

        // 从 relay 侧读取
        let mut buf = vec![0u8; 64];
        let n = tokio::io::AsyncReadExt::read(&mut relay_from_client, &mut buf)
            .await
            .expect("read from relay");
        assert_eq!(&buf[..n], write_data);

        // 从 relay 侧写入
        let reply = b"reply from tunnel";
        tokio::io::AsyncWriteExt::write(&mut relay_to_client, reply)
            .await
            .expect("write from relay");

        // 从 conn 侧读取
        let mut rbuf = vec![0u8; 64];
        let rn =
            tokio::io::AsyncReadExt::read(&mut conn.read, &mut rbuf).await.expect("read from conn");
        assert_eq!(&rbuf[..rn], reply);
    }

    #[test]
    fn endpoint_families_parse_addr_body_for_family() {
        // bd thc9：按地址本体判族（Go netstack.go:89-92）——rsplit 尾段
        // 启发式曾把 "fd00::1/128" 的掩码 "128" 误判为 v4。
        let cfg = DeviceConfig { endpoint: vec!["fd00::1/128".into()], ..Default::default() };
        let (has_v4, has_v6) = endpoint_families(&cfg);
        assert!(!has_v4, "fd00::1/128 是 v6");
        assert!(has_v6);

        // Go conf 缺省 bogon 双栈形态
        let cfg = DeviceConfig {
            endpoint: vec!["10.0.0.1".into(), "fd59:7153:2388:b5fd::1".into()],
            ..Default::default()
        };
        let (has_v4, has_v6) = endpoint_families(&cfg);
        assert!(has_v4);
        assert!(has_v6);
    }

    /// bd navyq 回归：发送环满、`send_to_smoltcp` 原地等空间期间，中继必须继续排空接收侧
    /// （同 `inbound.rs::WgTcpRelay` 回归，客户端侧）。
    ///
    /// 假服务端 = 手工注入的 IP/TCP 包，永不 ACK：握手 → 送一段下行数据 → 本端 tx 缓冲被
    /// 64KB 未确认数据占满（空间永不腾出）。此刻启动中继并灌上行数据，中继必进入发送
    /// 等待。修前等待分支只按固定周期睡眠，唯一收包点 `recv_from_smoltcp` 走不到 ⇒
    /// 已到达的下行数据永不交付、接收环不再排空 ⇒ 向对端通告零窗口 ⇒ 对端中继同样卡
    /// 在发送等待（WG 数据面集成测试偶红的根因）。
    #[tokio::test]
    async fn relay_drains_rx_while_waiting_for_tx_space() {
        use smoltcp::{
            socket::tcp::State,
            time::Instant,
            wire::{IpAddress, IpCidr, Ipv4Address, Ipv4Packet, TcpPacket},
        };

        use crate::netstack::test_packets::{TCP_ACK, TCP_SYN, make_tcp_packet};

        /// IPv4 + TCP 定长头 + payload 的数据段（ACK 标志；RX 侧不校验校验和）。
        fn make_tcp_data_packet(
            src: ([u8; 4], u16),
            dst: ([u8; 4], u16),
            seq: u32,
            ack: u32,
            payload: &[u8],
        ) -> Vec<u8> {
            let mut pkt = make_tcp_packet(src, dst, TCP_ACK, seq, ack);
            let total_len = ((pkt.len() + payload.len()) as u16).to_be_bytes();
            pkt[2..4].copy_from_slice(&total_len);
            pkt.extend_from_slice(payload);
            pkt
        }

        let server = ([10, 0, 0, 1], 80);
        let local_cidr = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 2)), 32);
        let netstack: Arc<AsyncMutex<WgNetStack>> =
            Arc::new(AsyncMutex::new(WgNetStack::new(&[local_cidr], 1420)));
        let downlink: Vec<u8> = (0..1000).map(|i| (i % 251) as u8).collect();

        let handle = {
            let mut stack = netstack.lock().await;
            let handle = stack.add_tcp_socket();
            stack
                .tcp_connect(handle, IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 80)
                .expect("tcp connect");
            stack.poll(Instant::now());
            // SYN：取本端端口与 ISN
            let syn = stack.drain_tx().pop().expect("SYN");
            let ip = Ipv4Packet::new_checked(&syn).expect("ipv4");
            let tcp = TcpPacket::new_checked(ip.payload()).expect("tcp");
            let local = ([10, 0, 0, 2], tcp.src_port());
            let client_seq = tcp.seq_number().0 as u32;

            stack.ingest_rx(make_tcp_packet(
                server,
                local,
                TCP_SYN | TCP_ACK,
                5000,
                client_seq + 1,
            ));
            // seq = 服务端 ISN+1（首个数据字节），ack = 本端 ISN+1
            stack.ingest_rx(make_tcp_data_packet(server, local, 5001, client_seq + 1, &downlink));
            stack.poll(Instant::now());
            stack.with_tcp_socket(handle, |s| {
                assert_eq!(s.state(), State::Established);
                assert_eq!(s.recv_queue(), downlink.len(), "downlink bytes sit in rx buffer");
                // 灌满 tx 缓冲：对端永不 ACK ⇒ 空间永不腾出
                let chunk = [0u8; 8192];
                while s.send_slice(&chunk).expect("may_send") > 0 {}
                assert!(!s.can_send(), "tx buffer full");
            });
            let _ = stack.drain_tx();
            handle
        };

        let (mut client_to_relay, relay_from_client) = tokio::io::duplex(DUPLEX_BUF);
        let (relay_to_client, mut client_from_relay) = tokio::io::duplex(DUPLEX_BUF);
        let relay = xray_common::testing::spawn(
            "relay-drains-rx-while-waiting",
            TcpRelay {
                from_client: relay_from_client,
                to_client: relay_to_client,
                netstack: Arc::clone(&netstack),
                handle,
            }
            .run(),
        );
        // 上行数据 ⇒ send_to_smoltcp 写不进 ⇒ 中继进入发送等待
        tokio::io::AsyncWriteExt::write_all(&mut client_to_relay, &[0u8; 16 * 1024])
            .await
            .expect("write uplink");

        let mut got = vec![0u8; downlink.len()];
        let delivered = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::io::AsyncReadExt::read_exact(&mut client_from_relay, &mut got),
        )
        .await;
        relay.abort();
        delivered
            .expect("relay stuck in send-wait: received downlink bytes never delivered")
            .expect("read downlink");
        assert_eq!(got, downlink, "downlink bytes delivered verbatim");
    }

    /// bd ou1oe 回归：对端停在零窗口、且重开窗口的更新整簇丢失时，smoltcp 0.13
    /// 的原生零窗探测（`Timer::ZeroWindowProbe`）是带外恢复路径：
    /// - 首探 RTO（1 s）到点前不发任何段；到点只发 **1 字节**探测（不推进窗口外数据）；
    /// - 探测丢包后按指数退避（2 s）重探，不刷探测也不重发整段；
    /// - 对端以真实窗口 ACK 探测字节后，剩余数据立刻继续流动。
    #[test]
    fn zero_window_lost_updates_recover_by_probe_without_reflood() {
        use smoltcp::{
            socket::tcp::State,
            time::{Duration as SmolDuration, Instant},
            wire::{IpAddress, IpCidr, IpProtocol, Ipv4Address, Ipv4Packet, TcpPacket},
        };

        use crate::netstack::test_packets::TCP_SYN;

        fn tcp_segments(stack: &mut WgNetStack) -> Vec<(u32, Vec<u8>)> {
            stack
                .drain_tx()
                .iter()
                .filter_map(|p| {
                    let v4 = Ipv4Packet::new_checked(p).ok()?;
                    if v4.next_header() != IpProtocol::Tcp {
                        return None;
                    }
                    let tcp = TcpPacket::new_checked(v4.payload()).ok()?;
                    Some((tcp.seq_number().0 as u32, tcp.payload().to_vec()))
                })
                .collect()
        }

        let server = ([10, 0, 0, 1], 80);
        let local_cidr = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 2)), 32);
        let mut stack = WgNetStack::new(&[local_cidr], 1420);
        let handle = stack.add_tcp_socket();
        stack
            .tcp_connect(handle, IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 80)
            .expect("tcp connect");
        let base = Instant::now();
        stack.poll(base);
        let syn = stack.drain_tx().pop().expect("SYN");
        let v4 = Ipv4Packet::new_checked(&syn).expect("ipv4");
        let tcp = TcpPacket::new_checked(v4.payload()).expect("tcp");
        let local = ([10, 0, 0, 2], tcp.src_port());
        let our_isn = tcp.seq_number().0 as u32;

        const PEER_ISN: u32 = 9000;
        const PEER_WIN: u16 = 2048;
        stack.ingest_rx(make_tcp_packet_with_window(
            server,
            local,
            TCP_SYN | TCP_ACK,
            PEER_ISN,
            our_isn + 1,
            PEER_WIN,
        ));
        stack.poll(base);
        assert!(tcp_segments(&mut stack).iter().any(|(_, p)| p.is_empty()), "握手 ACK");
        stack.with_tcp_socket(handle, |s| assert_eq!(s.state(), State::Established));
        let first_data_seq = our_isn + 1;
        // 关 Nagle：本用例断言按窗口的精确发出量（Nagle 会扣住窗口尾部的零头段）。
        stack.with_tcp_socket(handle, |s| s.set_nagle_enabled(false));

        // 写入 4 KiB：首轮按对端 2 KiB 窗口发出两段，余下 2 KiB 留在 tx 缓冲。
        stack.with_tcp_socket(handle, |s| {
            assert_eq!(s.send_slice(&[0x5A; 4096]), Ok(4096));
        });
        stack.poll(base);
        let initial: Vec<(u32, Vec<u8>)> = tcp_segments(&mut stack);
        let sent: usize = initial.iter().map(|(_, p)| p.len()).sum();
        assert_eq!(sent, PEER_WIN as usize, "首轮只按窗口发出 2 KiB");

        // 对端收下后通告零窗（模拟对端接收缓冲满）：无段可发，启动零窗探测定时器。
        stack.ingest_rx(make_tcp_packet_with_window(
            server,
            local,
            TCP_ACK,
            PEER_ISN + 1,
            first_data_seq + sent as u32,
            0,
        ));
        stack.poll(base);
        assert!(tcp_segments(&mut stack).is_empty(), "零窗 ⇒ 零出站段");

        // 对端重开窗口的更新「整簇丢失」——本端只收到零窗 ACK；RTO 前不得出声。
        stack.poll(base + SmolDuration::from_millis(999));
        assert!(tcp_segments(&mut stack).is_empty(), "RTO 未到不得发探测");

        // 首个零窗探测：1 字节、复用下一个待发字节的序号。
        let probe_seq = first_data_seq + sent as u32;
        stack.poll(base + SmolDuration::from_millis(1000));
        let probe1 = tcp_segments(&mut stack);
        assert_eq!(probe1.len(), 1, "RTO 到点只发一个探测段: {probe1:?}");
        assert_eq!(probe1[0].0, probe_seq, "探测复用下一待发序号且不推进");
        assert_eq!(probe1[0].1.len(), 1, "探测只带 1 字节");
        assert_eq!(probe1[0].1[0], 0x5A, "探测携带 tx 缓冲首个未发字节");

        // 探测本身也丢失：退避到 2 s 后再探，中间不刷探测（不过度重发）。
        stack.poll(base + SmolDuration::from_millis(1500));
        assert!(tcp_segments(&mut stack).is_empty(), "退避窗内不得重探");
        stack.poll(base + SmolDuration::from_millis(2999));
        assert!(tcp_segments(&mut stack).is_empty(), "退避未满不得重探");

        stack.poll(base + SmolDuration::from_millis(3000));
        let probe2 = tcp_segments(&mut stack);
        assert_eq!(probe2.len(), 1, "第二个探测仍只发一段: {probe2:?}");
        assert_eq!(probe2[0].0, probe_seq, "重探序号不前进（未确认窗口外数据）");
        assert_eq!(probe2[0].1, vec![0x5A], "重探仍只带 1 字节");

        // 探测唤起对端响应：ACK 确认探测字节并通告 32 KiB 真实窗口 ⇒ 剩余数据继续流动。
        stack.ingest_rx(make_tcp_packet_with_window(
            server,
            local,
            TCP_ACK,
            PEER_ISN + 1,
            probe_seq + 1,
            32768,
        ));
        stack.poll(base + SmolDuration::from_millis(3001));
        let resumed = tcp_segments(&mut stack);
        let resumed_bytes: usize = resumed.iter().map(|(_, p)| p.len()).sum();
        assert_eq!(resumed_bytes, 4096 - sent - 1, "探测确认后发完剩余数据");
        assert_eq!(resumed[0].0, probe_seq + 1, "恢复发送从探测字节之后续写，不重发已确认前缀");
        assert!(resumed.iter().all(|(_, p)| p.iter().all(|b| *b == 0x5A)));
    }

    /// bd jgan9 回归：单次 `recv_from_smoltcp` 必须排空整个接收窗（>8 KiB），
    /// 不再一拍只交付 8 KiB（旧形态纯下载被 `8KiB / 5ms 轮询` 钉死）。
    #[tokio::test]
    async fn recv_from_smoltcp_drains_full_window() {
        use smoltcp::{
            socket::tcp::State,
            time::Instant,
            wire::{IpAddress, IpCidr, Ipv4Address, Ipv4Packet, TcpPacket},
        };

        use crate::netstack::test_packets::{TCP_ACK, TCP_SYN, make_tcp_packet};

        /// IPv4 + TCP 定长头 + payload 的数据段（RX 侧不校验校验和）。
        fn make_tcp_data_packet(
            src: ([u8; 4], u16),
            dst: ([u8; 4], u16),
            seq: u32,
            ack: u32,
            payload: &[u8],
        ) -> Vec<u8> {
            let mut pkt = make_tcp_packet(src, dst, TCP_ACK, seq, ack);
            let total_len = ((pkt.len() + payload.len()) as u16).to_be_bytes();
            pkt[2..4].copy_from_slice(&total_len);
            pkt.extend_from_slice(payload);
            pkt
        }

        const SEG_PAYLOAD: usize = 1360; // 40B 头 + 1360 = 1400 ≤ MTU 1420
        const SEGS: usize = 46; // 62560 B：>8 KiB 且装进 64 KiB 接收窗
        let total = SEG_PAYLOAD * SEGS;
        let downlink: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();

        let server = ([10, 0, 0, 1], 80);
        let local_cidr = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 2)), 32);
        let netstack: Arc<AsyncMutex<WgNetStack>> =
            Arc::new(AsyncMutex::new(WgNetStack::new(&[local_cidr], 1420)));

        let handle = {
            let mut stack = netstack.lock().await;
            let handle = stack.add_tcp_socket();
            stack
                .tcp_connect(handle, IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 80)
                .expect("tcp connect");
            stack.poll(Instant::now());
            // SYN：取本端端口与 ISN
            let syn = stack.drain_tx().pop().expect("SYN");
            let ip = Ipv4Packet::new_checked(&syn).expect("ipv4");
            let tcp = TcpPacket::new_checked(ip.payload()).expect("tcp");
            let local = ([10, 0, 0, 2], tcp.src_port());
            let client_seq = tcp.seq_number().0 as u32;

            stack.ingest_rx(make_tcp_packet(
                server,
                local,
                TCP_SYN | TCP_ACK,
                5000,
                client_seq + 1,
            ));
            stack.poll(Instant::now());
            // 整窗数据：每段 ≤ MTU，逐段投递并 poll（消费 rx 队列）
            for i in 0..SEGS {
                let seq = 5001 + (i * SEG_PAYLOAD) as u32;
                stack.ingest_rx(make_tcp_data_packet(
                    server,
                    local,
                    seq,
                    client_seq + 1,
                    &downlink[i * SEG_PAYLOAD..(i + 1) * SEG_PAYLOAD],
                ));
                stack.poll(Instant::now());
            }
            stack.with_tcp_socket(handle, |s| {
                assert_eq!(s.state(), State::Established);
                assert_eq!(s.recv_queue(), total, "整个接收窗的数据都已入栈");
            });
            let _ = stack.drain_tx();
            handle
        };

        let (_up_tx, up_rx) = tokio::io::duplex(DUPLEX_BUF);
        let (down_tx, mut down_rx) = tokio::io::duplex(DUPLEX_BUF);
        let mut relay = TcpRelay {
            from_client: up_rx,
            to_client: down_tx,
            netstack: Arc::clone(&netstack),
            handle,
        };
        let mut scratch = vec![0u8; 64 * 1024];
        let mut upstream_eof = false;

        // 单次调用：旧形态只交付 8 KiB，余下永远到不了 duplex。
        let mut got = vec![0u8; total];
        tokio::time::timeout(Duration::from_secs(3), async {
            relay.recv_from_smoltcp(&mut scratch, &SocketWakes::new(), &mut upstream_eof).await;
            tokio::io::AsyncReadExt::read_exact(&mut down_rx, &mut got)
                .await
                .expect("read downlink");
        })
        .await
        .expect("单次 recv_from_smoltcp 必须排空整窗（旧形态 8 KiB/拍）");
        assert_eq!(got, downlink, "整窗数据逐字节交付");
    }

    /// 已握手完成的 TCP socket（假服务端 = 手工注入 IP/TCP 包，永不 ACK）。
    /// 返回 (netstack, handle, 本端 tuple, 本端 ISN)；服务端数据段 seq 从 5001 起。
    async fn established_tcp_socket()
    -> (Arc<AsyncMutex<WgNetStack>>, smoltcp::iface::SocketHandle, ([u8; 4], u16), u32) {
        use smoltcp::{
            time::Instant,
            wire::{IpAddress, IpCidr, Ipv4Address, Ipv4Packet, TcpPacket},
        };

        use crate::netstack::test_packets::{TCP_ACK, TCP_SYN, make_tcp_packet};

        let local_cidr = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 2)), 32);
        let netstack = Arc::new(AsyncMutex::new(WgNetStack::new(&[local_cidr], 1420)));
        let mut stack = netstack.lock().await;
        let handle = stack.add_tcp_socket();
        stack
            .tcp_connect(handle, IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 80)
            .expect("tcp connect");
        stack.poll(Instant::now());
        // SYN：取本端端口与 ISN
        let syn = stack.drain_tx().pop().expect("SYN");
        let ip = Ipv4Packet::new_checked(&syn).expect("ipv4");
        let tcp = TcpPacket::new_checked(ip.payload()).expect("tcp");
        let local = ([10, 0, 0, 2], tcp.src_port());
        let client_seq = tcp.seq_number().0 as u32;

        stack.ingest_rx(make_tcp_packet(
            ([10, 0, 0, 1], 80),
            local,
            TCP_SYN | TCP_ACK,
            5000,
            client_seq + 1,
        ));
        stack.poll(Instant::now());
        drop(stack);
        (netstack, handle, local, client_seq)
    }

    /// 服务端 → 本端的数据段（ACK 标志；RX 侧不校验校验和）。
    fn downlink_packet(local: ([u8; 4], u16), seq: u32, ack: u32, payload: &[u8]) -> Vec<u8> {
        use crate::netstack::test_packets::TCP_ACK;

        downlink_packet_with_flags(local, seq, ack, TCP_ACK, payload)
    }

    /// 同 [`downlink_packet`]，但标志位可自选（FIN 段自带 payload 的用例用）。
    fn downlink_packet_with_flags(
        local: ([u8; 4], u16),
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        use crate::netstack::test_packets::make_tcp_packet;

        let mut pkt = make_tcp_packet(([10, 0, 0, 1], 80), local, flags, seq, ack);
        let total_len = ((pkt.len() + payload.len()) as u16).to_be_bytes();
        pkt[2..4].copy_from_slice(&total_len);
        pkt.extend_from_slice(payload);
        pkt
    }

    /// bd jgan9 阶段二：下行数据入栈后中继立即交付，不等 5ms 兜底拍。
    ///
    /// 虚拟时钟：中继若在等定时器，1ms 超时先到；事件唤醒路径下时钟零推进。
    #[tokio::test(start_paused = true)]
    async fn downlink_delivery_does_not_wait_for_poll_timer() {
        let (netstack, handle, local, client_seq) = established_tcp_socket().await;
        let (_up_tx, up_rx) = tokio::io::duplex(DUPLEX_BUF);
        let (down_tx, mut down_rx) = tokio::io::duplex(DUPLEX_BUF);
        let relay = xray_common::testing::spawn(
            "downlink-delivery-does-not-wait-for-poll-timer",
            TcpRelay {
                from_client: up_rx,
                to_client: down_tx,
                netstack: Arc::clone(&netstack),
                handle,
            }
            .run(),
        );
        // 让中继跑完首轮排空（注册下行 waker）并停在等待上
        tokio::task::yield_now().await;

        let payload: Vec<u8> = (0..1400u32).map(|i| (i % 251) as u8).collect();
        {
            let mut stack = netstack.lock().await;
            stack.ingest_rx(downlink_packet(local, 5001, client_seq + 1, &payload));
            stack.poll(smoltcp::time::Instant::now());
        }
        let mut got = vec![0u8; payload.len()];
        let t0 = tokio::time::Instant::now();
        tokio::time::timeout(
            Duration::from_millis(1),
            tokio::io::AsyncReadExt::read_exact(&mut down_rx, &mut got),
        )
        .await
        .expect("下行数据入栈后必须在兜底定时器到期前交付（旧形态等 5ms 拍）")
        .expect("read downlink");
        relay.abort();
        assert_eq!(tokio::time::Instant::now(), t0, "交付未消耗任何虚拟时间");
        assert_eq!(got, payload, "下行载荷逐字节一致");
    }

    /// bd jgan9 阶段二：发送等待由「对端 ACK 腾出 tx 空间」唤醒，不干等 5ms 兜底拍。
    #[tokio::test(start_paused = true)]
    async fn send_wait_resumes_on_ack_before_poll_timer() {
        use crate::netstack::test_packets::{TCP_ACK, make_tcp_packet};

        let (netstack, handle, local, client_seq) = established_tcp_socket().await;
        // 灌满 tx 缓冲（假服务端永不 ACK ⇒ 空间只能靠注入 ACK 腾出）
        {
            let mut stack = netstack.lock().await;
            stack.with_tcp_socket(handle, |s| {
                let chunk = [0u8; 8192];
                while s.send_slice(&chunk).expect("may_send") > 0 {}
                assert!(!s.can_send(), "tx buffer full");
            });
            stack.poll(smoltcp::time::Instant::now());
            let _ = stack.drain_tx();
        }

        let (_up_tx, up_rx) = tokio::io::duplex(DUPLEX_BUF);
        let (down_tx, _down_rx) = tokio::io::duplex(DUPLEX_BUF);
        let mut relay = TcpRelay {
            from_client: up_rx,
            to_client: down_tx,
            netstack: Arc::clone(&netstack),
            handle,
        };
        let mut scratch = vec![0u8; 64 * 1024];
        let sender = xray_common::testing::spawn("send-wait-resumes-on-ack", async move {
            // 用例只关心发送等待被唤醒，关闭信号非本用例断言面
            let mut upstream_eof = false;
            let _ = relay
                .send_to_smoltcp(
                    &[0x5Au8; 8192],
                    &mut scratch,
                    &SocketWakes::new(),
                    &mut upstream_eof,
                )
                .await;
        });
        // 让中继进入发送等待
        tokio::task::yield_now().await;

        let t0 = tokio::time::Instant::now();
        {
            let mut stack = netstack.lock().await;
            // 对端 ACK 掉前 8 KiB ⇒ tx 缓冲腾出空间（poll 内 wake tx waker）
            stack.ingest_rx(make_tcp_packet(
                ([10, 0, 0, 1], 80),
                local,
                TCP_ACK,
                5001,
                client_seq + 1 + 8192,
            ));
            stack.poll(smoltcp::time::Instant::now());
        }
        tokio::time::timeout(Duration::from_millis(1), sender)
            .await
            .expect("ACK 腾出空间后发送等待必须在兜底定时器到期前恢复（旧形态干等 5ms 拍）")
            .expect("sender task");
        assert_eq!(tokio::time::Instant::now(), t0, "恢复未消耗任何虚拟时间");
        // 8 KiB 新数据已入队：缓冲仍满
        netstack.lock().await.with_tcp_socket(handle, |s| assert!(!s.can_send()));
    }

    /// bd be294 ①（outbound 中继同源）：下行写失败必须留痕（warn 带错误本体）
    /// 并沿关闭路径收尾。写必败端 = drop 下行 duplex 读端（tokio duplex 写
    /// BrokenPipe）。修前 `let _ = write_all` 吞错无日志、中继继续空转 ⇒ 红。
    #[tokio::test]
    async fn relay_closes_on_downlink_write_failure() {
        let (netstack, handle, local, client_seq) = established_tcp_socket().await;
        let payload: Vec<u8> = (0..1000).map(|i| (i % 251) as u8).collect();

        let capture = WarnCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());

        let (_up_tx, up_rx) = tokio::io::duplex(DUPLEX_BUF);
        let (down_tx, down_rx) = tokio::io::duplex(DUPLEX_BUF);
        let relay = xray_common::testing::spawn(
            "outbound-relay-write-failure",
            TcpRelay {
                from_client: up_rx,
                to_client: down_tx,
                netstack: Arc::clone(&netstack),
                handle,
            }
            .run(),
        );
        // 读端先消失：此后每次 write_all 必 BrokenPipe
        drop(down_rx);

        {
            let mut stack = netstack.lock().await;
            stack.ingest_rx(downlink_packet(local, 5001, client_seq + 1, &payload));
            stack.poll(smoltcp::time::Instant::now());
        }

        tokio::time::timeout(HANG_GUARD, async {
            while capture.0.lock().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("下行写失败必须留痕（旧形态 `let _ =` 吞错无日志）");
        let warns = capture.0.lock().clone();
        assert!(
            warns.iter().any(|w| w.contains("downlink write failed") && w.contains("broken pipe")),
            "warn 必须带错误本体，got: {warns:?}"
        );
        // 收尾要等对端确认 FIN（bd 2npn6 的排空），假对端须回应；
        // 前面已注入 1000B payload（seq 5001..），对端下一序号 = 6001
        let mut peer = TestPeer::new(65535, true);
        peer.seq = 6001;
        await_relay_with_peer_ack(&netstack, &mut peer, relay, HANG_GUARD).await;
    }

    /// bd be294 ②（outbound 中继同源）：对端优雅 FIN（CloseWait）必须被识别为
    /// 关闭——中继立即收尾并向上游传播 EOF。旧判据 `!is_active()` 在 CloseWait
    /// 恒假 ⇒ 任务永不结束（本用例挂到 HANG_GUARD 判红）。
    #[tokio::test]
    async fn relay_closes_on_peer_fin() {
        use crate::netstack::test_packets::{TCP_ACK, make_tcp_packet};

        let (netstack, handle, local, client_seq) = established_tcp_socket().await;
        // 半关闭（GH #142）：对端 FIN 只关下行；用户写端保留以验证反方向仍可发送。
        let (up_tx, up_rx) = tokio::io::duplex(DUPLEX_BUF);
        let (down_tx, mut down_rx) = tokio::io::duplex(DUPLEX_BUF);
        let relay = xray_common::testing::spawn(
            "outbound-relay-peer-fin",
            TcpRelay {
                from_client: up_rx,
                to_client: down_tx,
                netstack: Arc::clone(&netstack),
                handle,
            }
            .run(),
        );
        // 首轮排空后停在等待上（下行 waker 已注册）
        tokio::task::yield_now().await;

        // 对端 FIN：seq = 服务端下一序号，ack = 本端 ISN+1
        {
            let mut stack = netstack.lock().await;
            stack.ingest_rx(make_tcp_packet(
                ([10, 0, 0, 1], 80),
                local,
                TCP_ACK | TCP_FIN,
                5001,
                client_seq + 1,
            ));
            stack.poll(smoltcp::time::Instant::now());
            assert_eq!(
                stack.with_tcp_socket(handle, |s| s.state()),
                tcp::State::CloseWait,
                "peer FIN took effect"
            );
        }

        // 对端 FIN ⇒ 用户读端 EOF，但 socket 留在 CloseWait（反方向可写）。
        let mut byte = [0u8; 1];
        let n = tokio::time::timeout(
            HANG_GUARD,
            tokio::io::AsyncReadExt::read(&mut down_rx, &mut byte),
        )
        .await
        .expect("对端 FIN 必须传播 EOF 到用户侧")
        .expect("downlink duplex readable");
        assert_eq!(n, 0, "对端 FIN 向上游传播 EOF");
        assert_eq!(
            netstack.lock().await.with_tcp_socket(handle, |s| s.state()),
            tcp::State::CloseWait,
            "半关闭：socket 保留以继续发送上行"
        );

        // 用户关闭写半 ⇒ 本端回 FIN；对端 ACK 后到 Closed 并摘除中继。
        drop(up_tx);
        let mut peer = TestPeer::new(65535, false);
        peer.seq = 5002;
        await_relay_with_peer_ack(&netstack, &mut peer, relay, HANG_GUARD).await;
    }

    /// bd be294 ②变体：FIN 段自带 payload 时，该段数据必须**先**搬进 duplex
    /// 再收尾——关闭态不得丢末段（TCP 语义：FIN 之前的字节属于本次连接）。
    ///
    /// 变异 C（写只在 `!closed` 时发生）在本用例下必红：末段被丢弃，读端等不到
    /// payload ⇒ `read_exact` 挂到 HANG_GUARD。
    #[tokio::test]
    async fn relay_delivers_final_segment_before_close_on_peer_fin() {
        use crate::netstack::test_packets::TCP_ACK;

        let (netstack, handle, local, client_seq) = established_tcp_socket().await;
        let payload: Vec<u8> = (0..1000).map(|i| (i % 251) as u8).collect();
        let (_up_tx, up_rx) = tokio::io::duplex(DUPLEX_BUF);
        let (down_tx, mut down_rx) = tokio::io::duplex(DUPLEX_BUF);
        let relay = xray_common::testing::spawn(
            "outbound-relay-peer-fin-with-payload",
            TcpRelay {
                from_client: up_rx,
                to_client: down_tx,
                netstack: Arc::clone(&netstack),
                handle,
            }
            .run(),
        );
        // 首轮排空后停在等待上（下行 waker 已注册）
        tokio::task::yield_now().await;

        {
            let mut stack = netstack.lock().await;
            // FIN 段携带 payload：seq = 服务端下一序号，payload 占 seq..seq+len
            stack.ingest_rx(downlink_packet_with_flags(
                local,
                5001,
                client_seq + 1,
                TCP_ACK | TCP_FIN,
                &payload,
            ));
            stack.poll(smoltcp::time::Instant::now());
            assert_eq!(
                stack.with_tcp_socket(handle, |s| s.state()),
                tcp::State::CloseWait,
                "peer FIN took effect"
            );
        }

        // 末段数据先交付
        let mut got = vec![0u8; payload.len()];
        let delivered = tokio::time::timeout(
            HANG_GUARD,
            tokio::io::AsyncReadExt::read_exact(&mut down_rx, &mut got),
        )
        .await
        .expect("FIN 段自带的数据必须交付给上游（关闭态不得丢末段）")
        .expect("read downlink");
        assert_eq!(delivered, payload.len(), "末段长度一致");
        assert_eq!(got, payload, "末段数据逐字节一致");

        // 交付后连接收尾（EOF）
        let mut byte = [0u8; 1];
        let n = tokio::time::timeout(
            HANG_GUARD,
            tokio::io::AsyncReadExt::read(&mut down_rx, &mut byte),
        )
        .await
        .expect("末段交付后必须关闭")
        .expect("downlink duplex readable");
        relay.abort();
        assert_eq!(n, 0, "关闭路径向上游传播 EOF");
    }

    /// 空闲成本：无数据到达时下行 waker 零唤醒（10s × 5ms 兜底拍 = 2000 次 poll）；
    /// 有数据时每段至多一次（one-shot 注册 ⇒ 唤醒数 ≤ 到达段数，无自激）。
    #[tokio::test]
    async fn rx_waker_is_quiet_without_downlink_data() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use smoltcp::time::Instant;

        struct CountingWake(Arc<AtomicUsize>);

        impl std::task::Wake for CountingWake {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let (netstack, handle, local, client_seq) = established_tcp_socket().await;
        let wakes = Arc::new(AtomicUsize::new(0));
        let waker = Waker::from(Arc::new(CountingWake(Arc::clone(&wakes))));
        let mut stack = netstack.lock().await;
        stack.with_tcp_socket(handle, |s| s.register_recv_waker(&waker));

        for _ in 0..2000 {
            stack.poll(Instant::now());
        }
        assert_eq!(wakes.load(Ordering::SeqCst), 0, "空闲连接零事件唤醒");

        // one-shot：注册后首个到达段唤醒一次，未重注册不再唤醒
        for i in 0..4u32 {
            stack.ingest_rx(downlink_packet(local, 5001 + i * 10, client_seq + 1, &[0u8; 10]));
        }
        stack.poll(Instant::now());
        assert_eq!(wakes.load(Ordering::SeqCst), 1, "一次注册至多唤醒一次");

        stack.with_tcp_socket(handle, |s| s.register_recv_waker(&waker));
        stack.ingest_rx(downlink_packet(local, 5041, client_seq + 1, &[0u8; 10]));
        stack.poll(Instant::now());
        assert_eq!(wakes.load(Ordering::SeqCst), 2, "重注册后被真实到达的数据唤醒");
    }

    /// 空闲成本（事件驱动取代 5ms 兜底拍）：空闲已建立 TCP socket 无协议定时器
    /// （`poll_delay` = None）⇒ 10s 虚拟时间内零唤醒（旧形态 2000 次 5ms 拍）。
    #[tokio::test(start_paused = true)]
    async fn idle_relay_wait_has_no_periodic_poll_wakeups() {
        let (netstack, handle, ..) = established_tcp_socket().await;
        let wake = SocketWakes::new();
        let delay = {
            let mut stack = netstack.lock().await;
            stack.poll(smoltcp::time::Instant::now());
            stack.with_tcp_socket(handle, |s| {
                s.register_recv_waker(&wake.rx_waker);
                s.register_send_waker(&wake.tx_waker);
            });
            stack.poll_delay(smoltcp::time::Instant::now())
        };
        assert_eq!(delay, None, "空闲已建立连接不得有协议定时器驱动轮询");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut wakes = 0usize;
        loop {
            tokio::select! {
                _ = wake.rx.notified() => wakes += 1,
                _ = wake.tx.notified() => wakes += 1,
                _ = wait_poll_delay(delay) => wakes += 1,
                _ = tokio::time::sleep_until(deadline) => break,
            }
        }
        assert_eq!(wakes, 0, "空闲连接 10s 内不应有周期轮询唤醒");
    }

    /// I-1（PR #787 补审）：`Notify` 的 permit 语义——事件先于等待（wake 时没有等待者）
    /// 必须留给下一次 `notified()`，否则发送等待每轮退回最多 5ms 兜底拍。
    ///
    /// 把 `NotifyWaker::wake` 的 `notify_one()` 换成 `notify_waiters()` 即红。
    #[tokio::test(start_paused = true)]
    async fn wake_before_await_survives_as_notify_permit() {
        let wake = SocketWakes::new();
        let t0 = tokio::time::Instant::now();
        // 等价于中继释放栈锁后、停在 select 之前，worker 的 poll 处理掉了对端 ACK。
        wake.tx_waker.wake_by_ref();
        tokio::time::timeout(Duration::from_millis(1), wake.tx.notified()).await.expect(
            "先于等待的 wake 被吞掉（notify_waiters 语义）：下一次 notified 只能干等兜底拍",
        );
        assert_eq!(tokio::time::Instant::now(), t0, "permit 命中不消耗虚拟时间");
        assert!(
            tokio::time::timeout(Duration::from_millis(1), wake.tx.notified()).await.is_err(),
            "permit 只保留一次——边沿事件不能退化成电平条件"
        );
    }

    /// bd p06j：隧道内 DNS client——查询包经 smoltcp tx 发往 1.1.1.1:53
    /// （= WG 隧道方向，本机 :53 零泄漏），伪造 DNS 响应注入后解析出 IP。
    #[tokio::test]
    async fn tunnel_dns_resolves_via_smoltcp_stack() {
        let netstack = Arc::new(AsyncMutex::new(WgNetStack::new(&[udp_ip_cidr()], 1420)));
        let ns_for_resolver = Arc::clone(&netstack);
        let resolver =
            xray_common::testing::spawn("tunnel-dns-resolves-via-smoltcp-stack", async move {
                resolve_domain_in_tunnel(
                    &ns_for_resolver,
                    "example.invalid",
                    true,
                    false,
                    &TUNNEL_DNS_SERVERS,
                    &SystemClock,
                )
                .await
            });

        // 驱动栈：捕获查询（dst 1.1.1.1:53）→ 构造响应 → ingest 回栈
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            assert!(tokio::time::Instant::now() < deadline, "tunnel dns e2e timeout");
            let query = {
                let mut s = netstack.lock().await;
                s.poll(smoltcp::time::Instant::now());
                s.drain_tx()
                    .into_iter()
                    .find(|p| p.len() > 28 && p[0] >> 4 == 4 && p[16..20] == [1, 1, 1, 1])
            };
            if let Some(query) = query {
                let ihl = usize::from(query[0] & 0x0F) * 4;
                let dns_query = &query[ihl + 8..];
                let sport = u16::from_be_bytes([query[ihl], query[ihl + 1]]);
                let req_id = u16::from_be_bytes([dns_query[0], dns_query[1]]);
                let resp = make_dns_a_response(dns_query, req_id, [93, 184, 216, 34]);
                let pkt = build_udp_packet(
                    smoltcp::wire::Ipv4Address::new(1, 1, 1, 1),
                    smoltcp::wire::IpEndpoint {
                        addr: smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(
                            10, 0, 0, 2,
                        )),
                        port: sport,
                    },
                    &resp,
                );
                let mut s = netstack.lock().await;
                s.ingest_rx(pkt);
                s.poll(smoltcp::time::Instant::now());
            }
            if resolver.is_finished() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let (ips, ttl) = resolver.await.expect("resolver task").expect("tunnel dns resolves");
        assert_eq!(ips, vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(93, 184, 216, 34))]);
        assert_eq!(ttl, DEFAULT_DNS_TTL_SECS);
    }

    #[test]
    fn ttl_dns_cache_hit_and_expiry() {
        // Go Handler.cache（c7e569b0）：TTL 内随机取一，过期即删重查。
        let cache = TtlDnsCache::default();
        let a = std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4));
        let b = std::net::IpAddr::V4(std::net::Ipv4Addr::new(5, 6, 7, 8));
        cache.put("h.test", vec![a, b], 60);
        let hit = cache.get("h.test").expect("must hit within ttl");
        assert!(hit == a || hit == b);
        assert!(cache.get("missing.test").is_none());
        // ttl=0 → 立即过期
        cache.put("h.test", vec![a], 0);
        assert!(cache.get("h.test").is_none(), "过期条目必须被删除");
    }

    #[test]
    fn ttl_dns_cache_expiry_boundary_mock_clock() {
        // 语义钉（bd 9zxyl 换 udf TtlCache）：expire-after-write 边界——
        // ttl-1s 恒活、恰 ttl 时刻即死（udf `expires > now` 判活），MockClock
        // 确定性推进零真睡；时间源必须来自注入 Clock（无裸 Instant::now）。
        let clock = Arc::new(skeleton::clock::MockClock::new());
        let cache = TtlDnsCache::new(Arc::clone(&clock) as Arc<dyn Clock>);
        let a = std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4));
        cache.put("edge.test", vec![a], 60);
        clock.advance(Duration::from_secs(59));
        assert_eq!(cache.get("edge.test"), Some(a), "59s < 60s 必须命中");
        clock.advance(Duration::from_secs(1));
        assert_eq!(cache.get("edge.test"), None, "恰 60s 过期边界必须死");
    }

    /// 复制查询报文改头为 NOERROR 响应，追加一条指针压缩的 A answer。
    fn make_dns_a_response(query: &[u8], req_id: u16, ip: [u8; 4]) -> Vec<u8> {
        let mut resp = query.to_vec();
        resp[0..2].copy_from_slice(&req_id.to_be_bytes());
        resp[2] = 0x81; // QR | RD
        resp[3] = 0x80; // RA
        resp[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT
        resp.extend_from_slice(&[0xC0, 0x0C]); // name 指针 → offset 12
        resp.extend_from_slice(&[0, 1, 0, 1]); // type A, class IN
        resp.extend_from_slice(&[0, 0, 0, 60]); // TTL
        resp.extend_from_slice(&[0, 4]); // RDLENGTH
        resp.extend_from_slice(&ip);
        resp
    }

    /// 静态 hosts DnsService（Go client.go DNS 解析路径的测试替身）。
    async fn hosts_dns() -> std::sync::Arc<xray_app_dns::DnsService> {
        let cfg: xray_app_dns::DnsAppConfig = serde_json::from_str(
            r#"{"hosts": {"wg-test.invalid": "127.0.0.1", "wg-test6.invalid": "::1"}}"#,
        )
        .expect("dns config json");
        let svc = cfg.build().expect("dns config build");
        std::sync::Arc::new(xray_app_dns::DnsService::new(svc))
    }

    #[tokio::test]
    async fn resolve_dest_domain_prefers_matching_family() {
        let dns = hosts_dns().await;
        // Go efc9e6da 后 resolveLocal：双栈 LookupIP（接口族约束经 has_v4/has_v6）。
        let ip =
            resolve_dest_domain("wg-test.invalid", true, true, &dns).await.expect("resolve v4");
        assert!(ip.is_ipv4());

        // v6 正路径不测：check_routes() 系统探测在无 IPv6 路由的测试机上
        // 将 ipv6_enable 置 false（Go checkSystem 同语义，server.rs:211-220），
        // v6-only 查询必然 EmptyResponse——非实现缺陷，是环境约束。
        // v6 约束语义由下方 family_constraint 测试覆盖（它断言 Err 路径）。
    }

    #[tokio::test]
    async fn resolve_dest_domain_family_constraint_yields_error() {
        let dns = hosts_dns().await;
        // interface 只有 v6 但 hosts 只有 v4 记录 → 空结果报错（Go dns.ErrEmptyResponse）
        let r = resolve_dest_domain("wg-test.invalid", false, true, &dns).await;
        assert!(r.is_err());
    }

    #[test]
    fn interface_family_filter_mixed_candidates() {
        let v4 = |o: [u8; 4]| std::net::IpAddr::V4(std::net::Ipv4Addr::from(o));
        let v6 = |s: u16| {
            std::net::IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0x4860, 0, 0, 0, 0, 0, s))
        };
        let mixed = vec![v4([1, 2, 3, 4]), v6(1), v4([5, 6, 7, 8]), v6(2)];

        // v4-only 接口（172.16.0.2/32 常见配置）：混合候选必须全部收敛为 v4。
        // 上游 DNS serial_query 丢弃顶层 IpOption 返回混合族列表，
        // 不过滤时 dice 以 50% 概率选中 v6 → smoltcp 无源地址 → SYN 黑洞超时。
        let got = filter_by_interface_family(mixed.clone(), true, false);
        assert_eq!(got, vec![v4([1, 2, 3, 4]), v4([5, 6, 7, 8])]);

        // v6-only 接口：对称约束。
        let got = filter_by_interface_family(mixed.clone(), false, true);
        assert_eq!(got, vec![v6(1), v6(2)]);

        // 双族接口：全保留（原顺序）。
        let got = filter_by_interface_family(mixed.clone(), true, true);
        assert_eq!(got, mixed);

        // 候选与接口族完全无交集 → 空（调用方报错，而非静默选中后挂 5s）。
        let got = filter_by_interface_family(vec![v4([9, 9, 9, 9])], false, true);
        assert!(got.is_empty());
    }

    #[tokio::test]
    async fn resolve_dest_domain_rejects_candidates_outside_interface_families() {
        // hosts 只有 v4 记录 + v6-only 接口：现有 family_constraint 测试
        // （上方）由 hosts 层过滤产生 Err；此处覆盖出口过滤分支——
        // v4-only 接口 + v4-only 记录正常解析（回归面：过滤不得误杀合法候选）。
        let dns = hosts_dns().await;
        let ip = resolve_dest_domain("wg-test.invalid", true, false, &dns)
            .await
            .expect("v4-only interface with v4 record resolves");
        assert!(ip.is_ipv4());
    }

    fn udp_ip_cidr() -> smoltcp::wire::IpCidr {
        smoltcp::wire::IpCidr::new(
            smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(10, 0, 0, 2)),
            32,
        )
    }

    fn udp_dest(port: u16) -> Destination {
        Destination::new(
            Address::from_ipv4_bytes([8, 8, 4, 4]),
            xray_common::net::port::Port::new(port),
            Network::UDP,
        )
    }

    #[tokio::test]
    async fn udp_relay_sends_xudp_frame_to_smoltcp_socket() {
        let netstack =
            std::sync::Arc::new(AsyncMutex::new(WgNetStack::new(&[udp_ip_cidr()], 1420)));
        let handle = {
            let mut s = netstack.lock().await;
            let h = s.add_udp_socket();
            s.with_udp_socket(h, |sock| {
                bind_ephemeral(sock);
            });
            h
        };

        // 客户端写一帧 XUDP（target 8.8.4.4:53，payload "dns-query"）
        let mut frame = Vec::new();
        {
            let mut pw = xray_xudp::packet::PacketWriter::new(&mut frame, udp_dest(53), [0x42; 8]);
            pw.write_packet(b"dns-query").expect("write frame");
        }
        pump_client_to_udp(&netstack, handle, &frame, &udp_dest(53), &mut Vec::new()).await;

        // smoltcp 应产生一个出站 IP 包：dst 8.8.4.4:53 payload "dns-query"
        let tx = {
            let mut s = netstack.lock().await;
            s.poll(smoltcp::time::Instant::now());
            s.drain_tx()
        };
        assert_eq!(tx.len(), 1, "exactly one outgoing packet");
        let pkt = &tx[0];
        assert_eq!(pkt[0] >> 4, 4, "ipv4 packet");
        // UDP header: sport(2) dport(2) len(2) cksum(2)；dst IP 在 IP 头 16..20
        let udp_start = ((pkt[0] & 0x0F) as usize) * 4;
        assert_eq!(&pkt[16..20], &[8, 8, 4, 4], "dst ip");
        assert_eq!(&pkt[udp_start + 2..udp_start + 4], &[0, 53], "dst port");
        let payload_start = udp_start + 8;
        assert_eq!(&pkt[payload_start..], b"dns-query");
    }

    /// GH #721：上行 XUDP 流在 End 处收尾；跨读边界切开的半帧保留到补齐（不丢包）。
    #[tokio::test]
    async fn udp_relay_uplink_ends_at_end_frame_and_keeps_split_frames() {
        let netstack =
            std::sync::Arc::new(AsyncMutex::new(WgNetStack::new(&[udp_ip_cidr()], 1420)));
        let handle = {
            let mut s = netstack.lock().await;
            let h = s.add_udp_socket();
            s.with_udp_socket(h, |sock| {
                bind_ephemeral(sock);
            });
            h
        };
        let dest = udp_dest(53);
        let frame = {
            let mut frame = Vec::new();
            let mut pw = xray_xudp::packet::PacketWriter::new(&mut frame, dest.clone(), [0x42; 8]);
            pw.write_packet(b"split-packet").expect("write frame");
            frame
        };
        let mut acc = Vec::new();
        // 半帧分两次到达：第一次不得丢弃、不得出包
        let (head, tail) = frame.split_at(frame.len() - 3);
        assert!(!pump_client_to_udp(&netstack, handle, head, &dest, &mut acc).await);
        assert!(!pump_client_to_udp(&netstack, handle, tail, &dest, &mut acc).await);
        // End 帧：上行 EOF 收尾
        let end = [0x00, 0x04, 0x00, 0x00, 0x03, 0x00];
        assert!(pump_client_to_udp(&netstack, handle, &end, &dest, &mut acc).await);

        let tx = {
            let mut s = netstack.lock().await;
            s.poll(smoltcp::time::Instant::now());
            s.drain_tx()
        };
        assert_eq!(tx.len(), 1, "半帧补齐后恰好出站一包，End 不出包");
        let udp_start = ((tx[0][0] & 0x0F) as usize) * 4;
        assert_eq!(&tx[0][udp_start + 8..], b"split-packet");
    }

    /// GH #202：一次投喂多条合帧——游标逐帧消费，全帧出站；尾部半帧保留，坏帧重同步。
    #[tokio::test]
    async fn udp_relay_pump_consumes_coalesced_frames_in_one_chunk() {
        let netstack =
            std::sync::Arc::new(AsyncMutex::new(WgNetStack::new(&[udp_ip_cidr()], 1420)));
        let handle = {
            let mut s = netstack.lock().await;
            let h = s.add_udp_socket();
            s.with_udp_socket(h, |sock| {
                bind_ephemeral(sock);
            });
            h
        };
        let dest = udp_dest(53);
        let frame = |payload: &[u8]| -> Vec<u8> {
            let mut f = Vec::new();
            xray_xudp::packet::PacketWriter::new(&mut f, dest.clone(), [0x42; 8])
                .write_packet(payload)
                .expect("write frame");
            f
        };
        let mut acc = Vec::new();

        // ① 三条合帧 + 尾部半帧（同一次投喂）：三条都出站，半帧留到补齐
        let mut batch = Vec::new();
        for payload in [&b"one"[..], b"two", b"three"] {
            batch.extend_from_slice(&frame(payload));
        }
        let pending = frame(b"pending");
        let cut = pending.len() - 1;
        batch.extend_from_slice(&pending[..cut]);
        assert!(!pump_client_to_udp(&netstack, handle, &batch, &dest, &mut acc).await);
        assert!(!pump_client_to_udp(&netstack, handle, &pending[cut..], &dest, &mut acc).await);

        let tx = {
            let mut s = netstack.lock().await;
            s.poll(smoltcp::time::Instant::now());
            s.drain_tx()
        };
        let payloads: Vec<&[u8]> = tx
            .iter()
            .map(|pkt| {
                let udp_start = usize::from(pkt[0] & 0x0F) * 4;
                &pkt[udp_start + 8..]
            })
            .collect();
        assert_eq!(
            payloads,
            [&b"one"[..], b"two", b"three", b"pending"],
            "合帧逐条消费、半帧补齐后交付"
        );

        // ② 坏帧（未知 status）→ 丢弃已累积字节重同步，后续有效帧仍出站
        let bad = [0x00u8, 0x04, 0x00, 0x00, 0x7F, 0x00];
        assert!(!pump_client_to_udp(&netstack, handle, &bad, &dest, &mut acc).await);
        assert!(acc.is_empty(), "坏帧丢弃已累积字节");
        assert!(
            !pump_client_to_udp(&netstack, handle, &frame(b"recovered"), &dest, &mut acc).await
        );
        let tx = {
            let mut s = netstack.lock().await;
            s.poll(smoltcp::time::Instant::now());
            s.drain_tx()
        };
        assert_eq!(tx.len(), 1, "坏帧后有效帧仍出站");
        let udp_start = usize::from(tx[0][0] & 0x0F) * 4;
        assert_eq!(&tx[0][udp_start + 8..], b"recovered");
    }

    #[tokio::test]
    async fn udp_relay_receives_udp_packet_as_xudp_frame() {
        let netstack =
            std::sync::Arc::new(AsyncMutex::new(WgNetStack::new(&[udp_ip_cidr()], 1420)));
        let handle = {
            let mut s = netstack.lock().await;
            let h = s.add_udp_socket();
            s.with_udp_socket(h, |sock| {
                bind_ephemeral(sock);
                // 先发一个包确定 local endpoint（smoltcp bind(0) 首次 send 分配端口）
                let _ = sock.send_slice(
                    b"seed",
                    smoltcp::wire::IpEndpoint::new(
                        smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(8, 8, 4, 4)),
                        53,
                    ),
                );
            });
            h
        };
        let local_ep = {
            let mut s = netstack.lock().await;
            s.poll(smoltcp::time::Instant::now());
            let _ = s.drain_tx();
            s.with_udp_socket(handle, |sock| {
                let listen = sock.endpoint();
                smoltcp::wire::IpEndpoint::new(
                    listen.addr.unwrap_or(smoltcp::wire::IpAddress::Ipv4(
                        smoltcp::wire::Ipv4Address::new(10, 0, 0, 2),
                    )),
                    listen.port,
                )
            })
        };

        // 构造一个入站 UDP 包：src 8.8.4.4:53 → local，payload "dns-reply"
        let reply =
            build_udp_packet(smoltcp::wire::Ipv4Address::new(8, 8, 4, 4), local_ep, b"dns-reply");
        {
            let mut s = netstack.lock().await;
            s.ingest_rx(reply);
            s.poll(smoltcp::time::Instant::now());
        }

        let mut down_buf = vec![0u8; 65535];
        let out = pump_udp_to_client(
            &netstack,
            handle,
            &udp_dest(53),
            &mut down_buf,
            &SocketWakes::new(),
        )
        .await;
        let out = out.expect("frame emitted");
        // 读端解帧：payload + 回包源地址
        let pkt = xray_xudp::packet::PacketReader::new(std::io::Cursor::new(&out))
            .read_packet()
            .expect("parse frame")
            .expect("one packet");
        assert_eq!(pkt.data(), b"dns-reply");
        let target = pkt.udp_target().expect("udp target");
        assert_eq!(target.address(), &Address::from_ipv4_bytes([8, 8, 4, 4]));
        assert_eq!(target.port().value(), 53);
    }

    /// 构造 UDPv4 包（smoltcp wire）：src:53 → dst，payload。
    fn build_udp_packet(
        src: smoltcp::wire::Ipv4Address,
        dst: smoltcp::wire::IpEndpoint,
        payload: &[u8],
    ) -> Vec<u8> {
        use smoltcp::{
            phy::ChecksumCapabilities,
            wire::{IpAddress, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr},
        };

        let dst_v4 = match dst.addr {
            IpAddress::Ipv4(a) => a,
            _ => unreachable!("v4 only in test"),
        };
        // UDP 段（8B 头 + payload）
        let mut udp_buf = vec![0u8; 8 + payload.len()];
        {
            let repr = UdpRepr { src_port: 53, dst_port: dst.port };
            let mut udp = UdpPacket::new_unchecked(&mut udp_buf);
            repr.emit(
                &mut udp,
                &IpAddress::Ipv4(src),
                &IpAddress::Ipv4(dst_v4),
                payload.len(),
                |buf| buf.copy_from_slice(payload),
                &ChecksumCapabilities::default(),
            );
        }
        // IP 包（20B 头；payload 已就位，emit 只填头 + checksum）
        let mut ip_buf = vec![0u8; 20 + udp_buf.len()];
        ip_buf[20..].copy_from_slice(&udp_buf);
        let repr4 = Ipv4Repr {
            src_addr: src,
            dst_addr: dst_v4,
            next_header: smoltcp::wire::IpProtocol::Udp,
            payload_len: udp_buf.len(),
            hop_limit: 64,
        };
        let mut ip = Ipv4Packet::new_unchecked(&mut ip_buf);
        repr4.emit(&mut ip, &ChecksumCapabilities::default());
        ip_buf
    }

    #[test]
    fn reserved_field_wire_format() {
        // Go bind.go:184-186 send —— copy(buff[1:], reserved)
        let mut pkt = vec![1u8, 9, 9, 9, 7, 7];
        apply_reserved(&mut pkt, &[1, 2, 3]);
        assert_eq!(&pkt[..5], &[1, 1, 2, 3, 7]);
        // recv —— 清零（Go bind.go:145-149）
        clear_reserved(&mut pkt);
        assert_eq!(&pkt[..5], &[1, 0, 0, 0, 7]);
        // 短包不动；reserved 非长度 3 不写
        let mut short = vec![1u8, 2];
        apply_reserved(&mut short, &[1, 2, 3]);
        assert_eq!(short, vec![1u8, 2]);
        let mut p2 = vec![1u8, 9, 9, 9];
        apply_reserved(&mut p2, &[5]);
        assert_eq!(p2, vec![1u8, 9, 9, 9]);
    }

    /// bd xoj：system dialer 注入——WG 自身 UDP 经 dialer 出站（Go bind.go:126-166
    /// netBindClient.connectTo）。用户 UDP 请求驱动 smoltcp tx → WG 握手 init →
    /// DialedUdp 惰性拨号 → XUDP 帧到达 mock「代理链」对端，帧 target = WG
    /// endpoint，reserved 写入包头 [1..4]（Go bind.go:184-186）。
    #[tokio::test]
    async fn make_dial_fn_routes_wg_udp_via_system_dialer() {
        use tokio::io::AsyncReadExt as _;
        use xray_transport::connection::{Connection, DuplexConnection};

        use crate::config::PeerConfig;

        let seen: std::sync::Arc<tokio::sync::Mutex<Option<Destination>>> =
            std::sync::Arc::new(tokio::sync::Mutex::new(None));
        let (client_end, mut wg_wire) = tokio::io::duplex(64 * 1024);
        let slot: std::sync::Arc<tokio::sync::Mutex<Option<tokio::io::DuplexStream>>> =
            std::sync::Arc::new(tokio::sync::Mutex::new(Some(client_end)));
        let dialer: DialFn = {
            let seen = Arc::clone(&seen);
            let slot = Arc::clone(&slot);
            Arc::new(move |dest: &Destination| {
                let seen = Arc::clone(&seen);
                let slot = Arc::clone(&slot);
                let dest = dest.clone();
                Box::pin(async move {
                    *seen.lock().await = Some(dest);
                    match slot.lock().await.take() {
                        Some(c) => Ok(Box::new(DuplexConnection::new(c)) as Box<dyn Connection>),
                        None => Err("unexpected second dial".to_string()),
                    }
                })
            })
        };

        let (sec_c, _) = {
            use boringtun::x25519::{PublicKey, StaticSecret};
            let secret_bytes: [u8; 32] = [0x77; 32];
            let secret = StaticSecret::from(secret_bytes);
            let public = PublicKey::from(&secret);
            (hex::encode(secret_bytes), hex::encode(public.as_bytes()))
        };
        let (_, pub_s) = {
            use boringtun::x25519::{PublicKey, StaticSecret};
            let secret_bytes: [u8; 32] = [0x88; 32];
            let secret = StaticSecret::from(secret_bytes);
            let public = PublicKey::from(&secret);
            (hex::encode(secret_bytes), hex::encode(public.as_bytes()))
        };
        let config = crate::config::DeviceConfig {
            secret_key: sec_c,
            endpoint: vec!["10.0.0.2/32".into()],
            peers: vec![PeerConfig {
                public_key: pub_s,
                endpoint: "203.0.113.9:51820".into(),
                ..Default::default()
            }],
            reserved: vec![7, 8, 9],
            ..Default::default()
        };

        let dial_fn = make_wireguard_dial_fn(
            config,
            None,
            Some(dialer),
            std::sync::Arc::new(xray_frame::PluginContext::for_plugin("wireguard")),
        );
        let conn = dial_fn(&udp_dest(53)).await.expect("dial through wireguard");

        // 用户 UDP 请求（XUDP 帧）→ UdpRelay → smoltcp → tx → WG 握手 init → dialed
        let mut frame = Vec::new();
        {
            let mut pw = PacketWriter::new(&mut frame, udp_dest(53), [0u8; 8]);
            pw.write_packet(b"q").expect("write frame");
        }
        let mut conn = conn;
        tokio::io::AsyncWriteExt::write_all(&mut conn, &frame).await.expect("write xudp frame");

        // mock「代理链」对端：dialer 收到 WG endpoint + XUDP 帧 target=endpoint
        let mut buf = vec![0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(10), wg_wire.read(&mut buf))
            .await
            .expect("timeout waiting wg packet on dialed conn")
            .expect("wire read");

        let dialed_dest = seen.lock().await.clone().expect("dialer was called");
        assert_eq!(
            dialed_dest.address(),
            &Address::from_ipv4_bytes([203, 0, 113, 9]),
            "dialer 以 WG peer endpoint 拨号"
        );
        assert_eq!(dialed_dest.port().value(), 51820);
        assert_eq!(dialed_dest.network(), Network::UDP);

        let pkt = PacketReader::new(std::io::Cursor::new(&buf[..n]))
            .read_packet()
            .expect("parse frame")
            .expect("one packet");
        let target = pkt.udp_target().expect("udp target");
        assert_eq!(
            target.address(),
            &Address::from_ipv4_bytes([203, 0, 113, 9]),
            "XUDP 帧 target = WG endpoint"
        );
        assert_eq!(target.port().value(), 51820);
        let data = pkt.data();
        assert!(
            matches!(data.first().map(|b| b & 0x07), Some(1..=4)),
            "WG 消息类型（握手/数据），got head: {:?}",
            &data[..data.len().min(4)]
        );
        assert_eq!(&data[1..4], &[7, 8, 9], "reserved 写入包头（Go bind.go:184-186）");
    }

    // ===== bd zw1t8 B③：握手期 RST 的有界重试 =====

    use std::sync::atomic::{AtomicBool, Ordering};

    /// TCP RST 标志位（`test_packets` 只导出 SYN / ACK）。
    const TCP_RST: u8 = 0x04;

    /// 假服务端看到的一只 SYN：client ISN 与 client 端口。
    struct SynSeen {
        isn: u32,
        port: u16,
    }

    /// client 侧栈（本端 10.0.0.2/32）；假服务端 = 10.0.0.1:80。
    fn client_stack() -> Arc<AsyncMutex<WgNetStack>> {
        use smoltcp::wire::{IpAddress, IpCidr, Ipv4Address};

        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 2)), 32);
        Arc::new(AsyncMutex::new(WgNetStack::new(&[local], 1420)))
    }

    /// 取出 client 栈此刻发出的全部 SYN。
    fn take_syns(stack: &mut WgNetStack) -> Vec<SynSeen> {
        use smoltcp::wire::{IpProtocol, Ipv4Packet, TcpPacket};

        stack.poll(smoltcp::time::Instant::now());
        stack
            .drain_tx()
            .into_iter()
            .filter_map(|pkt| {
                let v4 = Ipv4Packet::new_checked(&pkt).ok()?;
                if v4.next_header() != IpProtocol::Tcp {
                    return None;
                }
                let tcp = TcpPacket::new_checked(v4.payload()).ok()?;
                tcp.syn().then(|| SynSeen { isn: tcp.seq_number().0 as u32, port: tcp.src_port() })
            })
            .collect()
    }

    /// 假服务端：对第 `n` 只 SYN 按 `answer(n)` 回 SYN-ACK（`Some(服务端 ISN)`）或 RST|ACK
    /// （`None`）；`done` 置位后退出，返回见到的 SYN 数。
    async fn fake_server(
        netstack: Arc<AsyncMutex<WgNetStack>>,
        answer: impl Fn(usize) -> Option<u32>,
        done: Arc<AtomicBool>,
    ) -> usize {
        use crate::netstack::test_packets::{TCP_ACK, TCP_SYN, make_tcp_packet};

        let mut seen = 0;
        while !done.load(Ordering::SeqCst) {
            {
                let mut stack = netstack.lock().await;
                for syn in take_syns(&mut stack) {
                    seen += 1;
                    let (flags, seq) = match answer(seen) {
                        Some(server_isn) => (TCP_SYN | TCP_ACK, server_isn),
                        None => (TCP_RST | TCP_ACK, 0),
                    };
                    stack.ingest_rx(make_tcp_packet(
                        ([10, 0, 0, 1], 80),
                        ([10, 0, 0, 2], syn.port),
                        flags,
                        seq,
                        syn.isn + 1,
                    ));
                }
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        seen
    }

    fn server_addr() -> smoltcp::wire::IpAddress {
        smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(10, 0, 0, 1))
    }

    /// bd zw1t8 B③：握手期被回 RST 时有界重试——前 2 只 SYN 被 RST、第 3 只回 SYN-ACK ⇒
    /// 连接建立，且恰好发出 3 只 SYN。
    #[tokio::test]
    async fn connect_retries_bounded_times_on_handshake_rst() {
        let netstack = client_stack();
        let done = Arc::new(AtomicBool::new(false));
        let server = xray_common::testing::spawn(
            "fake-tcp-server",
            fake_server(Arc::clone(&netstack), |nth| (nth >= 3).then_some(7000), Arc::clone(&done)),
        );

        let handle = connect_tcp(&netstack, server_addr(), 80, &SystemClock)
            .await
            .expect("第 3 只 SYN 得到 SYN-ACK，连接建立");

        done.store(true, Ordering::SeqCst);
        assert_eq!(server.await.expect("fake server task"), 3, "首发 + 至多 2 次重试");
        assert_eq!(
            netstack.lock().await.with_tcp_socket(handle, |s| s.state()),
            tcp::State::Established
        );
    }

    /// 恒被 RST ⇒ 有界重试后报错（3 只 SYN 为止，不无限重试），错误串不变。
    #[tokio::test]
    async fn connect_gives_up_after_bounded_retries() {
        let netstack = client_stack();
        let done = Arc::new(AtomicBool::new(false));
        let server = xray_common::testing::spawn(
            "fake-tcp-server",
            fake_server(Arc::clone(&netstack), |_| None, Arc::clone(&done)),
        );

        let err = connect_tcp(&netstack, server_addr(), 80, &SystemClock)
            .await
            .expect_err("恒被 RST 必须失败");

        done.store(true, Ordering::SeqCst);
        assert_eq!(server.await.expect("fake server task"), 3, "3 只 SYN 后放弃");
        assert_eq!(err, "wireguard outbound: tcp connect timeout or failed");
    }

    /// 超时不是重试对象：服务端不应答 ⇒ 总时限到即报错，只发过 1 只 SYN。
    #[tokio::test]
    async fn connect_timeout_is_not_retried() {
        let clock = Arc::new(skeleton::clock::MockClock::new());
        let netstack = client_stack();
        let dial = {
            let netstack = Arc::clone(&netstack);
            let clock = Arc::clone(&clock);
            xray_common::testing::spawn("connect-with-mock-clock", async move {
                connect_tcp(&netstack, server_addr(), 80, clock.as_ref()).await
            })
        };

        // 先让 dial 跑起来发出首只 SYN，再把虚拟钟推过总时限；此后不再 poll 栈
        //（否则真实 RTO 到点 smoltcp 会自行重传 SYN，与连接重试无关）。
        let mut syns = 0;
        while syns == 0 {
            clock.advance(Duration::from_secs(1));
            tokio::task::yield_now().await;
            syns += take_syns(&mut *netstack.lock().await).len();
        }
        clock.advance(CONNECT_TIMEOUT + Duration::from_secs(1));
        assert_eq!(
            dial.await.expect("dial task"),
            Err("wireguard outbound: tcp connect timeout or failed".to_string())
        );
        assert_eq!(syns, 1, "超时路径不重试");
    }

    // ===== bd 2npn6：中继收尾必须回收 socket =====

    use crate::netstack::test_packets::{TCP_ACK, TCP_SYN, make_tcp_packet};

    /// 假对端 ISN（握手后发送序号从 ISN+1 起）。
    const PEER_ISN: u32 = 5000;

    /// 构造 IPv4 + TCP 定长头包（窗口可控；RX 侧不校验校验和）。
    fn make_tcp_packet_with_window(
        src: ([u8; 4], u16),
        dst: ([u8; 4], u16),
        flags: u8,
        seq: u32,
        ack: u32,
        window: u16,
    ) -> Vec<u8> {
        let mut pkt = make_tcp_packet(src, dst, flags, seq, ack);
        pkt[34..36].copy_from_slice(&window.to_be_bytes());
        pkt
    }

    /// 假对端：应答本端 tx 里的 TCP 段（SYN→SYN|ACK、FIN→FIN|ACK 或纯 ACK、
    /// 其余→ACK），按通告窗口限制本端发送速率，并记录收到的上行 payload 字节数。
    struct TestPeer {
        /// 假对端下一个发送序号。
        seq: u32,
        /// 通告窗口——小窗口 ⇒ 本端每次 poll 最多只能发 window 字节。
        window: u16,
        /// 是否用 FIN|ACK 应答本端 FIN（false ⇒ 本端停在 FinWait2 等对端 FIN）。
        answer_fin: bool,
        /// 上行首个数据字节序号（把段偏移换算成字节数）。
        data_start: Option<u32>,
        /// 已收到的上行 payload 字节数（取最大偏移，抵御重传/乱序）。
        received: usize,
    }

    impl TestPeer {
        fn new(window: u16, answer_fin: bool) -> Self {
            Self { seq: PEER_ISN + 1, window, answer_fin, data_start: None, received: 0 }
        }

        /// 一个周期：poll 一次、排空 tx、逐段应答。
        fn cycle(&mut self, stack: &mut WgNetStack) {
            use smoltcp::wire::{IpProtocol, Ipv4Packet, TcpPacket};

            stack.poll(smoltcp::time::Instant::now());
            for pkt in stack.drain_tx() {
                let Ok(v4) = Ipv4Packet::new_checked(&pkt) else { continue };
                if v4.next_header() != IpProtocol::Tcp {
                    continue;
                }
                let Ok(tcp) = TcpPacket::new_checked(v4.payload()) else { continue };
                let seq = tcp.seq_number().0 as u32;
                let payload_len = tcp.payload().len() as u32;
                if payload_len > 0 {
                    let start = *self.data_start.get_or_insert(seq);
                    let end = seq.wrapping_sub(start) as usize + payload_len as usize;
                    self.received = self.received.max(end);
                }
                let ack = seq + payload_len + u32::from(tcp.syn()) + u32::from(tcp.fin());
                let reply_seq = self.seq;
                let flags = if tcp.syn() {
                    self.seq = self.seq.wrapping_add(1);
                    TCP_SYN | TCP_ACK
                } else if tcp.fin() && self.answer_fin {
                    self.seq = self.seq.wrapping_add(1);
                    TCP_FIN | TCP_ACK
                } else {
                    TCP_ACK
                };
                stack.ingest_rx(make_tcp_packet_with_window(
                    ([10, 0, 0, 1], 80),
                    ([10, 0, 0, 2], tcp.src_port()),
                    flags,
                    reply_seq,
                    ack,
                    self.window,
                ));
            }
        }
    }

    /// 一边等待中继收尾、一边让假对端应答本端发出的段（`finish()` 的排空需要 ACK）。
    ///
    /// 合流 bd 2npn6 后，中继收尾不再「发 FIN 即返回」，而是等对端确认或超时——
    /// 用「不回应」的假对端等中继必然吃满 5s 上限（F4 形态）。
    async fn await_relay_with_peer_ack(
        netstack: &Arc<AsyncMutex<WgNetStack>>,
        peer: &mut TestPeer,
        relay: tokio::task::JoinHandle<()>,
        bound: Duration,
    ) {
        tokio::time::timeout(bound, async {
            while !relay.is_finished() {
                peer.cycle(&mut *netstack.lock().await);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            relay.await.expect("relay task must not panic");
        })
        .await
        .expect("中继收尾超时");
    }

    /// 建立一条已握手的 TCP 连接（10.0.0.2 → 10.0.0.1:80），返回 handle 与本端 endpoint。
    async fn establish_test_tcp(
        netstack: &Arc<AsyncMutex<WgNetStack>>,
        window: u16,
    ) -> (smoltcp::iface::SocketHandle, ([u8; 4], u16)) {
        use smoltcp::wire::{Ipv4Packet, TcpPacket};

        let mut stack = netstack.lock().await;
        let handle = stack.add_tcp_socket();
        stack.tcp_connect(handle, server_addr(), 80).expect("tcp connect");
        stack.poll(smoltcp::time::Instant::now());
        let syn = stack.drain_tx().pop().expect("SYN");
        let ip = Ipv4Packet::new_checked(&syn).expect("ipv4");
        let tcp = TcpPacket::new_checked(ip.payload()).expect("tcp");
        let local = ([10, 0, 0, 2], tcp.src_port());
        stack.ingest_rx(make_tcp_packet_with_window(
            ([10, 0, 0, 1], 80),
            local,
            TCP_SYN | TCP_ACK,
            PEER_ISN,
            tcp.seq_number().0 as u32 + 1,
            window,
        ));
        stack.poll(smoltcp::time::Instant::now());
        stack.with_tcp_socket(handle, |s| {
            assert_eq!(s.state(), smoltcp::socket::tcp::State::Established, "握手完成")
        });
        (handle, local)
    }

    /// 一轮 churn：建立 → 上行 `payload` → 用户侧 EOF → 假对端应答直到中继收尾。
    /// 返回 (中继是否在时限内结束, 假对端收到的上行字节数)。
    async fn churn_one(
        netstack: &Arc<AsyncMutex<WgNetStack>>,
        peer: &mut TestPeer,
        payload: &[u8],
    ) -> (bool, usize) {
        let (handle, _local) = establish_test_tcp(netstack, peer.window).await;
        let (mut client_to_relay, relay_from_client) = tokio::io::duplex(DUPLEX_BUF);
        let (relay_to_client, client_from_relay) = tokio::io::duplex(DUPLEX_BUF);
        let relay = xray_common::testing::spawn(
            "wg-tcp-relay-churn",
            TcpRelay {
                from_client: relay_from_client,
                to_client: relay_to_client,
                netstack: Arc::clone(netstack),
                handle,
            }
            .run(),
        );
        tokio::io::AsyncWriteExt::write_all(&mut client_to_relay, payload).await.expect("uplink");
        tokio::io::AsyncWriteExt::shutdown(&mut client_to_relay).await.expect("client EOF");

        for _ in 0..2000 {
            peer.cycle(&mut *netstack.lock().await);
            if relay.is_finished() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        drop(client_from_relay);
        let finished = if relay.is_finished() {
            relay.await.expect("relay task panicked");
            true
        } else {
            relay.abort();
            false
        };
        (finished, peer.received)
    }

    /// bd 2npn6 回归：中继收尾必须把 socket 从 SocketSet 移除（否则每条结束连接
    /// 遗留 2×64KiB 收发缓冲直到 driver 释放）。变异：注释掉 `finish` 末尾的
    /// `remove_socket` ⇒ 计数逐轮递增 ⇒ 本用例必红。
    #[tokio::test]
    async fn relay_close_reaps_socket_from_socket_set() {
        let netstack = client_stack();
        let baseline = netstack.lock().await.socket_count();
        for round in 0..3 {
            let mut peer = TestPeer::new(65535, true);
            let (finished, received) = churn_one(&netstack, &mut peer, b"churn").await;
            assert!(finished, "第 {round} 轮中继未按时收尾");
            assert_eq!(received, 5, "第 {round} 轮上行数据未被对端收全");
            assert_eq!(
                netstack.lock().await.socket_count(),
                baseline,
                "第 {round} 轮收尾后 socket 未移除"
            );
        }
    }

    /// bd 2npn6 F2 回归：收尾前必须把未 ACK 的上行数据发完——否则「close → poll 一次
    /// → 立即 remove」会把 tx 缓冲里的数据一起丢掉（对端只收到前缀）。
    ///
    /// 场景：假对端通告 1024B 小窗 ⇒ 本端每次 poll 最多发 1024B ⇒ 数据要多个轮次
    /// 才发得完；断言中继收尾（socket 被摘）时对端已收全 payload。
    /// 变异：把 `finish` 改成「close → poll 一次 → remove」⇒ 本用例必红。
    #[tokio::test]
    async fn relay_close_drains_unacked_payload_before_removing_socket() {
        const PAYLOAD: &[u8] = &[0x5Au8; 16 * 1024];

        let netstack = client_stack();
        let baseline = netstack.lock().await.socket_count();
        let mut peer = TestPeer::new(1024, true);
        let (finished, received) = churn_one(&netstack, &mut peer, PAYLOAD).await;

        assert!(finished, "中继未按时收尾");
        assert_eq!(
            received,
            PAYLOAD.len(),
            "收尾前上行数据未发完（立即 remove 会丢 tx 缓冲里的数据）"
        );
        assert_eq!(netstack.lock().await.socket_count(), baseline, "收尾后 socket 未移除");
    }

    /// bd 2npn6 F1 回归：排空超时（对端 ACK 我方 FIN 但自己不 FIN ⇒ 停在 FinWait2）
    /// 必须留痕 warn——「超时即丢残留数据」是静默降级，不得无声发生。
    #[tokio::test]
    async fn relay_close_drain_timeout_warns() {
        let capture = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let sink = Arc::clone(&capture);
        let guard = tracing::subscriber::set_default(WarnCapture(sink));
        tracing::callsite::rebuild_interest_cache();

        let netstack = client_stack();
        let baseline = netstack.lock().await.socket_count();
        let mut peer = TestPeer::new(65535, false);
        let (finished, _received) = churn_one(&netstack, &mut peer, b"churn").await;
        drop(guard);

        assert!(finished, "中继未在排空上限内收尾");
        let lines = capture.lock().join("\n");
        assert!(lines.contains("drain timeout"), "排空超时必须留痕 warn: {lines:?}");
        assert!(lines.contains("handle="), "warn 必须带 socket handle: {lines:?}");
        assert!(
            lines.contains("residual data may be dropped"),
            "warn 必须写明残留数据可能被丢弃: {lines:?}"
        );
        assert_eq!(netstack.lock().await.socket_count(), baseline, "收尾后 socket 未移除");
    }
}
