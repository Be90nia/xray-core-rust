//! 用户态栈 socket 桥（server/client 共用；wireguard `inbound.rs::WgTcpRelay`
//! / `dispatcher.rs::UdpRelay` 同构形态——crate 内单份，禁第二副本）。
//!
//! udf 判定：含 dispatcher/XUDP 语义（Xray 方向件），不进 udf；跨 crate 公共
//! 提炼归 `xray-app-dispatcher`（需其引入 smoltcp——依赖方向归 PM 裁决，
//! 见 crate 文档）。

use std::{sync::Arc, task::Waker, time::Duration};

use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    sync::{Mutex as AsyncMutex, Notify},
};
use xray_frame::ipstack::PacketStack;

/// duplex 缓冲（wireguard DUPLEX_BUF 同值）。
pub(crate) const DUPLEX_BUF: usize = 64 * 1024;

/// 协议定时器等待上限：防极端 `poll_at` 溢出 tokio 定时器轮（正常 RTO / 延迟
/// ACK 为秒级，远低于此）。
const MAX_PROTOCOL_WAIT: Duration = Duration::from_secs(60);

/// 事件等待下限：`poll_delay` 返回 `Some(ZERO)`（smoltcp `PollAt::Now`，全量
/// poll 后正常不出现）时收敛到 1 ms，避免等待退化为忙等。
const MIN_PROTOCOL_WAIT: Duration = Duration::from_millis(1);

/// smoltcp per-socket 事件 → tokio 唤醒桥（与 wireguard `dispatcher::SocketWakes`
/// 同构：`Notify` permit 消除「事件先于 await」的丢唤醒窗）。
pub(crate) struct SocketWakes {
    /// 下行数据到达 / socket 关闭。
    rx: Arc<Notify>,
    /// tx 缓冲腾出空间 / socket 关闭。
    tx: Arc<Notify>,
    rx_waker: Waker,
    tx_waker: Waker,
}

/// 包 `Notify` 的 waker：smoltcp 在栈锁内同步调用，只做非阻塞通知。
struct NotifyWaker(Arc<Notify>);

impl std::task::Wake for NotifyWaker {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }
}

impl SocketWakes {
    fn new() -> Self {
        let (rx, rx_waker) = notify_waker();
        let (tx, tx_waker) = notify_waker();
        Self { rx, tx, rx_waker, tx_waker }
    }
}

/// 新建一对 `Notify` + 桥接它的 waker（UDP 泵 / TCP 中继共用）。
pub(crate) fn notify_waker() -> (Arc<Notify>, Waker) {
    let notify = Arc::new(Notify::new());
    let waker = Waker::from(Arc::new(NotifyWaker(Arc::clone(&notify))));
    (notify, waker)
}

/// 下一次协议定时器需轮询的 tokio 截止时刻；`None` = 无定时器（纯事件驱动）。
///
/// 调用时机：刚在栈锁内 [`PacketStack::poll`] 完。把固定 5 ms 轮询换成
/// smoltcp 自己给出的 `poll_delay`（重传 / 延迟 ACK / TIME-WAIT）：空闲连接
/// 无定时器 ⇒ 零唤醒。
pub(crate) fn next_protocol_deadline(stack: &mut PacketStack) -> Option<tokio::time::Instant> {
    let delay = stack.poll_delay(smoltcp::time::Instant::now())?;
    let wait = delay.clamp(MIN_PROTOCOL_WAIT, MAX_PROTOCOL_WAIT);
    Some(tokio::time::Instant::now() + wait)
}

/// smoltcp TCP socket ↔ tokio duplex 中继（server inbound / client outbound
/// 两个方向共用——socket handle 语义对称）。
pub(crate) struct StackTcpRelay {
    /// duplex 的"远端"读半（用户/链路侧 → socket）。
    pub(crate) from_client: tokio::io::DuplexStream,
    /// duplex 的"远端"写半（socket → 用户/链路侧）。
    pub(crate) to_client: tokio::io::DuplexStream,
    /// 用户态栈。
    pub(crate) stack: Arc<AsyncMutex<PacketStack>>,
    /// 已 accept/connect 的 smoltcp TCP socket handle。
    pub(crate) handle: smoltcp::iface::SocketHandle,
}

impl StackTcpRelay {
    /// 运行中继循环直到 socket 关闭或链路断。
    ///
    /// 事件/deadline 驱动（GH #205）：无 5 ms 定时轮询——等 duplex 可读、
    /// smoltcp socket 下行事件（rx waker）、协议定时器 deadline（重传 / 延迟
    /// ACK 等）三者之一；空闲连接零唤醒。
    pub(crate) async fn run(mut self) {
        // 关 Nagle（对齐 Go 轻量栈/tcp_nodelay）：smoltcp 缺省会扣住窗口尾部的
        // 零头段，等对端延迟 ACK（10ms 定时器，Windows 上还要落到 15.6ms 节拍），
        // 每个 16 KiB 中转块都白等一次 ACK；Go 栈无此等待。
        {
            let mut stack = self.stack.lock().await;
            stack.with_tcp_socket(self.handle, |s| s.set_nagle_enabled(false));
        }
        let wake = SocketWakes::new();
        // 上下行 scratch 循环外复用（bd m6pkl-N6：空转期零分配）。
        let mut user_buf = vec![0u8; 8192];
        let mut down_buf = vec![0u8; 8192];
        loop {
            // 先排空接收侧（同时注册 rx waker：注册恒在等待之前）。
            let (closed, deadline) = self.recv_from_stack(&mut down_buf, &wake).await;
            if closed {
                let _ = self.to_client.shutdown().await;
                self.finish().await;
                return;
            }
            let read = match deadline {
                Some(dl) => tokio::select! {
                    r = self.from_client.read(&mut user_buf) => Some(r),
                    _ = wake.rx.notified() => None,
                    _ = tokio::time::sleep_until(dl) => None,
                },
                None => tokio::select! {
                    r = self.from_client.read(&mut user_buf) => Some(r),
                    _ = wake.rx.notified() => None,
                },
            };
            let Some(result) = read else { continue };
            match result {
                Ok(0) | Err(_) => {
                    self.finish().await;
                    return;
                },
                Ok(n) => {
                    if self.send_to_stack(&user_buf[..n], &mut down_buf, &wake).await {
                        let _ = self.to_client.shutdown().await;
                        self.finish().await;
                        return;
                    }
                },
            }
        }
    }

    /// 发送数据到 smoltcp socket（循环写满——`send_slice` 只接受当前空闲空间，
    /// 缓冲满释放锁等待 ACK 腾位；单次丢弃会让下行在 64KB 处截断——票 gmhe 同源）。
    ///
    /// 等待发送空间期间同步排空接收侧（`recv_from_stack`）：停收会让接收环堆满
    /// ⇒ 向对端通告零窗口 ⇒ 双向背压下互锁（wireguard `TcpRelay` 同款修法）。
    /// 返回 true = 排空期间连接已关闭（调用方 shutdown + finish）。
    async fn send_to_stack(
        &mut self,
        mut data: &[u8],
        scratch: &mut [u8],
        wake: &SocketWakes,
    ) -> bool {
        while !data.is_empty() {
            let (written, active, deadline) = {
                let mut stack = self.stack.lock().await;
                stack.poll(smoltcp::time::Instant::now());
                let (written, active) = stack.with_tcp_socket(self.handle, |s| {
                    // 先注册再试写：缓冲仍满时对端 ACK 腾出空间即唤醒，不必干等一拍。
                    s.register_send_waker(&wake.tx_waker);
                    let written = if s.may_send() { s.send_slice(data).unwrap_or(0) } else { 0 };
                    (written, s.is_active())
                });
                stack.poll(smoltcp::time::Instant::now());
                let deadline = next_protocol_deadline(&mut stack);
                (written, active, deadline)
            };
            data = &data[written..];
            if data.is_empty() {
                break;
            }
            if !active {
                // 对端已复位/关闭：残余无处可去，交回 run 循环顶部收尾（先排空残留 rx）。
                return false;
            }
            // 等发送空间期间也必须收包（避免零窗口互锁）；排空发现关闭立即收尾。
            if self.recv_from_stack(scratch, wake).await.0 {
                return true;
            }
            match deadline {
                Some(dl) => {
                    tokio::select! {
                        _ = wake.tx.notified() => {},
                        _ = tokio::time::sleep_until(dl) => {},
                    }
                },
                None => wake.tx.notified().await,
            }
        }
        false
    }

    /// 从 smoltcp socket 接收 → duplex，循环排空当前接收缓冲。
    ///
    /// 返回 `(closed, 下一次协议 deadline)`：`closed` = socket 已关闭且无数据；
    /// 每轮在栈锁内先注册 rx waker 再取数（注册恒在等待之前，无丢唤醒窗）。
    async fn recv_from_stack(
        &mut self,
        scratch: &mut [u8],
        wake: &SocketWakes,
    ) -> (bool, Option<tokio::time::Instant>) {
        loop {
            let (recv_len, closed, deadline) = {
                let mut stack = self.stack.lock().await;
                stack.poll(smoltcp::time::Instant::now());
                let (n, closed) = stack.with_tcp_socket(self.handle, |s| {
                    // EOF 判据 = `may_recv()`（smoltcp：Established/FinWait* 或
                    // rx_buffer 非空为真）。对端 FIN 后 socket 进 CloseWait——
                    // `is_active()` 在该态恒 true，拿它判 EOF 会把「对端已关」挂死
                    // 成永久等待（L2 e2e 1MiB 往返实锤：数据 1.6s 全到、EOF 永不
                    // 传播）。缓冲非空时 may_recv 仍真 → 先读尽数据，空 + CloseWait
                    // 才报关闭，恰好是「读满再 EOF」的 TCP 半关语义。
                    s.register_recv_waker(&wake.rx_waker);
                    let n = if s.may_recv() { s.recv_slice(scratch).unwrap_or(0) } else { 0 };
                    (n, !s.may_recv())
                });
                // 出队腾出接收窗 → 再 poll 一次把窗口更新送上线，并取协议 deadline。
                stack.poll(smoltcp::time::Instant::now());
                let deadline = next_protocol_deadline(&mut stack);
                (n, closed, deadline)
            };
            if recv_len > 0 {
                // 数据已从 smoltcp recv 缓冲 dequeue，半途 partial write = 丢数据；
                // write_all 阻塞即背压（duplex 满 → smoltcp 接收窗收窄 → 对端节流）。
                if self.to_client.write_all(&scratch[..recv_len]).await.is_err() {
                    return (true, None);
                }
                continue; // 继续排空（可能还有缓冲数据）
            }
            return (closed, deadline);
        }
    }

    /// 关闭 socket 并等 FIN 排空（关闭后继续 poll 直到 FIN 确认或超时——
    /// ACK 撞无主 socket 回 RST 会截断大响应）。socket 状态 waker + 协议
    /// deadline 驱动，不按固定节拍轮询。
    async fn finish(&self) {
        {
            let mut stack = self.stack.lock().await;
            stack.with_tcp_socket(self.handle, |s| s.close());
        }
        let timeout_at = xray_frame::compat::clock().now_instant() + Duration::from_millis(500);
        let (wake, waker) = notify_waker();
        loop {
            let (active, deadline) = {
                let mut stack = self.stack.lock().await;
                stack.poll(smoltcp::time::Instant::now());
                let active = stack.with_tcp_socket(self.handle, |s| {
                    s.register_recv_waker(&waker);
                    s.is_active()
                });
                let deadline = next_protocol_deadline(&mut stack);
                (active, deadline)
            };
            if !active || xray_frame::compat::clock().now_instant() >= timeout_at {
                let mut stack = self.stack.lock().await;
                stack.remove_socket(self.handle);
                break;
            }
            let remaining =
                timeout_at.saturating_duration_since(xray_frame::compat::clock().now_instant());
            let now = tokio::time::Instant::now();
            let wait =
                deadline.map_or(remaining, |dl| dl.saturating_duration_since(now).min(remaining));
            tokio::select! {
                _ = wake.notified() => {},
                _ = tokio::time::sleep(wait) => {},
            }
        }
    }
}

/// smoltcp UDP socket 绑定临时端口（1024-65535 随机，冲突重试；`bind(0)` 被
/// smoltcp 拒绝——Go `DialUDPAddrPort(AddrPort{}, ...)` 随机端口语义手动实现）。
/// 16 次全失败返回 `false`（调用方按 socket 不可用处置）。
pub(crate) fn bind_ephemeral(sock: &mut smoltcp::socket::udp::Socket<'static>) -> bool {
    use rand::Rng;
    for _ in 0..16 {
        #[allow(deprecated)] // 存量清零批次
        let port: u16 = rand::thread_rng().gen_range(1024..65535);
        if sock.bind(port).is_ok() {
            return true;
        }
    }
    false
}

/// Destination（仅 IP）→ smoltcp IpEndpoint；Domain 返回 None。
pub(crate) fn destination_to_endpoint(
    dest: &xray_common::net::destination::Destination,
) -> Option<smoltcp::wire::IpEndpoint> {
    use xray_common::net::address::Address;
    let addr = match dest.address() {
        Address::IPv4(v4) => smoltcp::wire::IpAddress::Ipv4(
            #[allow(clippy::incompatible_msrv)] // 工作区实际工具链新于 MSRV=1.85，该 API 受控使用
            smoltcp::wire::Ipv4Address::from(v4.octets()),
        ),
        Address::IPv6(v6) => smoltcp::wire::IpAddress::Ipv6(
            #[allow(clippy::incompatible_msrv)] // 工作区实际工具链新于 MSRV=1.85，该 API 受控使用
            smoltcp::wire::Ipv6Address::from(v6.octets()),
        ),
        Address::Domain(_) => return None,
    };
    Some(smoltcp::wire::IpEndpoint { addr, port: dest.port().value() })
}

/// smoltcp IpEndpoint → Destination（UDP）。
pub(crate) fn endpoint_to_destination(
    ep: &smoltcp::wire::IpEndpoint,
) -> Option<xray_common::net::destination::Destination> {
    use xray_common::net::{address::Address, port::Port};
    let address = match ep.addr {
        smoltcp::wire::IpAddress::Ipv4(v4) => Address::IPv4(std::net::Ipv4Addr::from(v4.octets())),
        smoltcp::wire::IpAddress::Ipv6(v6) => Address::IPv6(std::net::Ipv6Addr::from(v6.octets())),
    };
    Some(xray_common::net::destination::Destination::new(
        address,
        Port::new(ep.port),
        xray_common::net::network::Network::UDP,
    ))
}

/// 等待 smoltcp TCP socket 连接建立（事件/协议 deadline 驱动，最多 5 秒；
/// 判据对齐 wireguard `dispatcher.rs::wait_tcp_connected`：必须 `Established`
/// 才算连上；时间源 = compat clock 端口）。
pub(crate) async fn wait_tcp_connected(
    stack: &Arc<AsyncMutex<PacketStack>>,
    handle: smoltcp::iface::SocketHandle,
) -> bool {
    let timeout_at = xray_frame::compat::clock().now_instant() + Duration::from_secs(5);
    let (wake, waker) = notify_waker();
    loop {
        let (state, deadline) = {
            let mut s = stack.lock().await;
            s.poll(smoltcp::time::Instant::now());
            let state = s.with_tcp_socket(handle, |sock| {
                sock.register_recv_waker(&waker);
                sock.state()
            });
            let deadline = next_protocol_deadline(&mut s);
            (state, deadline)
        };
        // bd anygg G4：`is_open()` 对 SynSent 也返回 true（state != Closed 即真），
        // 拿它判「已连接」会把握手中的半开当成功（数据写入 send_slice 恒 0）。
        // 必须 `Established` 才返回 true；Closed/CloseWait = 对端已断/已关。
        if state == smoltcp::socket::tcp::State::Established {
            return true;
        }
        if state == smoltcp::socket::tcp::State::Closed
            || state == smoltcp::socket::tcp::State::CloseWait
            || xray_frame::compat::clock().now_instant() >= timeout_at
        {
            return false;
        }
        let remaining =
            timeout_at.saturating_duration_since(xray_frame::compat::clock().now_instant());
        let now = tokio::time::Instant::now();
        let wait =
            deadline.map_or(remaining, |dl| dl.saturating_duration_since(now).min(remaining));
        tokio::select! {
            _ = wake.notified() => {},
            _ = tokio::time::sleep(wait) => {},
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 关闭收尾必须从 SocketSet 摘除 socket（释放 2×64 KiB 缓冲，防每连接泄漏）。
    #[tokio::test]
    async fn finish_removes_socket_from_socket_set() {
        let cidrs = [smoltcp::wire::IpCidr::new(
            smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(198, 18, 0, 2)),
            32,
        )];
        let stack = Arc::new(AsyncMutex::new(PacketStack::new(&cidrs, 1280)));
        let handle = stack.lock().await.add_tcp_socket();
        assert_eq!(stack.lock().await.socket_count(), 1);
        let (from_client, _keep_client_end) = tokio::io::duplex(1024);
        let (to_client, _keep_read_end) = tokio::io::duplex(1024);
        let relay = StackTcpRelay { from_client, to_client, stack: Arc::clone(&stack), handle };
        relay.finish().await;
        assert_eq!(stack.lock().await.socket_count(), 0, "finish 必须摘除 socket");
    }

    /// G4 半开误报回归：SynSent（SYN 已发、握手未完成）不得被判「已连接」。
    /// 旧实现用 `is_open()`（state != Closed 即真）在 SynSent **立即**返回 true；
    /// 修复后必须等 Established——无对端应答的栈永远停在 SynSent，短窗超时即证。
    #[tokio::test]
    async fn syn_sent_is_not_reported_connected() {
        let cidrs = [smoltcp::wire::IpCidr::new(
            smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(198, 18, 0, 2)),
            32,
        )];
        let stack = Arc::new(AsyncMutex::new(PacketStack::new(&cidrs, 1280)));
        let handle = stack.lock().await.add_tcp_socket();
        let dst = smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(10, 0, 0, 1));
        {
            let mut s = stack.lock().await;
            s.tcp_connect(handle, dst, 80).expect("connect must queue SYN");
        }
        let reported =
            tokio::time::timeout(Duration::from_millis(300), wait_tcp_connected(&stack, handle))
                .await;
        assert!(
            reported.is_err(),
            "SynSent must not be reported as connected (half-open false positive)"
        );
    }
}
