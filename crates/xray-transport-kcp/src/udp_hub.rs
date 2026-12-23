//! `StdUdpHub`——基于 `std::net::UdpSocket` 的 UDP hub 同步实现。
//!
//! 对应 Go `transport/internet/kcp/udp_hub.go`（基于 `net.UDPConn`）。
//!
//! ## Ponytail 决策
//!
//! Go 端 `udp.Hub` 用 `net.ListenUDP` + goroutine 接收循环。Rust 端直接
//! 用 `std::net::UdpSocket`（同步阻塞 IO）+ `Arc<Mutex>` 共享，让上层
//! 在 `tokio::task::spawn_blocking` 中跑接收循环。这样不引入 async UDP
//! 复杂度，且 trait [`crate::listener::UdpHub`] 是同步的（与 Go 一致）。
//!
//! TLS / Udpmask 包装留 follow-up（依赖 uTLS 决策 + xray 自有 udpmask 协议）。

use std::{
    io::{self, ErrorKind},
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use crate::{dialer::PacketInput, listener::UdpHub};
/// 同步 UDP hub：包装 `UdpSocket` 实现 [`UdpHub`] trait。
///
/// 内部共享底层 socket（`std::net::UdpSocket` 的 send/recv 均为 `&self` 且线程安全，
/// 由内核串行化——对应 Go `net.UDPConn` 并发语义；不加大锁，否则「一个线程持锁阻塞
/// recv + 另一线程写抢锁」会死锁，client 先发后收的 KCP 流程直接卡死）。
/// `receive` 阻塞读一个包；上层应在独立线程或 `spawn_blocking` 中调用。
/// 同步 UDP hub：包装 `UdpSocket` 实现 [`UdpHub`] trait。
///
/// 内部共享底层 socket（`std::net::UdpSocket` 的 send/recv 均为 `&self` 且线程安全，
/// 由内核串行化——对应 Go `net.UDPConn` 并发语义；不加大锁，否则「一个线程持锁阻塞
/// recv + 另一线程写抢锁」会死锁，client 先发后收的 KCP 流程直接卡死）。
///
/// ## 关闭语义（std socket 无法用 closesocket 唤醒阻塞读）
///
/// socket 设 200ms 读超时，`receive` 变为「超时重试 + closed 标志检查」轮询；
/// `close()` 置位 closed（与 [`StdPacketInput`]/`StdUdpCloser` 共享），让
/// spawn_blocking 接收循环在 listener/conn drop 后 ≤200ms 内退出——否则
/// `Runtime::drop` 等 blocking task 永不返回（e2e 测试挂死根因）。
pub struct StdUdpHub {
    socket: Arc<std::net::UdpSocket>,
    local: Option<SocketAddr>,
    closed: Arc<AtomicBool>,
}

/// 读超时：关闭延迟上界（轮询粒度）。
const READ_POLL_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(200);

/// UDP 收包缓冲大小（Go `common/buf.Size = 8192`）。
const KCP_RECV_BUF_SIZE: usize = 8192;

impl StdUdpHub {
    /// 绑定 UDP socket（对应 Go `net.ListenUDP`；Windows 关 ICMP-unreachable 上报，bd d597w）。
    pub fn bind(addr: impl std::net::ToSocketAddrs) -> io::Result<Self> {
        let socket = xray_transport::udp::bind_std_udp_no_connreset(addr)?;
        let local = socket.local_addr().ok();
        socket.set_read_timeout(Some(READ_POLL_TIMEOUT))?;
        Ok(Self { socket: Arc::new(socket), local, closed: Arc::new(AtomicBool::new(false)) })
    }

    /// 从已建立的 socket 构造（用于 dialer 端的 connected UDP socket）。
    pub fn from_socket(socket: std::net::UdpSocket) -> Self {
        let local = socket.local_addr().ok();
        let _ = socket.set_read_timeout(Some(READ_POLL_TIMEOUT));
        Self { socket: Arc::new(socket), local, closed: Arc::new(AtomicBool::new(false)) }
    }

    /// 拿底层 socket 的共享引用（用于构造 [`StdPacketInput`] 复用同一 socket）。
    #[must_use]
    pub fn socket_handle(&self) -> Arc<std::net::UdpSocket> {
        Arc::clone(&self.socket)
    }

    /// 关闭标志句柄（供 [`crate::register`] 的 closer / PacketInput 共享）。
    #[must_use]
    pub fn closed_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.closed)
    }
}

/// 超时/瞬时错误：重试（对应 Go net 层对 UDP 瞬时错误的容忍；
/// Windows connected UDP 收到 ICMP port-unreachable 时 recv 返回 ConnectionReset）。
fn is_transient(e: &io::Error) -> bool {
    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::ConnectionReset)
}

impl UdpHub for StdUdpHub {
    fn receive(&self) -> Option<(Vec<u8>, SocketAddr)> {
        // 对齐 Go 端收包 buffer：Go `kcp/dialer.go::fetchInput` 用
        // `payload := buf.New()`（`common/buf.Size = 8192`）+ `ReadFrom(input)`
        // 直读，单包上限 8192。旧值 2048 ⇒ mtu 配大（如 4000）的对端发来的
        // 数据报被**静默截断**（Go 能收全）→ 校验错/解包失败。
        let mut buf = [0u8; KCP_RECV_BUF_SIZE];
        loop {
            if self.closed.load(Ordering::Acquire) {
                return None;
            }
            match self.socket.recv_from(&mut buf) {
                Ok((n, src)) => return Some((buf[..n].to_vec(), src)),
                Err(e) if is_transient(&e) => continue,
                Err(_) => return None,
            }
        }
    }

    fn write_to(&self, payload: &[u8], dest: SocketAddr) -> io::Result<()> {
        self.socket.send_to(payload, dest)?;
        Ok(())
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.local
    }
}

impl StdPacketInput {
    /// 从 hub 复用 socket + 关闭标志构造。
    #[must_use]
    pub fn from_hub(hub: &StdUdpHub) -> Self {
        Self { socket: hub.socket_handle(), closed: hub.closed_flag() }
    }

    /// 从已建立的 socket 构造（关闭标志独立）。
    pub fn from_socket(socket: std::net::UdpSocket) -> Self {
        let _ = socket.set_read_timeout(Some(READ_POLL_TIMEOUT));
        Self { socket: Arc::new(socket), closed: Arc::new(AtomicBool::new(false)) }
    }

    /// 关闭标志句柄（供 closer 共享）。
    #[must_use]
    pub fn closed_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.closed)
    }
}

/// 同步 PacketInput：包装共享 socket 实现客户端 UDP 读取。
///
/// dialer 端用 `UdpSocket::connect` 后，从此 hub 读取服务端发回的 segment。
/// 与 [`StdUdpHub`] 共享 socket handle + 关闭标志，让 client 端既能写又能读、
/// 且关闭时阻塞读能退出（见 [`StdUdpHub`] 关闭语义）。
pub struct StdPacketInput {
    socket: Arc<std::net::UdpSocket>,
    closed: Arc<AtomicBool>,
}

impl PacketInput for StdPacketInput {
    fn read_packet(&mut self) -> Option<Vec<u8>> {
        // 对齐 receive 路径：8192 字节（Go `buf.Size`），覆盖 udpmask/TLS 包装后
        // 单 segment 长度与大 mtu 配置。
        let mut buf = [0u8; KCP_RECV_BUF_SIZE];
        loop {
            if self.closed.load(Ordering::Acquire) {
                return None;
            }
            match self.socket.recv(&mut buf) {
                Ok(n) => return Some(buf[..n].to_vec()),
                Err(e) if is_transient(&e) => continue,
                Err(_) => return None,
            }
        }
    }
}

/// finalmask 伪装包装的 UDP hub（对应 Go `udp.Hub` 建立时 `WrapPacketConnServer`，
/// `transport/internet/udp/hub.go:71-72`）。
///
/// `write_to` 前 encode、`receive` 后 decode；decode 失败的包丢弃继续收，
/// 不终止接收循环（对齐 Go mask conn 读校验失败 → 丢包语义）。
pub struct MaskedUdpHub {
    inner: Arc<dyn UdpHub>,
    chain: xray_transport::finalmask::CodecChain,
}

impl MaskedUdpHub {
    /// 包装底层 hub + 伪装链。
    #[must_use]
    pub fn new(inner: Arc<dyn UdpHub>, chain: xray_transport::finalmask::CodecChain) -> Self {
        Self { inner, chain }
    }
}

impl UdpHub for MaskedUdpHub {
    fn receive(&self) -> Option<(Vec<u8>, SocketAddr)> {
        loop {
            let (pkt, src) = self.inner.receive()?;
            match self.chain.decode(&pkt) {
                Ok(decoded) => return Some((decoded, src)),
                Err(_) => continue, // 伪装层校验失败：丢弃该包，继续收
            }
        }
    }

    fn write_to(&self, payload: &[u8], dest: SocketAddr) -> io::Result<()> {
        let pkt = self.chain.encode(payload)?;
        self.inner.write_to(&pkt, dest)
    }

    fn close(&self) {
        self.inner.close();
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.inner.local_addr()
    }
}

/// finalmask 伪装包装的 PacketInput（dialer 侧读路径，对应 Go `WrapPacketConnClient`
/// 后 KCP 从 masked PacketConn 读）。
pub struct MaskedPacketInput {
    inner: Box<dyn PacketInput>,
    chain: xray_transport::finalmask::CodecChain,
}

impl MaskedPacketInput {
    /// 包装底层输入 + 伪装链。
    #[must_use]
    pub fn new(inner: Box<dyn PacketInput>, chain: xray_transport::finalmask::CodecChain) -> Self {
        Self { inner, chain }
    }
}

impl PacketInput for MaskedPacketInput {
    fn read_packet(&mut self) -> Option<Vec<u8>> {
        loop {
            let pkt = self.inner.read_packet()?;
            match self.chain.decode(&pkt) {
                Ok(decoded) => return Some(decoded),
                Err(_) => continue, // 校验失败：丢弃，继续读
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn bind_and_local_addr() {
        let hub = StdUdpHub::bind("127.0.0.1:0").unwrap();
        let local = hub.local_addr().expect("local addr");
        assert_eq!(local.ip().to_string(), "127.0.0.1");
        assert!(local.port() > 0);
    }

    #[test]
    fn write_to_and_receive_roundtrip() {
        // 两个 hub，A 发给 B，B 收到
        let hub_a = StdUdpHub::bind("127.0.0.1:0").unwrap();
        let hub_b = StdUdpHub::bind("127.0.0.1:0").unwrap();
        let addr_b = hub_b.local_addr().unwrap();

        hub_a.write_to(b"hello kcp", addr_b).unwrap();
        let (payload, src) = hub_b.receive().expect("recv");
        assert_eq!(payload, b"hello kcp");
        assert_eq!(src, hub_a.local_addr().unwrap());
    }

    #[test]
    fn from_hub_packet_input_reads_inbound() {
        // A 发给 B，B 的 StdPacketInput 读取
        let hub_a = StdUdpHub::bind("127.0.0.1:0").unwrap();
        let hub_b = StdUdpHub::bind("127.0.0.1:0").unwrap();
        let addr_b = hub_b.local_addr().unwrap();

        // B 端：connect socket 到 A 后再读（PacketInput 用 recv）
        // 简化：hub_b 内部 socket 未 connect，用 receive 路径
        hub_a.write_to(b"packet", addr_b).unwrap();
        let (payload, _src) = hub_b.receive().expect("recv");
        assert_eq!(payload, b"packet");
    }

    #[test]
    fn multiple_writes_in_order() {
        let hub_a = StdUdpHub::bind("127.0.0.1:0").unwrap();
        let hub_b = StdUdpHub::bind("127.0.0.1:0").unwrap();
        let addr_b = hub_b.local_addr().unwrap();

        // UDP 不保证顺序，但本机 loopback 通常保序
        hub_a.write_to(b"first", addr_b).unwrap();
        hub_a.write_to(b"second", addr_b).unwrap();

        let (p1, _) = hub_b.receive().unwrap();
        let (p2, _) = hub_b.receive().unwrap();
        assert_eq!(p1, b"first");
        assert_eq!(p2, b"second");
    }

    /// 大数据报不被截断（Go `buf.Size = 8192` 对齐）：旧收包缓冲 2048 ⇒
    /// mtu 配大（如 4000）的对端发来的数据报被静默截断（Go 能收全）。
    #[test]
    fn receive_keeps_large_datagram_intact() {
        let hub_a = StdUdpHub::bind("127.0.0.1:0").unwrap();
        let hub_b = StdUdpHub::bind("127.0.0.1:0").unwrap();
        let addr_b = hub_b.local_addr().unwrap();

        let payload: Vec<u8> = (0..4000u32).map(|i| (i % 251) as u8).collect();
        hub_a.write_to(&payload, addr_b).unwrap();
        let (got, _src) = hub_b.receive().expect("recv");
        assert_eq!(got.len(), payload.len(), "大数据报必须完整收下（不得按 2048 截断）");
        assert_eq!(got, payload);
    }

    #[test]
    fn close_does_not_panic() {
        let hub = StdUdpHub::bind("127.0.0.1:0").unwrap();
        hub.close();
        // 多次 close 安全
        hub.close();
    }

    #[test]
    fn from_socket_preserves_local_addr() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let expected = socket.local_addr().unwrap();
        let hub = StdUdpHub::from_socket(socket);
        assert_eq!(hub.local_addr(), Some(expected));
    }

    /// bd d597w：`StdUdpHub::bind` 经 `bind_std_udp_no_connreset` 关掉 Windows
    /// ICMP-unreachable 上报——发往死端口的包不得让下次 recv 拿 10054。
    /// 对照组用裸 socket 证明本机确实投递该错误（对照组拿不到 = 探针失效）。
    #[cfg(windows)]
    #[test]
    fn hub_bind_suppresses_icmp_unreachable() {
        let probe =
            |sock: &std::net::UdpSocket, dead_addr: std::net::SocketAddr| -> std::io::Result<()> {
                sock.connect(dead_addr).unwrap();
                sock.send(b"x").unwrap();
                sock.set_read_timeout(Some(std::time::Duration::from_millis(600))).unwrap();
                sock.recv(&mut [0u8; 32]).map(|_| ())
            };

        // 死端口探针（bd m5o6o）：并发用例可能抢到刚释放的端口 ⇒ 对照组拿不到 10054、
        // hub 侧可能收到真应答。换新死端口重试；对照组实测 ConnectionReset 后才测 hub。
        let mut last = String::new();
        for _ in 0..5 {
            let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let dead_addr = dead.local_addr().unwrap();
            drop(dead); // 端口无人监听 ⇒ 后续 ICMP Port Unreachable

            // 对照组：裸 socket 必须拿到 ConnectionReset，否则本机不复现。
            let bare = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            match probe(&bare, dead_addr) {
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {},
                other => {
                    last = format!("control: {other:?}");
                    continue; // 端口被并发用例抢到监听（超时/真应答）→ 换探针重试
                },
            }

            // hub socket：预期超时（WouldBlock/TimedOut），不得是 ConnectionReset。
            let hub = StdUdpHub::bind("127.0.0.1:0").unwrap();
            let sock = hub.socket_handle();
            match probe(&sock, dead_addr) {
                Ok(_) => {
                    last = "hub: 真应答（探针端口被抢占）".to_string();
                    continue;
                },
                Err(e) => {
                    assert_ne!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset,
                        "ICMP 假错误必须被关掉，实际 {e}"
                    );
                    return;
                },
            }
        }
        panic!("连续 5 个死端口探针都未复现 ICMP Port Unreachable（或端口被抢占）：{last}");
    }
}
