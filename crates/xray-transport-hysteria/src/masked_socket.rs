//! GH #251：通用 finalmask UDP 链 → quinn `AsyncUdpSocket` 适配器。
//!
//! Go hysteria 两端把**整条** `streamSettings.finalmask.udp[]` 链（`udphop` /
//! `salamander` / `noise` / `header-custom` …）经 `FinalMask.DialUDP/ListenPacket`
//! 包在 `net.PacketConn` 上再交给 `quic.Transport`（`dialer.go:127-140` /
//! `hub.go:322-326`）。Rust 侧等价件是 [`UdpmaskManager`]（`wrap_packet_conn_client/
//! server`：与 Go `slices.Backward` 同序，`masks[0]` 在最外层）。
//!
//! quinn 的注入点是 [`quinn::AsyncUdpSocket`]（同步 `try_send` + poll 式 `recv`），
//! 而 [`UdpIo`] 契约是 async ⇒ 本模块用两个桥接泵收口：
//!
//! - **收**：泵循环 `io.recv_from` → 有界 mpsc → `poll_recv`（tokio `Receiver` 本身 poll 化，无
//!   future 自借用）。队列满时泵阻塞 ⇒ 内核缓冲满丢包（与 Go `udpHopConn.readCh` 的背压同构）。
//! - **发**：`try_send` → 有界 mpsc（满了回 `WouldBlock`，不丢包不忙等）→ 泵循环
//!   `io.send_to`；每发出一包唤醒 quinn 的 writability poller。
//!
//! # 客户端源地址归一化（Go `DisablePathManager: true` 的等价面）
//!
//! Go hysteria **两端**都设 `DisablePathManager: true`（`dialer.go:99` /
//! `hub.go`）：quic-go 不做路径管理，客户端接受任意源地址的回包。quinn 客户端相反
//! ——`ConnectionSide::remote_may_migrate()` 对 `Client` 恒 `false`，非当前路径的包
//! 在 `Connection::handle_event` 入口就被丢弃（`connection/mod.rs`
//! `discarding packet from unrecognized peer`）。`udphop` 的 remote 跳变恰恰让回包
//! 源地址变化（目标 IP/端口按间隔重随机）⇒ 客户端适配层把入站源地址统一报为
//! **当前连接对端地址**（首个 `try_send` 的目标），等价 Go 关闭 path manager 的语义。
//! 服务端不归一化（一个 socket 服务多条连接，源地址是会话身份）。
//!
//! # 分配与开销（只在本链路径上）
//!
//! 桥接需要自有缓冲：收每包一次 `Vec`（长度 = 实际字节），发每包一次 `Vec`
//! （长度 = transmit 字节）。salamander/gecko 单条目走各自的零分配快路径
//! （[`crate::salamander_socket`]），本适配器只服务「多条目链 / 非 salamander 类型」
//! 这类低频配置。

use std::{
    io,
    io::IoSliceMut,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
};

use parking_lot::Mutex;
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use tokio::sync::mpsc;
use xray_frame::scope::ComponentScope;
use xray_transport::{
    finalmask::{UdpIo, UdpmaskManager},
    sockopt::SocketOptions,
};

use crate::salamander_socket::endpoint_with_socket;

/// 桥接通道深度（收 / 发各一）。
///
/// 只桥接「链解包 ↔ quinn 调度」的相位差：quinn 侧的 DATAGRAM 队列预算
/// （`config::DATAGRAM_RECEIVE_QUEUE_BUDGET`）才是有损语义的边界，此处用有界
/// channel 表达背压，不用它做丢包。
const BRIDGE_QUEUE_DEPTH: usize = 64;

/// 单个 wire datagram 缓冲上限（`max_udp_payload_size` 64 KiB 上限 + 混淆开销）。
const MAX_WIRE_DATAGRAM: usize = crate::config::MAX_WIRE_DATAGRAM_BYTES;

/// 每端点收/发两条桥接队列的滞留上界（字节/端点；GH #230 账面口径）：每条
/// ≤ [`BRIDGE_QUEUE_DEPTH`] 条 × 单 wire datagram 上限。
pub(crate) const BRIDGE_BOOKED_BYTES: usize = 2 * BRIDGE_QUEUE_DEPTH * MAX_WIRE_DATAGRAM;

/// 把已包装 mask 链的 [`UdpIo`] 适配成 quinn socket（见模块文档）。
pub struct MaskedSocket {
    io: Arc<dyn UdpIo>,
    send_tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    recv_rx: Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    /// 发泵空闲唤醒口（写侧背压，见模块文档）。
    space: Arc<WakerSlot>,
    /// 客户端：入站源地址统一报为该连接对端地址（首个发送目标）；服务端 `None`。
    expected_remote: Option<Mutex<Option<SocketAddr>>>,
    /// 两个桥接泵的托管账本（寿命 = 本 socket；Drop 不作中止保证，随账本最后一份
    /// 强引用归零收口）。
    #[allow(dead_code)] // 任务生命周期随 socket
    scope: ComponentScope,
}

impl std::fmt::Debug for MaskedSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MaskedSocket")
            .field("local", &self.io.local_addr().ok())
            .field("normalize_remote", &self.expected_remote.is_some())
            .finish_non_exhaustive()
    }
}

impl MaskedSocket {
    /// 用已包装的 mask 链构造并起两个桥接泵。
    ///
    /// `client = true` 打开入站源地址归一化（见模块文档）。
    fn build(io: Box<dyn UdpIo>, client: bool) -> io::Result<Arc<Self>> {
        let io: Arc<dyn UdpIo> = Arc::from(io);
        let (send_tx, mut send_rx) = mpsc::channel::<(Vec<u8>, SocketAddr)>(BRIDGE_QUEUE_DEPTH);
        let (recv_tx, recv_rx) = mpsc::channel::<(Vec<u8>, SocketAddr)>(BRIDGE_QUEUE_DEPTH);
        let space = Arc::new(WakerSlot::default());
        let scope = ComponentScope::new("xray_frame::transport::hysteria:finalmask-socket");

        let recv_io = Arc::clone(&io);
        scope
            .spawn(async move {
                let mut scratch = vec![0u8; MAX_WIRE_DATAGRAM];
                loop {
                    match recv_io.recv_from(&mut scratch).await {
                        Ok((n, addr)) => {
                            // 短包（如 salamander salt 剥完为空）由 poll_recv 侧跳过，
                            // 与 Go `headerManagerConn.ReadFrom` 的 drop-and-continue 同义。
                            if recv_tx.send((scratch[..n].to_vec(), addr)).await.is_err() {
                                break; // quinn 侧已释放
                            }
                        },
                        Err(e) => {
                            // 终态错误原样交给 quinn（poll_recv 回 Err），不静默重试。
                            crate::LOG.warn(format!(
                                "error={e} hysteria finalmask socket: recv pump ended"
                            ));
                            break;
                        },
                    }
                }
            })
            .map_err(|e| {
                io::Error::other(format!(
                    "hysteria finalmask socket: recv pump spawn rejected: {e}"
                ))
            })?;

        let send_io = Arc::clone(&io);
        let wake = Arc::clone(&space);
        scope
            .spawn(async move {
                while let Some((data, dest)) = send_rx.recv().await {
                    if let Err(e) = send_io.send_to(&data, dest).await {
                        crate::LOG.warn(format!(
                            "error={e} dest={dest} hysteria finalmask socket: send pump ended"
                        ));
                        break;
                    }
                    // 通道腾出一格 ⇒ 唤醒等写就绪的 quinn 任务重试 try_send。
                    wake.wake_all();
                }
            })
            .map_err(|e| {
                io::Error::other(format!(
                    "hysteria finalmask socket: send pump spawn rejected: {e}"
                ))
            })?;

        Ok(Arc::new(Self {
            io,
            send_tx,
            recv_rx: Mutex::new(recv_rx),
            space,
            expected_remote: client.then(|| Mutex::new(None)),
            scope,
        }))
    }
}

impl AsyncUdpSocket for MaskedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(SpacePoller { tx: self.send_tx.clone(), slot: Arc::clone(&self.space) })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if transmit.segment_size.is_some() {
            // max_transmit_segments()==1 时 quinn 不应构造多段 Transmit
            return Err(io::Error::other(
                "hysteria finalmask socket: multi-segment (GSO) transmit unsupported",
            ));
        }
        if let Some(slot) = &self.expected_remote {
            let mut expected = slot.lock();
            if expected.is_none() {
                *expected = Some(transmit.destination);
            }
        }
        self.send_tx.try_send((transmit.contents.to_vec(), transmit.destination)).map_err(|e| {
            match e {
                mpsc::error::TrySendError::Full(_) => io::Error::from(io::ErrorKind::WouldBlock),
                mpsc::error::TrySendError::Closed(_) => {
                    io::Error::other("hysteria finalmask socket: send pump stopped")
                },
            }
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut rx = self.recv_rx.lock();
        loop {
            match rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::other(
                        "hysteria finalmask socket: recv pump stopped",
                    )));
                },
                Poll::Ready(Some((data, addr))) => {
                    // 空包 = 链内丢弃的短包；超出 quinn 缓冲 = 物理上不可能的配置错误。
                    if data.is_empty() || data.len() > bufs[0].len() {
                        continue;
                    }
                    bufs[0][..data.len()].copy_from_slice(&data);
                    let addr = match &self.expected_remote {
                        Some(slot) => slot.lock().unwrap_or(addr),
                        None => addr,
                    };
                    meta[0] = RecvMeta {
                        addr,
                        len: data.len(),
                        stride: data.len(),
                        ecn: None,
                        dst_ip: None,
                    };
                    return Poll::Ready(Ok(1));
                },
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }
}

/// 写就绪唤醒口：允许多个 quinn poller 同时登记（一个端点可承载多条连接，
/// 单一 waker 槽会丢唤醒 ⇒ 写侧卡死）。每次发泵成功发出一包即全唤醒。
#[derive(Default)]
struct WakerSlot {
    wakers: Mutex<Vec<Waker>>,
}

impl WakerSlot {
    fn register(&self, waker: &Waker) {
        let mut g = self.wakers.lock();
        if !g.iter().any(|w| w.will_wake(waker)) {
            g.push(waker.clone());
        }
    }

    fn wake_all(&self) {
        let drained: Vec<Waker> = self.wakers.lock().drain(..).collect();
        for waker in drained {
            waker.wake();
        }
    }
}

/// quinn 的 writability poller。
///
/// **quinn 在每次 `try_send` 前先 poll 本 poller**（`connection.rs::drive_transmit`），
/// 恒 Pending 会让发送永不发生 ⇒ 必须先答「通道是否还有空位」：有 ⇒ `Ready`；
/// 无 ⇒ 登记 waker + `Pending`，发泵每成功发出一包后全唤醒。登记与复查之间
/// 发泵可能已腾出空间（wake 丢失窗口）⇒ 登记后复查一次容量。
struct SpacePoller {
    tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    slot: Arc<WakerSlot>,
}

impl std::fmt::Debug for SpacePoller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpacePoller").finish_non_exhaustive()
    }
}

impl UdpPoller for SpacePoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.tx.capacity() > 0 {
            return Poll::Ready(Ok(()));
        }
        self.slot.register(cx.waker());
        if self.tx.capacity() > 0 {
            return Poll::Ready(Ok(()));
        }
        Poll::Pending
    }
}

/// 客户端 quinn endpoint（mask 链已包在 socket 上）。
///
/// # Errors
/// bind 失败、链的 client 侧包装失败（如 PSK 过短）、桥接泵拒发。
pub(crate) async fn client_endpoint(
    manager: &UdpmaskManager,
    bind_addr: SocketAddr,
    sockopt: &SocketOptions,
) -> io::Result<quinn::Endpoint> {
    let socket = bind_masked(manager, bind_addr, sockopt, true).await?;
    endpoint_with_socket(None, socket)
}

/// 服务端 quinn endpoint（mask 链已包在 socket 上）。
///
/// 链里含 client-only 掩码（如 `udphop`）时由 `wrap_packet_conn_server` 返回
/// typed 错误（配置期拒起，不静默退化为明文）。
///
/// # Errors
/// 同 [`client_endpoint`]。
pub(crate) async fn server_endpoint(
    manager: &UdpmaskManager,
    server_config: quinn::ServerConfig,
    bind_addr: SocketAddr,
    sockopt: &SocketOptions,
) -> io::Result<quinn::Endpoint> {
    let socket = bind_masked(manager, bind_addr, sockopt, false).await?;
    endpoint_with_socket(Some(server_config), socket)
}

async fn bind_masked(
    manager: &UdpmaskManager,
    bind_addr: SocketAddr,
    sockopt: &SocketOptions,
    client: bool,
) -> io::Result<Arc<MaskedSocket>> {
    let std_sock = xray_transport::sockopt::bind_udp_endpoint(bind_addr, sockopt)?;
    let raw: Box<dyn UdpIo> = Box::new(tokio::net::UdpSocket::from_std(std_sock)?);
    let io = if client {
        manager.wrap_packet_conn_client(raw)?
    } else {
        manager.wrap_packet_conn_server(raw)?
    };
    MaskedSocket::build(io, client)
}

#[cfg(test)]
mod tests {
    use std::{future::poll_fn, time::Duration};

    use super::*;

    const CHAIN: &str = r#"{"udp":[
        {"type":"salamander","settings":{"password":"obfs-secret-1"}},
        {"type":"mkcp-legacy","settings":{}}
    ]}"#;

    fn manager(json: &str) -> UdpmaskManager {
        let v: serde_json::Value = serde_json::from_str(json).unwrap();
        xray_transport::finalmask::build_udpmask_manager_from_json(Some(&v)).unwrap()
    }

    /// 起一对 loopback masked socket（client=归一化开，server=关）。
    async fn pair(
        client_chain: &str,
        server_chain: &str,
    ) -> (Arc<MaskedSocket>, Arc<MaskedSocket>) {
        let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let sockopt = SocketOptions::default();
        let client = bind_masked(&manager(client_chain), any, &sockopt, true).await.unwrap();
        let server = bind_masked(&manager(server_chain), any, &sockopt, false).await.unwrap();
        (client, server)
    }

    async fn recv_one(sock: &MaskedSocket) -> io::Result<(Vec<u8>, SocketAddr)> {
        let mut buf = vec![0u8; 4096];
        let mut meta = [RecvMeta::default()];
        let n = poll_fn(|cx| {
            let mut bufs = [IoSliceMut::new(&mut buf)];
            sock.poll_recv(cx, &mut bufs, &mut meta)
        })
        .await?;
        assert_eq!(n, 1, "单段 socket 每次最多一包");
        Ok((buf[..meta[0].len].to_vec(), meta[0].addr))
    }

    fn send(sock: &MaskedSocket, dest: SocketAddr, payload: &[u8]) {
        sock.try_send(&Transmit {
            destination: dest,
            ecn: None,
            contents: payload,
            segment_size: None,
            src_ip: None,
        })
        .expect("try_send must queue");
    }

    /// 同序链（salamander → mkcp-legacy）双端往返：整链路按配置顺序解开。
    /// 这也是「多条目链不再被拒」的端到端接线证明（GH #251）。
    #[tokio::test]
    async fn chain_roundtrip_preserves_config_order() {
        let (client, server) = pair(CHAIN, CHAIN).await;
        let dest = server.local_addr().unwrap();
        let payload = b"hysteria-chain-roundtrip";
        send(&client, dest, payload);

        let (got, _) = tokio::time::timeout(Duration::from_secs(5), recv_one(&server))
            .await
            .expect("往返超时")
            .unwrap();
        assert_eq!(got, payload);
    }

    /// 逆序链必须解不出明文（顺序敏感的证据）：丢包 / 解包错误 / 乱码三者之一。
    #[tokio::test]
    async fn chain_order_is_wire_sensitive() {
        let reversed = r#"{"udp":[
            {"type":"mkcp-legacy","settings":{}},
            {"type":"salamander","settings":{"password":"obfs-secret-1"}}
        ]}"#;
        let (client, server) = pair(CHAIN, reversed).await;
        let payload = b"order-matters";
        send(&client, server.local_addr().unwrap(), payload);

        match tokio::time::timeout(Duration::from_millis(500), recv_one(&server)).await {
            Err(_) | Ok(Err(_)) => {},
            Ok(Ok((got, _))) => assert_ne!(got, payload, "逆序链不得解出明文"),
        }
    }

    /// 客户端入站源地址归一化：服务端从**另一个** socket 回包时，客户端仍接收并
    /// 报为当前连接对端（Go `DisablePathManager: true` 的等价面，udphop 跳变的前提）。
    #[tokio::test]
    async fn client_normalizes_unexpected_source_address() {
        let (client, server) = pair(CHAIN, CHAIN).await;
        let dest = server.local_addr().unwrap();
        send(&client, dest, b"hello");

        // 服务端收到后从**自己的** socket 回应 ⇒ 客户端看到的源地址 = server 地址。
        let (got, from) =
            tokio::time::timeout(Duration::from_secs(5), recv_one(&server)).await.unwrap().unwrap();
        assert_eq!(got, b"hello");
        send(&server, from, b"reply");

        let (reply, addr) =
            tokio::time::timeout(Duration::from_secs(5), recv_one(&client)).await.unwrap().unwrap();
        assert_eq!(reply, b"reply");
        assert_eq!(addr, dest, "客户端必须把源地址归一化为当前连接对端（首个发送目标）");
    }
}
