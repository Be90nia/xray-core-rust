//! finalmask UDP 链 → quinn `AsyncUdpSocket` 适配（跨平台，按 `udp[]` 配置顺序包装）。
//!
//! 对应 Go `streamSettings.FinalMask.ListenPacket/DialUDP` 在 QUIC socket 上的
//! 包装语义：先 `bind_udp_endpoint` 应用 sockopt，再包 `UdpmaskManager`（无 mask
//! 走 `Endpoint::new` 直用 std socket 的快路径）。

use std::{
    io,
    io::IoSliceMut,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use tokio::net::UdpSocket;
use xray_frame::scope::ComponentScope;
use xray_transport::{
    finalmask::{UdpIo, UdpmaskManager},
    sockopt::SocketOptions,
};

/// 桥接通道深度（收/发各一）。
const BRIDGE_QUEUE_DEPTH: usize = 64;
/// 单 wire datagram 缓冲上限（QUIC 最大 UDP payload + mask 开销）。
const MAX_WIRE_DATAGRAM: usize = 65_536 + 4096;

/// 已绑定（并按需套 finalmask）的 UDP socket 形态。
pub(crate) enum BoundUdp {
    Plain(std::net::UdpSocket),
    Masked(Arc<MaskedUdpSocket>),
}

impl BoundUdp {
    /// `bind_udp_endpoint` + 可选 finalmask 链（`client` = 客户端方向）。
    pub(crate) fn bind(
        addr: SocketAddr,
        sockopt: &SocketOptions,
        manager: Option<&UdpmaskManager>,
        client: bool,
    ) -> io::Result<Self> {
        let std_sock = xray_transport::sockopt::bind_udp_endpoint(addr, sockopt)?;
        let Some(manager) = manager.filter(|m| !m.udpmasks.is_empty()) else {
            return Ok(Self::Plain(std_sock));
        };
        let tokio_sock = UdpSocket::from_std(std_sock)?;
        let io: Box<dyn UdpIo> = Box::new(tokio_sock);
        let wrapped = if client {
            manager.wrap_packet_conn_client(io)?
        } else {
            manager.wrap_packet_conn_server(io)?
        };
        Ok(Self::Masked(MaskedUdpSocket::build(wrapped)?))
    }

    pub(crate) fn into_endpoint(
        self,
        endpoint_config: quinn::EndpointConfig,
        server_config: Option<quinn::ServerConfig>,
    ) -> io::Result<quinn::Endpoint> {
        match self {
            Self::Plain(s) => quinn::Endpoint::new(
                endpoint_config,
                server_config,
                s,
                Arc::new(quinn::TokioRuntime),
            ),
            Self::Masked(m) => quinn::Endpoint::new_with_abstract_socket(
                endpoint_config,
                server_config,
                m,
                Arc::new(quinn::TokioRuntime),
            ),
        }
    }
}

/// 写就绪唤醒口（多 poller 登记；发泵每发出一包全唤醒）。
#[derive(Default)]
struct WakerSlot {
    wakers: Mutex<Vec<Waker>>,
}

impl WakerSlot {
    fn register(&self, waker: &Waker) {
        let mut g = self.wakers.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if !g.iter().any(|w| w.will_wake(waker)) {
            g.push(waker.clone());
        }
    }

    fn wake_all(&self) {
        let drained: Vec<Waker> = self
            .wakers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain(..)
            .collect();
        for w in drained {
            w.wake();
        }
    }
}

/// 桥接 finalmask `UdpIo` 为 quinn `AsyncUdpSocket`。
pub(crate) struct MaskedUdpSocket {
    io: Arc<dyn UdpIo>,
    send_tx: tokio::sync::mpsc::Sender<(Vec<u8>, SocketAddr)>,
    recv_rx: Mutex<tokio::sync::mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    space: Arc<WakerSlot>,
    _scope: ComponentScope,
}

impl std::fmt::Debug for MaskedUdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MaskedUdpSocket")
            .field("local", &self.io.local_addr().ok())
            .finish_non_exhaustive()
    }
}

impl MaskedUdpSocket {
    fn build(io: Box<dyn UdpIo>) -> io::Result<Arc<Self>> {
        let io: Arc<dyn UdpIo> = Arc::from(io);
        let (send_tx, mut send_rx) =
            tokio::sync::mpsc::channel::<(Vec<u8>, SocketAddr)>(BRIDGE_QUEUE_DEPTH);
        let (recv_tx, recv_rx) =
            tokio::sync::mpsc::channel::<(Vec<u8>, SocketAddr)>(BRIDGE_QUEUE_DEPTH);
        let space = Arc::new(WakerSlot::default());
        let scope = ComponentScope::new("masque-h3-udp-mask");
        let recv_io = Arc::clone(&io);
        scope
            .spawn(async move {
                let mut scratch = vec![0u8; MAX_WIRE_DATAGRAM];
                while let Ok((n, addr)) = recv_io.recv_from(&mut scratch).await {
                    if recv_tx.send((scratch[..n].to_vec(), addr)).await.is_err() {
                        break;
                    }
                }
            })
            .map_err(|e| io::Error::other(format!("masque h3 udp mask recv pump: {e}")))?;
        let send_io = Arc::clone(&io);
        let wake = Arc::clone(&space);
        scope
            .spawn(async move {
                while let Some((data, dest)) = send_rx.recv().await {
                    if send_io.send_to(&data, dest).await.is_err() {
                        break;
                    }
                    wake.wake_all();
                }
            })
            .map_err(|e| io::Error::other(format!("masque h3 udp mask send pump: {e}")))?;
        Ok(Arc::new(Self { io, send_tx, recv_rx: Mutex::new(recv_rx), space, _scope: scope }))
    }
}

struct SpacePoller {
    tx: tokio::sync::mpsc::Sender<(Vec<u8>, SocketAddr)>,
    slot: Arc<WakerSlot>,
}

impl std::fmt::Debug for SpacePoller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpacePoller").finish_non_exhaustive()
    }
}

impl UdpPoller for SpacePoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.tx.is_closed() && self.tx.capacity() > 0 {
            return Poll::Ready(Ok(()));
        }
        self.slot.register(cx.waker());
        if !self.tx.is_closed() && self.tx.capacity() > 0 {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

impl AsyncUdpSocket for MaskedUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(SpacePoller { tx: self.send_tx.clone(), slot: Arc::clone(&self.space) })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if transmit.segment_size.is_some() {
            return Err(io::Error::other(
                "masque h3 udp mask: multi-segment (GSO) transmit unsupported",
            ));
        }
        self.send_tx.try_send((transmit.contents.to_vec(), transmit.destination)).map_err(|e| {
            match e {
                tokio::sync::mpsc::error::TrySendError::Full(_) => {
                    io::Error::from(io::ErrorKind::WouldBlock)
                },
                tokio::sync::mpsc::error::TrySendError::Closed(_) => {
                    io::Error::other("masque h3 udp mask: send pump stopped")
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
        let mut rx = self.recv_rx.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            match rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::other(
                        "masque h3 udp mask: recv pump stopped",
                    )));
                },
                Poll::Ready(Some((data, addr))) => {
                    if data.is_empty() || data.len() > bufs[0].len() {
                        continue;
                    }
                    bufs[0][..data.len()].copy_from_slice(&data);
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
