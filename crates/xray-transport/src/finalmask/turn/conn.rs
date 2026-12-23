//! TURN 客户端连接（对齐 Go `finalmask/turn/conn.go`）。
//!
//! 每条 [`TurnConn`] 对应一个逻辑 `UdpIo`：首次 `send_to`/`recv_from` 时异步向
//! 所属 [`Entry`] 取得（或建立）共享 allocation；发送走 permission/channel/relay，
//! 接收从 per-conn 有界队列（256，对齐 Go `make(chan []byte, 256)`）取包，队列满
//! 时丢弃（非阻塞，UDP 语义）。`Drop` 等价 Go `Close`：从所有已挂 peer 摘除并释放
//! allocation 引用（引用归零后由 refreshLoop 按 `idle` 回收）。

use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use async_trait::async_trait;
use parking_lot::Mutex;
use tokio::sync::{OnceCell, mpsc};

use super::allocation::{Allocation, Entry, Peer, err_closed, err_short_packet};
use crate::finalmask::UdpIo;

/// Go `conn.q` 容量（`make(chan []byte, 256)`）。
const QUEUE_CAP: usize = 256;

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

struct ConnState {
    /// Go `conn.peer`（首个目标；`ReadFrom` 返回地址与 unspecified 写入的默认目标）。
    primary: Option<SocketAddr>,
    /// 已挂到哪些 peer（Drop 时逐个 `peer_detach`）。
    peers: HashMap<SocketAddr, Arc<Peer>>,
}

/// TURN 客户端 `UdpIo` 实现（client-only）。
pub(crate) struct TurnConn {
    entry: Arc<Entry>,
    id: u64,
    tx: mpsc::Sender<Vec<u8>>,
    rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    alloc: OnceCell<Arc<Allocation>>,
    state: Mutex<ConnState>,
}

impl TurnConn {
    pub(crate) fn new(entry: Arc<Entry>) -> Self {
        let (tx, rx) = mpsc::channel::<Vec<u8>>(QUEUE_CAP);
        let id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
        Self {
            entry,
            id,
            tx,
            rx: tokio::sync::Mutex::new(rx),
            alloc: OnceCell::new(),
            state: Mutex::new(ConnState { primary: None, peers: HashMap::new() }),
        }
    }

    async fn ensure_alloc(&self) -> io::Result<Arc<Allocation>> {
        let entry = Arc::clone(&self.entry);
        self.alloc.get_or_try_init(|| async move { entry.acquire().await }).await.map(Arc::clone)
    }

    /// 按 Go `conn.WriteTo` 语义解析目标 peer 并挂接本 conn。
    fn peer_for_send(&self, alloc: &Arc<Allocation>, addr: SocketAddr) -> io::Result<Arc<Peer>> {
        let primary = self.state.lock().primary;
        let target = if addr.ip().is_unspecified() {
            primary.ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "turn: invalid destination")
            })?
        } else {
            addr
        };
        let peer = alloc.inner.peer_for(target);
        let mut state = self.state.lock();
        if state.primary.is_none() {
            state.primary = Some(target);
        }
        if let std::collections::hash_map::Entry::Vacant(slot) = state.peers.entry(target) {
            slot.insert(Arc::clone(&peer));
            alloc.inner.peer_attach(&peer, self.id, self.tx.clone());
        }
        drop(state);
        Ok(peer)
    }
}

#[async_trait]
impl UdpIo for TurnConn {
    async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> io::Result<usize> {
        let alloc = self.ensure_alloc().await?;
        let peer = self.peer_for_send(&alloc, addr)?;
        alloc.inner.send(&peer, buf).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let alloc = self.ensure_alloc().await?;
        let mut rx = self.rx.lock().await;
        let mut done_rx = alloc.inner.done_receiver();
        if *done_rx.borrow() {
            return Err(err_closed());
        }
        loop {
            tokio::select! {
                biased;
                _ = done_rx.changed() => {
                    if *done_rx.borrow() {
                        return Err(err_closed());
                    }
                }
                item = rx.recv() => {
                    return match item {
                        Some(data) => {
                            if data.len() > buf.len() {
                                return Err(err_short_packet());
                            }
                            buf[..data.len()].copy_from_slice(&data);
                            let addr = self
                                .state
                                .lock()
                                .primary
                                .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
                            Ok((data.len(), addr))
                        },
                        None => Err(err_closed()),
                    };
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        if let Some(alloc) = self.alloc.get() {
            if let Some(relayed) = alloc.inner.relayed_addr() {
                return Ok(relayed);
            }
        }
        if let Some(primary) = self.state.lock().primary {
            return Ok(primary);
        }
        Ok(SocketAddr::from(([0, 0, 0, 0], 0)))
    }
}

impl Drop for TurnConn {
    fn drop(&mut self) {
        let peers: Vec<Arc<Peer>> = {
            let state = self.state.lock();
            state.peers.values().cloned().collect()
        };
        if let Some(alloc) = self.alloc.get() {
            for peer in peers {
                alloc.inner.peer_detach(&peer, self.id);
            }
            alloc.inner.release();
        }
    }
}
