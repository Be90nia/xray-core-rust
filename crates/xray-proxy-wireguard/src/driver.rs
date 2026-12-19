//! WireGuard UDP driver——协调 UDP 传输 + Tunnel + smoltcp 网络栈。
//!
//! 对应 Go `proxy/wireguard/bind.go` 的 conn.Bind 实现。
//!
//! ## 架构
//!
//! ```text
//! [User TCP/UDP] ←→ [smoltcp Interface] ←IP pkts→ [VirtualDevice]
//!                                                            ↓ (rx→tun, tx←tun)
//!                                                     [WgDriver tasks]
//!                                                            ↓
//!                       [WgTransport: Direct(UdpSocket) | Dialed(system dialer)]
//!                                                            ↔ [Tunnel] ↔ [WG peer]
//! ```
//!
//! task 拓扑（Go netBindClient 形态，bind.go:79-192）：
//! - 读 task：transport 收原始 WG 数据报（reserved 清零）→ readQueue（mpsc）
//! - N 个 worker task：readQueue → Tunnel.decapsulate → netstack.ingest_rx （N = `num_workers`，<=0
//!   时 CPU 数——Go `Open` 的 N 个 receive func）
//! - 定时器 task：Tunnel.update_timers + netstack.drain_tx → Tunnel.encapsulate → transport
//!   发送（每 100ms）
//!
//! ## 注意
//!
//! - Tunnel 是同步的（`&mut self`），用 [`parking_lot::Mutex`] 保护
//! - smoltcp Interface 不 Sync，整个 [`WgNetStack`] 也在 Mutex 内
//! - worker 并行消费 readQueue；decapsulate 在 peer tunnel 锁上串行（与 Go wireguard-go 单
//!   goroutine 解密等价），ingest/poll 可与其它 worker 的 recv 重叠

use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use parking_lot::{Mutex, RwLock};
use skeleton_infra::fx::{FxScope, Spawned};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore, mpsc, watch},
    time::interval,
};
use xray_app_dispatcher::default::DialFn;
use xray_common::net::{address::Address, destination::Destination};
use xray_frame::PluginContext;
use xray_transport::connection::Connection;
use xray_xudp::packet::{PacketWriter, ParsedFrame, classify_frame};

use crate::{
    dispatcher::{apply_reserved, clear_reserved},
    error::{Result, WgError},
    netstack::WgNetStack,
    peer::SharedPeer,
    tunnel::Output,
};

/// 定时器驱动间隔（boringtun 推荐 ~100ms）。
const TIMER_INTERVAL: Duration = Duration::from_millis(100);

/// UDP socket 接收缓冲。
const UDP_RECV_BUF_SIZE: usize = 65535;

/// 原始 WG 数据报队列条目容量（Go readQueue 为无缓冲 chan；此处有界背压）。
const READ_QUEUE_CAP: usize = 1024;

/// readQueue 保留字节预算（GH #242）：只封条目数时最坏 1024 × 65,535 ≈ 64MiB/driver，
/// 突发大包可整段滞留。正常 MTU（1420B）下 1024 条仅 ~1.4MiB，本上限不压常态队列。
///
/// 单一事实源 = 本常量（4194304 B = 4 MiB）：`memory_budget` 账本按配置的 wireguard 端点数 ×
/// 本常量登记。
pub const READ_QUEUE_BYTES_CAP: usize = 4 * 1024 * 1024;

/// 拨号连接单次写入上限（bd cinni：写无界 = 半死连接永久占住发送路径）。
/// Go 侧 UDP `WriteTo` 不阻塞，5s 已远超正常排队延迟。
const DIALED_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// server 模式 addr→peer 路由缓存条目上限 1024（GH #243）：防漫游源地址无界增长。
/// 超限先清空再写入（miss 走遍历全部 peer 的解密路径，正确性不变）。
const ADDR_ROUTE_MAX_ENTRIES: usize = 1024;

/// 原始 WG 数据报（reserved 已清零）+ 来源地址 + 队列字节预算许可。
struct WgDatagram {
    data: Vec<u8>,
    src: SocketAddr,
    /// 字节预算许可：条目 Drop 即归还——出队处理完、队列关闭、driver 停机同一条路径
    /// （GH #242：charge 在入队前，release 只此一处）。
    _budget: OwnedSemaphorePermit,
}

/// readQueue 句柄：条目数由 mpsc 通道封顶，保留字节由信号量封顶（GH #242）。
#[derive(Clone)]
struct DatagramQueue {
    tx: mpsc::Sender<WgDatagram>,
    /// 待消费字节预算（permits = 字节）。入队前按载荷长度扣减，条目 Drop 归还。
    budget: Arc<Semaphore>,
}

impl DatagramQueue {
    /// 取字节预算后入队——预算不足时**等待**（有界背压，不丢包）。
    ///
    /// `Err` = 队列已关闭（driver 停机 / 接收端已丢）。
    async fn send(&self, data: Vec<u8>, src: SocketAddr) -> std::result::Result<(), ()> {
        // 载荷来自 `UDP_RECV_BUF_SIZE` 缓冲 ⇒ 恒 ≤ 预算，单条目不会等成死锁。
        debug_assert!(data.len() <= READ_QUEUE_BYTES_CAP, "datagram exceeds queue byte budget");
        let permit =
            self.budget.clone().acquire_many_owned(data.len() as u32).await.map_err(|_| ())?;
        self.tx.send(WgDatagram { data, src, _budget: permit }).await.map_err(|_| ())
    }
}

/// Go bind.go:94-100 `Open` 的 worker 数语义：<=0 → CPU 数；仍 <=0 → 1。
fn effective_workers(num_workers: i32) -> usize {
    let workers = if num_workers <= 0 {
        std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0)
    } else {
        num_workers as usize
    };
    if workers == 0 { 1 } else { workers }
}

/// WG UDP 传输——直连 socket 或经 system dialer 的拨号连接。
pub enum WgTransport {
    /// 直连 UDP socket（无代理链；Go `internet.Dial` 无 ProxySettings 时的 raw UDP）。
    Direct(Arc<UdpSocket>),
    /// 经 system dialer 拨出（Go bind.go:118-192 `netBindClient.connectTo`——
    /// WG 自身 UDP 可经 socks 等出站链）。
    Dialed(Arc<DialedUdp>),
}

/// Go `netBindClient`（bind.go:118-192）——WG UDP 经 Xray system dialer 出站。
///
/// `dialer` 返回的 `Connection` 遵循 dispatcher 的 XUDP 帧约定（UDP dispatch
/// 管道），一帧 = 一个 WG 数据报。惰性拨号（首次 send）；读侧死亡或写失败后
/// 下次 send 重拨（Go `Send` 的 `nend.conn == nil → connectTo` 语义）。
pub struct DialedUdp {
    /// system dialer（Go `internet.Dialer`，经出站链拨 UDP dest）。
    dialer: DialFn,
    /// 托管句柄（坑约束 5）：读 task 经 `ctx.spawn` 落 FxScope 记账。
    ctx: Arc<PluginContext>,
    /// WG peer endpoint（UDP，IP 已解析）。
    dest: Destination,
    /// 当前连接；`None` = 未连接/已死，下次 send 重拨。**sync 锁只在取槽/
    /// 置槽瞬间持有，绝不跨 await**（bd cinni：旧实现单把异步锁跨拨号与
    /// `write_all`，读侧判死要同一把锁 → 互锁 → 死连接继续写、永不重拨）。
    conn: Mutex<Option<Arc<ConnWriter>>>,
    /// 拨号单飞：N 个 worker 并发 send 只拨一条连接。
    dialing: AsyncMutex<()>,
    /// 读 task 入队句柄（[`WgDriver::with_transport`] 注入）。
    queue_tx: Mutex<Option<DatagramQueue>>,
    /// 关停信号（main_loop 注入；`None` 时读 task 不受关停控制）。
    shutdown: Mutex<Option<watch::Receiver<bool>>>,
}

/// 一条拨号连接的写半边。
///
/// 槽里存 `Arc`：读侧判死可以就地作废旧连接，不必等仍在飞的写入（写侧只
/// 持本连接自己的写锁，与槽锁无关）。
struct ConnWriter {
    write: AsyncMutex<tokio::io::WriteHalf<Box<dyn Connection>>>,
}

impl DialedUdp {
    /// 构造（拨号发生在首次 send——Go connectTo 惰性语义）。
    pub fn new(ctx: Arc<PluginContext>, dialer: DialFn, dest: Destination) -> Self {
        Self {
            dialer,
            ctx,
            dest,
            conn: Mutex::new(None),
            dialing: AsyncMutex::new(()),
            queue_tx: Mutex::new(None),
            shutdown: Mutex::new(None),
        }
    }

    /// 作废槽里的连接——仅当槽里仍是它（否则会误清重拨后的新连接）。
    fn drop_conn(&self, dead: &Arc<ConnWriter>) {
        let mut slot = self.conn.lock();
        if slot.as_ref().is_some_and(|c| Arc::ptr_eq(c, dead)) {
            *slot = None;
        }
    }

    fn set_queue_tx(&self, tx: DatagramQueue) {
        *self.queue_tx.lock() = Some(tx);
    }

    fn set_shutdown(&self, rx: watch::Receiver<bool>) {
        *self.shutdown.lock() = Some(rx);
    }

    /// 拨号 + spawn 读 task（Go bind.go:126-166 connectTo：dial → 读 goroutine → readQueue）。
    ///
    /// 单飞：并发 send 只拨一条连接（槽已有则直接复用）。
    async fn connect(self: Arc<Self>) -> std::result::Result<Arc<ConnWriter>, String> {
        let _single = self.dialing.lock().await;
        if let Some(c) = self.conn.lock().clone() {
            return Ok(c);
        }
        let conn = (self.dialer)(&self.dest).await?;
        let (read, write) = tokio::io::split(conn);
        let cw = Arc::new(ConnWriter { write: AsyncMutex::new(write) });
        // 先置槽再 spawn 读 task：读侧判死（drop_conn）必然发生在置槽之后，
        // 死连接不会被读侧漏掉而留在槽里（否则下次 send 拿死连接继续黑洞）。
        *self.conn.lock() = Some(Arc::clone(&cw));
        let d = Arc::clone(&self);
        let read_conn = Arc::clone(&cw);
        // 拒发（闸关停机 / 容量触顶）typed 上抛：读 task 缺位 = 连接只写不读
        // （槽里留死连接），拔槽后禁 panic。
        if let Err(err) = self.ctx.spawn(async move {
            d.read_loop(read, read_conn).await;
        }) {
            self.drop_conn(&cw);
            return Err(format!("wireguard read task spawn rejected: {err}"));
        }
        Ok(cw)
    }

    /// 槽里是否仍是这条连接（等待写锁期间可能已被读侧/他人判死）。
    fn is_current(&self, conn: &Arc<ConnWriter>) -> bool {
        self.conn.lock().as_ref().is_some_and(|c| Arc::ptr_eq(c, conn))
    }

    /// 发送一个 WG 数据报（XUDP 帧，target = WG endpoint）。
    ///
    /// 临界区只有「取槽」与「本连接写锁」两段，拨号与 `write_all` 都在锁外；
    /// 写入有界（[`DIALED_WRITE_TIMEOUT`]），超时即作废连接让下次 send 重拨。
    pub(crate) async fn send(self: Arc<Self>, wg: &[u8]) -> std::result::Result<(), String> {
        let mut frame = Vec::with_capacity(wg.len() + 64);
        let mut pw = PacketWriter::new(&mut frame, self.dest.clone(), [0u8; 8]);
        pw.write_packet(wg).map_err(|e| format!("wg dialed xudp frame: {e}"))?;
        let cached = self.conn.lock().clone();
        let conn = match cached {
            Some(c) => c,
            None => Arc::clone(&self).connect().await?,
        };
        let res = {
            let mut w = conn.write.lock().await;
            // 等写锁期间本连接可能已被判死：不再往死连接写，否则每个等待者
            // 各付一次写超时、串行堆叠。
            if self.is_current(&conn) {
                Some(tokio::time::timeout(DIALED_WRITE_TIMEOUT, w.write_all(&frame)).await)
            } else {
                None
            }
        };
        match res {
            Some(Ok(Ok(()))) => Ok(()),
            Some(Ok(Err(e))) => {
                self.drop_conn(&conn); // 连接死——下次 send 重拨
                Err(format!("wg dialed conn write: {e}"))
            },
            Some(Err(_)) => {
                self.drop_conn(&conn);
                Err(format!("wg dialed conn write stalled > {DIALED_WRITE_TIMEOUT:?}"))
            },
            None => Err("wg dialed conn already retired".to_string()),
        }
    }

    /// 读循环：XUDP 帧 → readQueue（Go connectTo 的读 goroutine，bind.go:133-163）。
    ///
    /// reserved 清零在入队前（Go bind.go:145-149）。连接 EOF/错误 → 作废槽内
    /// 连接促使下次 send 重拨（槽锁不跨 await，在飞写入不受影响）。
    async fn read_loop(
        self: Arc<Self>,
        mut read: tokio::io::ReadHalf<Box<dyn Connection>>,
        conn: Arc<ConnWriter>,
    ) {
        let Some(queue) = self.queue_tx.lock().clone() else {
            return;
        };
        let mut shut = self.shutdown.lock().clone();
        let src = dest_socket_addr(&self.dest);
        let mut acc = Vec::new();
        let mut buf = vec![0u8; UDP_RECV_BUF_SIZE];
        loop {
            let n = tokio::select! {
                _ = wait_shutdown(&mut shut) => break,
                r = read.read(&mut buf) => match r {
                    Ok(n) => n,
                    Err(_) => break,
                },
            };
            if n == 0 {
                break;
            }
            acc.extend_from_slice(&buf[..n]);
            // 消费游标（GH #202）：一次读可能含多条合帧，逐帧 `drain` 会反复搬移
            // 未消费后缀 = O(n²)。游标只前进，每轮读结束压缩一次。
            let mut off = 0;
            loop {
                let pkt = match classify_frame(&acc[off..]) {
                    ParsedFrame::Frame(pkt) => pkt,
                    // 流结束帧（XUDP End）：与连接 EOF 同路径收尾（作废连接，下次 send 重拨）
                    ParsedFrame::Ended => {
                        self.drop_conn(&conn);
                        return;
                    },
                    // 半帧：等更多字节
                    ParsedFrame::NeedMore => break,
                    // 坏帧：记日志后丢弃重同步
                    ParsedFrame::Invalid(e, _) => {
                        crate::WG_LOG.warn(format!(
                            "wg dialed udp read: invalid XUDP frame, dropping accumulated bytes: {e}"
                        ));
                        acc.clear();
                        off = 0;
                        break;
                    },
                };
                // 读队列要拥有型载荷（与旧路径的载荷 Vec 同成本）
                let mut payload = pkt.data.to_vec();
                off += pkt.consumed;
                clear_reserved(&mut payload);
                if queue.send(payload, src).await.is_err() {
                    self.drop_conn(&conn);
                    return;
                }
            }
            acc.drain(..off);
        }
        self.drop_conn(&conn); // 连接死——下次 send 重拨
    }
}

/// `Option<watch::Receiver>` 的关停等待（`None` = 永不关停）。
async fn wait_shutdown(shut: &mut Option<watch::Receiver<bool>>) {
    match shut {
        Some(rx) => {
            let _ = rx.changed().await;
        },
        None => std::future::pending::<()>().await,
    }
}

/// Destination（IP）→ SocketAddr（Dialed 读路径的伪源地址）。
fn dest_socket_addr(dest: &Destination) -> SocketAddr {
    let ip = match dest.address() {
        Address::IPv4(v4) => std::net::IpAddr::V4(*v4),
        Address::IPv6(v6) => std::net::IpAddr::V6(*v6),
        Address::Domain(_) => std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
    };
    SocketAddr::new(ip, dest.port().value())
}

/// 动态 peer 表：peer 会话 + 每 peer allowed_ips 路由（Go `device.peers` 合并视图）。
///
/// AddUser/RemoveUser 运行时热插在此表完成；读多写少用 [`parking_lot::RwLock`]。
/// peers 与 allowed_cidrs 同锁保护，保证路由视图与会话列表原子一致。
#[derive(Default)]
struct PeerTable {
    peers: Vec<SharedPeer>,
    allowed_cidrs: Vec<Vec<smoltcp::wire::IpCidr>>,
}

/// GH #243：多 peer roaming 源端点路由缓存硬顶。
///
/// `addr_route` 是进程自有 map（无 TTL/淘汰语义）；合法 roaming 可跨大量
/// 源 IP:port 元组使其终身增长。1024 档硬顶 + 触顶整表清空重建（miss 路径
/// 本就要全 peer 遍历，成本可接受）。
const WG_ADDR_ROUTE_CAP: usize = 1024;

/// WireGuard driver——协调 UDP socket + Tunnel + netstack。
///
/// 一个 driver 对应一个 peer + 一个 UdpSocket。
/// 由 [`WireguardOutboundHandler`](crate::outbound::WireguardOutboundHandler) 或
/// [`WireguardInboundHandler`](crate::inbound::WireguardInboundHandler) 创建并 spawn。
pub struct WgDriver {
    /// 动态 peer 表（AddUser/RemoveUser 热插；Go `device.peers` 等价物）。
    peer_table: RwLock<PeerTable>,
    /// UDP 传输——直连 socket 或经 system dialer 拨号（Go conn.Bind）。
    transport: WgTransport,
    /// smoltcp 网络栈。
    netstack: Arc<AsyncMutex<WgNetStack>>,
    /// 远端 endpoint（client 模式固定；server 模式从首包学习）。
    remote: Mutex<Option<SocketAddr>>,
    /// server 模式 addr→peer index 路由缓存。
    addr_route: Mutex<HashMap<SocketAddr, usize>>,
    /// WG 包头 reserved 字段（Go `bind.go netBindClient.reserved`，Warp 用）。
    /// 长度 3 时发送路径写入包头 [1..4]。
    reserved: Mutex<Vec<u8>>,
    /// worker 数（Go `netBind.workers` ← config.proto `num_workers`；
    /// <=0 → CPU 数，见 [`effective_workers`]）。
    num_workers: i32,
    /// 原始 WG 数据报队列（Go `netBind.readQueue`；条目数 + 保留字节双上限，GH #242）。
    queue_tx: DatagramQueue,
    queue_rx: AsyncMutex<Option<mpsc::Receiver<WgDatagram>>>,
    /// 组件内自持托管 scope（B6，bd t975）：`spawn` 主任务经此托管——
    /// 生命周期记账 + driver 释放兜底 abort；不接 close，闸关不可达。
    fx: Arc<FxScope>,
}

impl WgDriver {
    /// 构造单 peer driver（client/outbound 模式）。
    pub fn new(
        peer: SharedPeer,
        sock: Arc<UdpSocket>,
        netstack: Arc<AsyncMutex<WgNetStack>>,
    ) -> Self {
        Self::new_multi(vec![peer], vec![vec![]], sock, netstack)
    }

    /// 构造多 peer driver（server/inbound 模式）。
    ///
    /// # 参数
    ///
    /// - `peers`：所有配置的 peer 会话
    /// - `allowed_cidrs`：每 peer 的 allowed_ips CIDR（与 peers 等长，用于出站路由）
    /// - `sock`：已绑定的 UDP socket
    /// - `netstack`：smoltcp 网络栈
    pub fn new_multi(
        peers: Vec<SharedPeer>,
        allowed_cidrs: Vec<Vec<smoltcp::wire::IpCidr>>,
        sock: Arc<UdpSocket>,
        netstack: Arc<AsyncMutex<WgNetStack>>,
    ) -> Self {
        Self::with_transport(peers, allowed_cidrs, WgTransport::Direct(sock), netstack)
    }

    /// 以指定传输构造 driver（client/outbound + system dialer 注入用）。
    ///
    /// `Dialed` 传输在此时注入 readQueue 发送端——连接本身仍惰性（首次 send）。
    pub fn with_transport(
        peers: Vec<SharedPeer>,
        allowed_cidrs: Vec<Vec<smoltcp::wire::IpCidr>>,
        transport: WgTransport,
        netstack: Arc<AsyncMutex<WgNetStack>>,
    ) -> Self {
        let (tx, rx) = mpsc::channel(READ_QUEUE_CAP);
        let queue = DatagramQueue { tx, budget: Arc::new(Semaphore::new(READ_QUEUE_BYTES_CAP)) };
        if let WgTransport::Dialed(d) = &transport {
            d.set_queue_tx(queue.clone());
        }
        Self {
            peer_table: RwLock::new(PeerTable { peers, allowed_cidrs }),
            transport,
            netstack,
            remote: Mutex::new(None),
            addr_route: Mutex::new(HashMap::new()),
            reserved: Mutex::new(Vec::new()),
            num_workers: 0,
            queue_tx: queue,
            queue_rx: AsyncMutex::new(Some(rx)),
            fx: Arc::new(FxScope::new()),
        }
    }

    /// 设置 worker 数（Go `conf.NumWorkers`，bind.go:94-104）。
    #[must_use]
    pub fn with_num_workers(mut self, num_workers: i32) -> Self {
        self.num_workers = num_workers;
        self
    }

    /// 运行时热插 peer（对应 Go `dev.IpcSet("public_key=…\nreplace_allowed_ips=true\n…")`）。
    ///
    /// 同公钥已存在 → 原位替换（Go IpcSet replace 语义，幂等更新）；否则追加。
    /// 热插使 addr→index 路由缓存失效（索引位移），整体清空。
    pub fn add_peer(&self, peer: SharedPeer, cidrs: Vec<smoltcp::wire::IpCidr>) {
        let pub_hex = peer.public_key_hex().to_string();
        let mut table = self.peer_table.write();
        match table.peers.iter().position(|p| p.public_key_hex().eq_ignore_ascii_case(&pub_hex)) {
            Some(i) => {
                table.peers[i] = peer;
                table.allowed_cidrs[i] = cidrs;
            },
            None => {
                table.peers.push(peer);
                table.allowed_cidrs.push(cidrs);
            },
        }
        drop(table);
        self.addr_route.lock().clear();
    }

    /// 运行时移除 peer（对应 Go `dev.IpcSet("public_key=…\nremove=true\n")`）。
    ///
    /// 返回是否确实移除了一个 peer（Go 对不存在的 peer 静默忽略）。
    pub fn remove_peer(&self, public_key_hex: &str) -> bool {
        let mut table = self.peer_table.write();
        let Some(i) = table
            .peers
            .iter()
            .position(|p| p.public_key_hex().eq_ignore_ascii_case(public_key_hex))
        else {
            return false;
        };
        table.peers.remove(i);
        table.allowed_cidrs.remove(i);
        drop(table);
        self.addr_route.lock().clear();
        true
    }

    /// 当前 peer 数。
    #[must_use]
    pub fn peer_count(&self) -> usize {
        self.peer_table.read().peers.len()
    }

    /// 多 peer 模式判定（实时读取——动态 AddUser/RemoveUser 后即时生效）。
    #[must_use]
    fn is_multi(&self) -> bool {
        self.peer_count() > 1
    }

    /// 按 index 取 peer 快照（管理面 / 测试只读用）。
    #[must_use]
    pub fn peer(&self, idx: usize) -> Option<SharedPeer> {
        self.peer_table.read().peers.get(idx).cloned()
    }

    /// 设置 WG 包头 reserved 字段（3 字节，Cloudflare Warp 客户端标记）。
    pub fn set_reserved(&self, reserved: Vec<u8>) {
        *self.reserved.lock() = reserved;
    }

    /// 发送 WG 数据报（reserved 写包头，Go `bind.go:184-190` Send 语义）。
    ///
    /// `Direct`：`send_to(target)`；`Dialed`：XUDP 帧写连接（target 内含于 dest）。
    async fn send_wg(&self, wg: &mut [u8], target: SocketAddr) {
        apply_reserved(wg, &self.reserved.lock().clone());
        match &self.transport {
            WgTransport::Direct(sock) => {
                let _ = sock.send_to(wg, target).await;
            },
            WgTransport::Dialed(d) => {
                if let Err(e) = Arc::clone(d).send(wg).await {
                    crate::WG_LOG.warn(format!("wg dialed send failed error={e}"));
                }
            },
        }
    }

    /// 设置远端 endpoint（client 模式启动时）。
    pub fn set_remote(&self, addr: SocketAddr) {
        *self.remote.lock() = Some(addr);
        if let Some(peer) = self.peer_table.read().peers.first() {
            peer.set_endpoint(addr);
        }
    }

    /// 记录已认证源地址到 peer 的路由缓存，条目数封顶（GH #243）。
    fn note_addr_route(&self, src: SocketAddr, idx: usize) {
        let mut route = self.addr_route.lock();
        if route.len() >= ADDR_ROUTE_MAX_ENTRIES && !route.contains_key(&src) {
            route.clear();
        }
        route.insert(src, idx);
    }

    /// 尝试解封装入站包，返回 (peer_idx, outputs)。
    ///
    /// 单 peer：直接解封装。
    /// 多 peer：先查 addr_route 缓存，miss 时遍历所有 peer。
    fn decapsulate_incoming(&self, data: &[u8], src: SocketAddr) -> Option<(usize, Vec<Output>)> {
        // Go bind.go:47-75 语义：endpoint 仅在包 MAC/解密验证成功后绑定——
        // 伪源 UDP 包不得搅动 roaming 路由（bd 250w）。
        let table = self.peer_table.read();
        if table.peers.len() == 1 {
            let outs = table.peers[0].with_tunnel(|t| t.decapsulate(data)).ok()?;
            table.peers[0].set_endpoint(src);
            *self.remote.lock() = Some(src);
            return Some((0, outs));
        }
        // 查缓存
        let cached = self.addr_route.lock().get(&src).copied();
        if let Some(idx) = cached {
            // 表可能已被 add/remove 热插改变——越界视为 miss
            if let Some(peer) = table.peers.get(idx) {
                if let Ok(outs) = peer.with_tunnel(|t| t.decapsulate(data)) {
                    peer.set_endpoint(src);
                    if !outs.is_empty() {
                        return Some((idx, outs));
                    }
                }
            }
        }
        // 遍历所有 peer（WG MAC 验证确保只有正确 peer 产生输出）；验证成功才绑定
        let mut matched: Option<(usize, Vec<Output>)> = None;
        for (idx, peer) in table.peers.iter().enumerate() {
            if let Ok(outs) = peer.with_tunnel(|t| t.decapsulate(data)) {
                if !outs.is_empty() {
                    peer.set_endpoint(src);
                    matched = Some((idx, outs));
                    break;
                }
            }
        }
        if let Some((idx, outs)) = matched {
            drop(table);
            self.note_addr_route(src, idx);
            return Some((idx, outs));
        }
        None
    }

    /// 根据出站 IP 包目的地址路由到正确 peer。
    fn route_outgoing(&self, ip_pkt: &[u8]) -> usize {
        if self.peer_count() == 1 {
            return 0;
        }
        let dest = match ip_pkt.first() {
            Some(&b) if b >> 4 == 4 && ip_pkt.len() >= 20 => smoltcp::wire::IpAddress::Ipv4(
                smoltcp::wire::Ipv4Address::new(ip_pkt[16], ip_pkt[17], ip_pkt[18], ip_pkt[19]),
            ),
            Some(&b) if b >> 4 == 6 && ip_pkt.len() >= 40 => {
                let mut o = [0u8; 16];
                o.copy_from_slice(&ip_pkt[24..40]);
                smoltcp::wire::IpAddress::Ipv6(smoltcp::wire::Ipv6Address::new(
                    u16::from_be_bytes([o[0], o[1]]),
                    u16::from_be_bytes([o[2], o[3]]),
                    u16::from_be_bytes([o[4], o[5]]),
                    u16::from_be_bytes([o[6], o[7]]),
                    u16::from_be_bytes([o[8], o[9]]),
                    u16::from_be_bytes([o[10], o[11]]),
                    u16::from_be_bytes([o[12], o[13]]),
                    u16::from_be_bytes([o[14], o[15]]),
                ))
            },
            _ => return 0,
        };
        for (idx, cidrs) in self.peer_table.read().allowed_cidrs.iter().enumerate() {
            for cidr in cidrs {
                if cidr.contains_addr(&dest) {
                    return idx;
                }
            }
        }
        0 // fallback
    }

    /// 启动 driver。返回托管句柄（[`Spawned`]）——调用方可丢弃（detach，
    /// drop 不 abort）或 [`Spawned::abort`]（与原 JoinHandle 语义一致）。
    ///
    /// 内部由 [`WgDriver::main_loop`] 编排：读 task + N 个 worker task + 定时器循环。
    /// B6（bd t975）：主任务归 driver 自持 [`FxScope`] 托管（生命周期记账 +
    /// driver 释放兜底 abort）；scope 不接 close，`Err` 仅防编程错误。
    pub async fn spawn(self: Arc<Self>) -> Result<Spawned<()>> {
        let driver = Arc::clone(&self);
        let main_task = async move {
            driver.main_loop().await;
        };
        let handle = self
            .fx
            .spawn_tracked(main_task)
            .map_err(|e| WgError::Driver(format!("wg driver scope closed: {e}")))?;
        Ok(handle)
    }

    /// 主循环——编排读 task、worker 池与定时器（Go bind.go:79-107 `Open`）。
    ///
    /// - Direct 传输：spawn 单读 task（`recv_from` → readQueue）
    /// - Dialed 传输：读 task 由首次拨号时 spawn（`DialedUdp::connect`）
    /// - N 个 worker 并行消费 readQueue（Go `Open` 返回的 N 个 receive func， N =
    ///   `num_workers`，<=0 → CPU 数）
    /// - 本 task 跑定时器循环：update_timers + keepalive + drain_tx → encapsulate
    ///
    /// main_loop future 被 drop（inbound select! 取消）时经 Drop guard 广播
    /// 关停，读 task 与 worker 退出——不泄漏持有的 `Arc<Self>`。
    pub async fn main_loop(self: Arc<Self>) {
        // 双启动保护：readQueue 消费端只能被取一次。
        let Some(rx) = self.queue_rx.lock().await.take() else {
            crate::WG_LOG.warn("wg driver main_loop already started");
            return;
        };
        let (shut_tx, shut_rx) = watch::channel(false);
        struct ShutGuard(watch::Sender<bool>);
        impl Drop for ShutGuard {
            fn drop(&mut self) {
                let _ = self.0.send(true);
            }
        }
        let _shut = ShutGuard(shut_tx);
        crate::WG_LOG.debug(format!(
            "wg driver main loop started peer_count={} workers={}",
            self.peer_count(),
            effective_workers(self.num_workers)
        ));

        match &self.transport {
            WgTransport::Direct(sock) => {
                let sock = Arc::clone(sock);
                let tx = self.queue_tx.clone();
                let mut shut = shut_rx.clone();
                // driver 自持 FxScope（B6 t975）：主循环内部任务同 scope 记账，
                // scope drop（driver 释放）兜底 abort。
                self.fx
                    .spawn_tracked(async move {
                        direct_read_loop(sock, tx, &mut shut).await;
                    })
                    .expect("driver scope is never closed (self-owned)");
            },
            WgTransport::Dialed(d) => d.set_shutdown(shut_rx.clone()),
        }

        let rx = Arc::new(AsyncMutex::new(rx));
        for _ in 0..effective_workers(self.num_workers) {
            let driver = Arc::clone(&self);
            let rx = Arc::clone(&rx);
            let shut = shut_rx.clone();
            // driver 自持 FxScope（B6 t975）：worker 池同 scope 记账。
            self.fx
                .spawn_tracked(async move {
                    driver.worker_loop(rx, shut).await;
                })
                .expect("driver scope is never closed (self-owned)");
        }

        let mut timer = interval(TIMER_INTERVAL);
        // Go time.Ticker 丢 tick 不补发（Burst 是 tokio 默认）
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_keepalive = xray_frame::compat::clock().now_instant();
        let keepalive_interval =
            self.peer(0).and_then(|p| p.with_tunnel(|t| t.keepalive_interval()));
        // tx 出线改事件唤醒（bd jgan9）：smoltcp 一入队就 drain_tx 加密发送，不再
        // 搭 100ms 协议定时器的车。旧形态下对端 ACK/窗口更新单程要等 ≤100ms 才出线，
        // 有效 RTT ~200ms ⇒ 每连接被 64KiB 窗压在 0.33 MB/s。定时器保留为兜底
        // （boringtun 定时器/keepalive 仍按 100ms 语义跑）。
        let tx_wake = self.netstack.lock().await.tx_wake();

        loop {
            let timed = tokio::select! {
                _ = timer.tick() => true,
                _ = tx_wake.notified() => false,
            };
            if timed {
                let timer_batches: Vec<(Option<SocketAddr>, Vec<Output>)> = {
                    let table = self.peer_table.read();
                    let multi = table.peers.len() > 1;
                    table
                        .peers
                        .iter()
                        .map(|peer| {
                            let ep = if multi { peer.endpoint() } else { *self.remote.lock() };
                            let outs = peer.with_tunnel(|t| t.update_timers()).unwrap_or_default();
                            (ep, outs)
                        })
                        .collect()
                };
                for (ep, outs) in timer_batches {
                    if let Some(ep) = ep {
                        for out in outs {
                            if let Output::Network(mut wg) = out {
                                self.send_wg(&mut wg, ep).await;
                            }
                        }
                    }
                }
                if !self.is_multi() {
                    if let Some(interval_secs) = keepalive_interval {
                        if last_keepalive.elapsed().as_secs() >= u64::from(interval_secs) {
                            last_keepalive = xray_frame::compat::clock().now_instant();
                            let ka_outputs =
                                self.peer(0).map(|p| p.with_tunnel(|t| t.encapsulate(&[])));
                            if let Some(Ok(outs)) = ka_outputs {
                                let remote = *self.remote.lock();
                                if let Some(r) = remote {
                                    for out in outs {
                                        if let Output::Network(mut wg) = out {
                                            self.send_wg(&mut wg, r).await;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            let tx_pkts: Vec<Vec<u8>> = {
                let mut stack = self.netstack.lock().await;
                stack.poll(smoltcp::time::Instant::now());
                stack.drain_tx()
            };
            if tx_pkts.is_empty() {
                continue;
            }
            for pkt in &tx_pkts {
                let peer_idx = self.route_outgoing(pkt);
                let encrypted = {
                    let table = self.peer_table.read();
                    let multi = table.peers.len() > 1;
                    let endpoint = if multi {
                        table.peers.get(peer_idx).and_then(|p| p.endpoint())
                    } else {
                        *self.remote.lock()
                    };
                    match endpoint {
                        Some(ep) => table
                            .peers
                            .get(peer_idx)
                            .map(|p| (ep, p.with_tunnel(|t| t.encapsulate(pkt)))),
                        None => None,
                    }
                };
                let Some((ep, enc_outputs)) = encrypted else { continue };
                match enc_outputs {
                    Ok(outs) => {
                        for out in outs {
                            if let Output::Network(mut wg) = out {
                                self.send_wg(&mut wg, ep).await;
                            }
                        }
                    },
                    Err(e) => {
                        crate::WG_LOG.warn(format!("wg encapsulate failed error={e}"));
                    },
                }
            }
        }
    }

    /// worker 循环——消费 readQueue → decapsulate → ingest（Go receive func 主体）。
    async fn worker_loop(
        self: Arc<Self>,
        rx: Arc<AsyncMutex<mpsc::Receiver<WgDatagram>>>,
        mut shut: watch::Receiver<bool>,
    ) {
        loop {
            let WgDatagram { data: pkt, src, _budget } = {
                let mut guard = rx.lock().await;
                tokio::select! {
                    _ = shut.changed() => return,
                    r = guard.recv() => match r {
                        Some(v) => v,
                        None => return,
                    },
                }
            };
            // reserved 已在读 task 清零（Go bind.go:145-149 位于 connectTo 读循环）
            let Some((peer_idx, outputs)) = self.decapsulate_incoming(&pkt, src) else {
                continue;
            };
            let peer_endpoint = self.peer(peer_idx).and_then(|p| p.endpoint());
            let target = if self.is_multi() { peer_endpoint } else { *self.remote.lock() };
            // 出网包先攒后发：netstack 锁只护 ingest/poll，send_wg 的 socket 写
            // 在锁外（旧形态持锁跨 UDP 写，一次写慢就堵死全部 decapsulate）。
            let mut wire: Vec<Vec<u8>> = Vec::new();
            {
                let mut stack = self.netstack.lock().await;
                for out in outputs {
                    match out {
                        Output::Ip(ip) => {
                            stack.ingest_rx(ip);
                        },
                        Output::Network(wg) => wire.push(wg),
                    }
                }
                stack.poll(smoltcp::time::Instant::now());
            }
            if let Some(t) = target {
                for mut wg in wire {
                    self.send_wg(&mut wg, t).await;
                }
            }
        }
    }
}

/// Direct 读循环：`recv_from` → reserved 清零 → readQueue。
async fn direct_read_loop(
    sock: Arc<UdpSocket>,
    queue: DatagramQueue,
    shut: &mut watch::Receiver<bool>,
) {
    let mut buf = vec![0u8; UDP_RECV_BUF_SIZE];
    loop {
        let r = tokio::select! {
            _ = shut.changed() => return,
            r = sock.recv_from(&mut buf) => r,
        };
        let (n, src) = match r {
            Ok(v) => v,
            Err(e) => {
                crate::WG_LOG.error(format!("wg udp recv error error={e}"));
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            },
        };
        if n == 0 {
            continue;
        }
        // Warp 下行可能带非零 reserved——清零后再入队（Go bind.go:145-149）
        let mut pkt = buf[..n].to_vec();
        clear_reserved(&mut pkt);
        if queue.send(pkt, src).await.is_err() {
            return;
        }
    }
}

/// 绑定 UDP socket（双栈 / v4-only / v6-only）。
///
/// `bind_addr` 形如 `"0.0.0.0:0"`（client 随机端口）或 `"0.0.0.0:51820"`（server 固定端口）。
pub async fn bind_udp_socket(bind_addr: &str) -> Result<Arc<UdpSocket>> {
    let sock = xray_transport::udp::bind_udp_no_connreset(bind_addr).await.map_err(WgError::Io)?;
    Ok(Arc::new(sock))
}

#[cfg(test)]
mod tests {
    use xray_common::net::{network::Network, port::Port};
    use xray_frame::PluginContext;
    use xray_xudp::packet::PacketReader;

    use super::*;
    use crate::{
        config::{DeviceConfig, PeerConfig},
        peer::shared_peer,
    };

    fn test_ctx() -> Arc<PluginContext> {
        Arc::new(PluginContext::for_plugin("wireguard"))
    }

    /// 测试用 readQueue（条目容量 + 字节预算）——返回 (入队句柄, 接收端, 字节账)。
    fn test_queue(cap: usize) -> (DatagramQueue, mpsc::Receiver<WgDatagram>, Arc<Semaphore>) {
        let (tx, rx) = mpsc::channel(cap);
        let budget = Arc::new(Semaphore::new(READ_QUEUE_BYTES_CAP));
        (DatagramQueue { tx, budget: Arc::clone(&budget) }, rx, budget)
    }

    fn make_keypair(seed: u8) -> (String, String) {
        use boringtun::x25519::{PublicKey, StaticSecret};
        let secret_bytes: [u8; 32] = [seed; 32];
        let secret = StaticSecret::from(secret_bytes);
        let public = PublicKey::from(&secret);
        (hex::encode(secret_bytes), hex::encode(public.as_bytes()))
    }

    fn v4_cidr(o1: u8, o2: u8, o3: u8, o4: u8) -> smoltcp::wire::IpCidr {
        smoltcp::wire::IpCidr::new(
            smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(o1, o2, o3, o4)),
            32,
        )
    }

    /// 构造多 peer driver（Dialed 假传输——本组测试不跑 main_loop，无需真实 socket）。
    fn make_multi_driver(
        peers: Vec<crate::peer::SharedPeer>,
        cidrs: Vec<Vec<smoltcp::wire::IpCidr>>,
    ) -> WgDriver {
        let dest = Destination::new(
            Address::from_ipv4_bytes([203, 0, 113, 1]),
            Port::new(51820),
            Network::UDP,
        );
        let dialer: DialFn = Arc::new(|_| Box::pin(async { Err("unused".to_string()) }));
        let ns = Arc::new(AsyncMutex::new(WgNetStack::new(&[v4_cidr(10, 0, 0, 1)], 1420)));
        WgDriver::with_transport(
            peers,
            cidrs,
            WgTransport::Dialed(Arc::new(DialedUdp::new(test_ctx(), dialer, dest))),
            ns,
        )
    }

    fn cidr_24(o1: u8, o2: u8, o3: u8) -> smoltcp::wire::IpCidr {
        smoltcp::wire::IpCidr::new(
            smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(o1, o2, o3, 0)),
            24,
        )
    }

    /// AddUser/RemoveUser 热插：追加翻转 is_multi、按公钥移除、重复移除 false。
    #[test]
    fn add_peer_then_remove_peer_updates_table() {
        let (sec_s, pub_a) = make_keypair(0x22);
        let (_, pub_b) = make_keypair(0x33);
        let device = DeviceConfig { secret_key: sec_s, ..Default::default() };
        let static_peer = shared_peer(
            &device,
            &PeerConfig {
                public_key: pub_a,
                allowed_ips: vec!["10.0.1.0/24".into()],
                ..Default::default()
            },
            0,
        )
        .expect("static peer");
        let driver = make_multi_driver(vec![static_peer], vec![vec![cidr_24(10, 0, 1)]]);
        assert_eq!(driver.peer_count(), 1);
        assert!(!driver.is_multi(), "单 peer 模式");

        // AddUser：动态追加（Go dev.IpcSet add），is_multi 即时翻转
        let dyn_session = shared_peer(
            &device,
            &PeerConfig {
                public_key: pub_b.clone(),
                allowed_ips: vec!["10.0.2.0/24".into()],
                ..Default::default()
            },
            1,
        )
        .expect("dyn peer");
        driver.add_peer(dyn_session, vec![cidr_24(10, 0, 2)]);
        assert_eq!(driver.peer_count(), 2);
        assert!(driver.is_multi(), "热插后多 peer 路由即时生效");

        // RemoveUser（Go dev.IpcSet remove=true）
        assert!(driver.remove_peer(&pub_b), "移除已存在 peer 返回 true");
        assert_eq!(driver.peer_count(), 1);
        assert!(!driver.remove_peer(&pub_b), "重复移除返回 false（Go 静默语义）");
    }

    /// 同公钥重复 AddUser = 原位替换（Go IpcSet replace_allowed_ips=true +
    /// users.Store 幂等语义），公钥比较忽略大小写（Go 按 32 字节比较）。
    #[test]
    fn add_peer_same_public_key_replaces_in_place() {
        let (sec_s, pub_a) = make_keypair(0x22);
        let device = DeviceConfig { secret_key: sec_s, ..Default::default() };
        let p1 = shared_peer(
            &device,
            &PeerConfig {
                public_key: pub_a.clone(),
                allowed_ips: vec!["10.0.1.0/24".into()],
                ..Default::default()
            },
            0,
        )
        .expect("p1");
        let driver = make_multi_driver(vec![p1], vec![vec![cidr_24(10, 0, 1)]]);

        let p2 = shared_peer(
            &device,
            &PeerConfig {
                public_key: pub_a.to_uppercase(),
                allowed_ips: vec!["10.0.9.0/24".into()],
                ..Default::default()
            },
            1,
        )
        .expect("p2");
        driver.add_peer(p2, vec![cidr_24(10, 0, 9)]);
        assert_eq!(driver.peer_count(), 1, "同公钥（忽略大小写）原位替换不追加");
        assert_eq!(
            driver.peer(0).expect("peer").public_key_hex(),
            &pub_a.to_uppercase(),
            "会话已替换"
        );
    }

    #[test]
    fn effective_workers_matches_go_open_semantics() {
        // Go bind.go:94-100：<=0 → NumCPU；仍 <=0 → 1；正值原样
        assert_eq!(effective_workers(4), 4);
        assert_eq!(effective_workers(1), 1);
        let default = effective_workers(0);
        assert!(default >= 1, "NumCPU fallback >= 1");
        assert_eq!(effective_workers(-3), default, "负值同默认");
    }

    /// mock system dialer：捕获 dest，返回 duplex Connection（一次性）。
    fn mock_dialer(seen: Arc<Mutex<Option<Destination>>>) -> (DialFn, tokio::io::DuplexStream) {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let slot: Arc<AsyncMutex<Option<tokio::io::DuplexStream>>> =
            Arc::new(AsyncMutex::new(Some(client)));
        let dialer: DialFn = Arc::new(move |dest: &Destination| {
            *seen.lock() = Some(dest.clone());
            let slot = Arc::clone(&slot);
            Box::pin(async move {
                match slot.lock().await.take() {
                    Some(c) => Ok(Box::new(xray_transport::connection::DuplexConnection::new(c))
                        as Box<dyn Connection>),
                    None => Err("unexpected second dial".to_string()),
                }
            })
        });
        (dialer, server)
    }

    #[tokio::test]
    async fn dialed_udp_send_lazy_dials_and_downlink_scrubs_reserved() {
        let seen: Arc<Mutex<Option<Destination>>> = Arc::new(Mutex::new(None));
        let (dialer, mut wire) = mock_dialer(Arc::clone(&seen));
        let dest = Destination::new(
            Address::from_ipv4_bytes([203, 0, 113, 1]),
            Port::new(51820),
            Network::UDP,
        );
        let dialed = Arc::new(DialedUdp::new(test_ctx(), dialer, dest.clone()));
        let (queue, mut rx, _budget) = test_queue(16);
        dialed.set_queue_tx(queue);

        // 上行：send → 惰性拨号 → XUDP 帧（target=dest）出现在对端
        let wg_pkt = vec![4u8, 0xAA, 0xBB, 0xCC, 0xDD];
        Arc::clone(&dialed).send(&wg_pkt).await.expect("send");
        assert_eq!(seen.lock().as_ref(), Some(&dest), "dialer 以 WG endpoint 调用");

        let mut buf = vec![0u8; 1024];
        let n = tokio::time::timeout(Duration::from_secs(2), wire.read(&mut buf))
            .await
            .expect("wire read timeout")
            .expect("wire read");
        let pkt = PacketReader::new(std::io::Cursor::new(&buf[..n]))
            .read_packet()
            .expect("parse frame")
            .expect("one packet");
        assert_eq!(pkt.data(), &wg_pkt[..], "payload = WG 数据报");
        let target = pkt.udp_target().expect("udp target");
        assert_eq!(target.address(), &Address::from_ipv4_bytes([203, 0, 113, 1]));
        assert_eq!(target.port().value(), 51820);

        // 下行：对端写帧（[1..4] 脏）→ readQueue 收到清零后的 payload
        let down = vec![1u8, 9, 9, 9, 5, 5, 5];
        let mut frame = Vec::new();
        {
            let mut pw = PacketWriter::new(&mut frame, dest.clone(), [0u8; 8]);
            pw.write_packet(&down).expect("write frame");
        }
        wire.write_all(&frame).await.expect("wire write");
        let item = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("queue timeout")
            .expect("queued datagram");
        assert_eq!(item.data, vec![1u8, 0, 0, 0, 5, 5, 5], "reserved 清零（Go bind.go:145-149）");
    }

    /// bd cinni：半死连接（读侧 EOF、写侧永久挂住）不得让发送路径停在锁上。
    ///
    /// 旧实现单把异步锁跨拨号与 `write_all`：读侧判死要同一把锁，而第一笔写
    /// 永不返回 → 后续 send 全部堵死、连接永不重拨（静默黑洞）。本测试要求
    /// 「第一笔写仍挂住时，第二笔 send 能立刻重拨并送达」。
    #[tokio::test]
    async fn dialed_send_not_stalled_by_dead_connection_write() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use tokio::io::{AsyncRead, AsyncWrite};

        /// 读侧立即 EOF、写侧永久 `Pending`（对端不收包也不关连接）。
        struct StalledConn;

        impl AsyncRead for StalledConn {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                _buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(())) // EOF
            }
        }

        impl AsyncWrite for StalledConn {
            fn poll_write(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                _buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                std::task::Poll::Pending
            }

            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
        }

        impl Connection for StalledConn {
            fn remote_addr(&self) -> std::io::Result<Option<SocketAddr>> {
                Ok(None)
            }

            fn local_addr(&self) -> std::io::Result<Option<SocketAddr>> {
                Ok(None)
            }
        }

        let dials = Arc::new(AtomicUsize::new(0));
        let (live_client, mut live_peer) = tokio::io::duplex(64 * 1024);
        let live_slot: Arc<AsyncMutex<Option<tokio::io::DuplexStream>>> =
            Arc::new(AsyncMutex::new(Some(live_client)));
        let dialer: DialFn = {
            let dials = Arc::clone(&dials);
            Arc::new(move |_dest: &Destination| {
                let n = dials.fetch_add(1, Ordering::SeqCst);
                let live_slot = Arc::clone(&live_slot);
                Box::pin(async move {
                    if n == 0 {
                        return Ok(Box::new(StalledConn) as Box<dyn Connection>);
                    }
                    match live_slot.lock().await.take() {
                        Some(c) => {
                            Ok(Box::new(xray_transport::connection::DuplexConnection::new(c))
                                as Box<dyn Connection>)
                        },
                        None => Err("unexpected extra dial".to_string()),
                    }
                })
            })
        };
        let dest = Destination::new(
            Address::from_ipv4_bytes([203, 0, 113, 9]),
            Port::new(51820),
            Network::UDP,
        );
        let dialed = Arc::new(DialedUdp::new(test_ctx(), dialer, dest.clone()));
        let (queue, _rx, _budget) = test_queue(16);
        dialed.set_queue_tx(queue);

        // 第一笔 send 拨到半死连接：写永久挂住（旧实现此时持有整把 writer 锁）
        let first = tokio::spawn(Arc::clone(&dialed).send(&[1, 2, 3]));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!first.is_finished(), "半死连接上的写入应挂住");

        // 读侧已 EOF → 槽作废（不等在飞写）→ 第二笔 send 立刻重拨成功
        tokio::time::timeout(Duration::from_secs(2), Arc::clone(&dialed).send(&[4, 5, 6]))
            .await
            .expect("第二笔 send 不得被死连接堵住")
            .expect("重拨成功");
        assert_eq!(dials.load(Ordering::SeqCst), 2, "死连接被作废后重拨（旧实现永不重拨）");
        first.abort();

        // 帧落到新连接对端
        let mut buf = vec![0u8; 1024];
        let n = tokio::time::timeout(Duration::from_secs(2), live_peer.read(&mut buf))
            .await
            .expect("wire read timeout")
            .expect("wire read");
        let pkt = PacketReader::new(std::io::Cursor::new(&buf[..n]))
            .read_packet()
            .expect("parse frame")
            .expect("one packet");
        assert_eq!(pkt.data(), &[4, 5, 6], "payload 落在重拨后的连接");
    }

    /// bd cinni 压测（并发面）：N 路并发 send 打在同一条半死连接上——
    /// ① 无挂死：全部在有界时间内返回错误（旧实现第一笔写永久持锁，后续全堵）；
    /// ② 拨号单飞：并发首次拨号只产生一条连接；
    /// ③ 判死后水位不再重复付超时（迟到的等待者立即拿到 retired 错误）。
    #[tokio::test]
    async fn dialed_send_concurrent_stalled_writes_bounded_and_single_flight() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use tokio::io::{AsyncRead, AsyncWrite};

        /// 连接活着（读侧 pending，不 EOF）、对端不收包 → 写永久 `Pending`。
        struct HalfDeadConn {
            /// 对端句柄保活：drop 即 EOF（本重试语义要"活着但没收包"）。
            _peer: tokio::io::DuplexStream,
        }

        impl AsyncRead for HalfDeadConn {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                _buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Pending // 无下行数据也不 EOF
            }
        }

        impl AsyncWrite for HalfDeadConn {
            fn poll_write(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                _buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                std::task::Poll::Pending // 对端从不读，缓冲永不满/永不接受
            }

            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
        }

        impl Connection for HalfDeadConn {
            fn remote_addr(&self) -> std::io::Result<Option<SocketAddr>> {
                Ok(None)
            }

            fn local_addr(&self) -> std::io::Result<Option<SocketAddr>> {
                Ok(None)
            }
        }

        const CONCURRENCY: usize = 8;
        let dials = Arc::new(AtomicUsize::new(0));
        let dialer: DialFn = {
            let dials = Arc::clone(&dials);
            Arc::new(move |_dest: &Destination| {
                dials.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    let (_ours, peer) = tokio::io::duplex(8);
                    Ok(Box::new(HalfDeadConn { _peer: peer }) as Box<dyn Connection>)
                })
            })
        };
        let dest = Destination::new(
            Address::from_ipv4_bytes([203, 0, 113, 77]),
            Port::new(51820),
            Network::UDP,
        );
        let dialed = Arc::new(DialedUdp::new(test_ctx(), dialer, dest));
        let (queue, _rx, _budget) = test_queue(16);
        dialed.set_queue_tx(queue);

        // 并发首发：同时进入 send（同一轮调度内 fetch 槽 → 触发单飞拨号）
        let mut tasks = Vec::with_capacity(CONCURRENCY);
        for i in 0..CONCURRENCY {
            let d = Arc::clone(&dialed);
            tasks.push(tokio::spawn(async move { d.send(&[i as u8, 1, 2]).await }));
        }
        let mut errs = 0usize;
        // 有界等待：单连接一次写超时 + 余量；旧实现此处置永久挂死。
        let deadline = tokio::time::timeout(DIALED_WRITE_TIMEOUT + Duration::from_secs(5), async {
            for t in tasks {
                let r = t.await.expect("task must not panic");
                assert!(r.is_err(), "半死连接上的 send 必须报错");
                errs += 1;
            }
        });
        deadline.await.expect("并发 send 不得挂死（bd cinni）");
        assert_eq!(errs, CONCURRENCY, "每路 send 都有明确错误返回，无静默成功");
        assert_eq!(
            dials.load(Ordering::SeqCst),
            1,
            "并发首次拨号单飞：只拨一条连接（无重复连接泄漏）"
        );
    }

    /// 双 driver 真握手贯穿 worker 池（num_workers=2 两侧）——证明多 worker
    /// 拓扑下收发/解封装/入栈全链路不回归。
    #[tokio::test]
    async fn driver_pair_handshake_with_multiple_workers() {
        let (sec_c, pub_c) = make_keypair(0x11);
        let (sec_s, pub_s) = make_keypair(0x22);

        let server_sock = bind_udp_socket("127.0.0.1:0").await.expect("server bind");
        let server_addr = server_sock.local_addr().expect("server addr");

        let server_cfg = DeviceConfig {
            secret_key: sec_s,
            endpoint: vec!["10.0.0.1/32".into()],
            ..Default::default()
        };
        let server_peer =
            shared_peer(&server_cfg, &PeerConfig { public_key: pub_c, ..Default::default() }, 0)
                .expect("server peer");
        let server_ns = Arc::new(AsyncMutex::new(WgNetStack::new(&[v4_cidr(10, 0, 0, 1)], 1420)));
        let server =
            Arc::new(WgDriver::new(server_peer, server_sock, server_ns).with_num_workers(2));
        xray_common::testing::spawn(
            "driver-pair-handshake-with-multiple-workers",
            Arc::clone(&server).main_loop(),
        );

        let client_cfg = DeviceConfig {
            secret_key: sec_c,
            endpoint: vec!["10.0.0.2/32".into()],
            peers: vec![PeerConfig {
                public_key: pub_s,
                endpoint: format!("127.0.0.1:{}", server_addr.port()),
                ..Default::default()
            }],
            ..Default::default()
        };
        let client_peer = shared_peer(&client_cfg, &client_cfg.peers[0], 0).expect("client peer");
        let client_sock = bind_udp_socket("127.0.0.1:0").await.expect("client bind");
        let client_ns = Arc::new(AsyncMutex::new(WgNetStack::new(&[v4_cidr(10, 0, 0, 2)], 1420)));
        let client =
            Arc::new(WgDriver::new(client_peer, client_sock, client_ns).with_num_workers(2));
        client.set_remote(server_addr);
        xray_common::testing::spawn(
            "driver-pair-handshake-with-multiple-workers",
            Arc::clone(&client).main_loop(),
        );

        // 触发握手：client netstack UDP socket 发往 10.0.0.1:53 → tx →
        // timer encapsulate 产生 handshake init（tunnel.rs setup_handshake 模式）
        {
            let mut s = client.netstack.lock().await;
            let h = s.add_udp_socket();
            s.with_udp_socket(h, |sock| {
                crate::dispatcher::bind_ephemeral(sock);
                let _ = sock.send_slice(
                    b"go",
                    smoltcp::wire::IpEndpoint::new(
                        smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(
                            10, 0, 0, 1,
                        )),
                        53,
                    ),
                );
            });
        }

        let deadline = xray_frame::compat::clock().now_instant() + Duration::from_secs(10);
        loop {
            if client.peer(0).is_some_and(|p| p.is_online())
                && server.peer(0).is_some_and(|p| p.is_online())
            {
                break;
            }
            assert!(
                xray_frame::compat::clock().now_instant() < deadline,
                "handshake not completed within 10s (client online: {}, server online: {})",
                client.peer(0).is_some_and(|p| p.is_online()),
                server.peer(0).is_some_and(|p| p.is_online())
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// bd 250w：endpoint 仅在解密验证成功后绑定——伪源 UDP 包不得改写
    /// roaming endpoint / remote（Go bind.go:47-75）。
    #[tokio::test]
    async fn spurious_packet_does_not_touch_single_peer_endpoint() {
        let (sec_c, pub_c) = make_keypair(0x11);
        let (sec_s, pub_s) = make_keypair(0x22);
        let device = DeviceConfig { secret_key: sec_s, ..Default::default() };
        let peer = shared_peer(&device, &PeerConfig { public_key: pub_c, ..Default::default() }, 0)
            .expect("peer");
        let driver = make_multi_driver(vec![peer], vec![vec![]]);

        let src: std::net::SocketAddr = "198.51.100.9:51820".parse().expect("addr");

        // 垃圾包（非 WG 格式，MAC 验证必败）：endpoint 不得被绑定
        let junk = vec![0xFFu8; 64];
        assert!(driver.decapsulate_incoming(&junk, src).is_none());
        assert_eq!(driver.peer(0).unwrap().endpoint(), None, "伪源包不得绑定 endpoint");
        assert_eq!(*driver.remote.lock(), None);

        // 有效握手 init（真 client key）→ decapsulate Ok → endpoint 绑定
        let client_cfg = DeviceConfig {
            secret_key: sec_c,
            peers: vec![PeerConfig { public_key: pub_s, ..Default::default() }],
            ..Default::default()
        };
        let mut client_tunnel =
            crate::tunnel::Tunnel::from_config(&client_cfg, &client_cfg.peers[0]).expect("tunnel");
        let outs = client_tunnel.encapsulate(&[]).expect("handshake init");
        let init = outs
            .iter()
            .find_map(|o| match o {
                Output::Network(wg) => Some(wg.clone()),
                _ => None,
            })
            .expect("handshake init packet");
        let (idx, _) = driver.decapsulate_incoming(&init, src).expect("valid init decapsulates");
        assert_eq!(idx, 0);
        assert_eq!(driver.peer(0).unwrap().endpoint(), Some(src), "解密验证成功后绑定 endpoint");
        assert_eq!(*driver.remote.lock(), Some(src));
    }

    /// GH #243：addr_route 缓存必须有上界并淘汰，不得随漫游源地址无限增长。
    #[test]
    fn addr_route_cache_is_bounded_and_evicts() {
        let (sec_s, pub_a) = make_keypair(0x11);
        let (_, pub_b) = make_keypair(0x33);
        let device = DeviceConfig { secret_key: sec_s, ..Default::default() };
        let pa = shared_peer(&device, &PeerConfig { public_key: pub_a, ..Default::default() }, 0)
            .expect("peer a");
        let pb = shared_peer(&device, &PeerConfig { public_key: pub_b, ..Default::default() }, 1)
            .expect("peer b");
        let driver = make_multi_driver(vec![pa, pb], vec![vec![], vec![]]);

        for i in 0..ADDR_ROUTE_MAX_ENTRIES {
            let src: SocketAddr =
                format!("198.51.100.{}:{}", 1 + i / 65535, 1024 + i % 65535).parse().expect("addr");
            driver.note_addr_route(src, i % 2);
        }
        assert_eq!(driver.addr_route.lock().len(), ADDR_ROUTE_MAX_ENTRIES);

        let extra: SocketAddr = "203.0.113.250:40000".parse().expect("addr");
        driver.note_addr_route(extra, 1);
        let route = driver.addr_route.lock();
        assert_eq!(route.len(), 1, "满额后必须清空缓存再写入，不得越界增长");
        assert_eq!(route.get(&extra), Some(&1));
    }

    /// bd 250w 多 peer：伪源包遍历全部 peer 失败后不绑定任何 peer endpoint。
    #[tokio::test]
    async fn multi_peer_spurious_packet_binds_nothing() {
        let (sec_s, pub_a) = make_keypair(0x11);
        let (_, pub_b) = make_keypair(0x33);
        let device = DeviceConfig { secret_key: sec_s, ..Default::default() };
        let pa = shared_peer(&device, &PeerConfig { public_key: pub_a, ..Default::default() }, 0)
            .expect("peer a");
        let pb = shared_peer(&device, &PeerConfig { public_key: pub_b, ..Default::default() }, 1)
            .expect("peer b");
        let driver = make_multi_driver(vec![pa, pb], vec![vec![], vec![]]);
        let bogus: std::net::SocketAddr = "198.51.100.9:4444".parse().expect("addr");
        let junk = vec![0xFFu8; 64];
        assert!(driver.decapsulate_incoming(&junk, bogus).is_none());
        for i in 0..2 {
            assert_eq!(driver.peer(i).unwrap().endpoint(), None, "伪源包不绑定任何 peer");
        }
    }

    /// bd ttni：双用户下行各归各——route_outgoing 按 allowed_cidrs 命中
    /// 各自 peer（解析丢弃 allowedIPs 时全发 peers[0] 的旧行为回归面）。
    #[test]
    fn route_outgoing_dispatches_by_allowed_cidrs() {
        let (sec_s, pub_a) = make_keypair(0x11);
        let (_, pub_b) = make_keypair(0x33);
        let device = DeviceConfig { secret_key: sec_s, ..Default::default() };
        let pa = shared_peer(
            &device,
            &PeerConfig {
                public_key: pub_a,
                allowed_ips: vec!["10.0.1.0/24".into()],
                ..Default::default()
            },
            0,
        )
        .expect("peer a");
        let pb = shared_peer(
            &device,
            &PeerConfig {
                public_key: pub_b,
                allowed_ips: vec!["10.0.2.0/24".into()],
                ..Default::default()
            },
            1,
        )
        .expect("peer b");
        let driver =
            make_multi_driver(vec![pa, pb], vec![vec![cidr_24(10, 0, 1)], vec![cidr_24(10, 0, 2)]]);

        // 下行 IPv4 包：dst 10.0.1.7 → peer0；dst 10.0.2.9 → peer1
        let pkt_for_a = make_ipv4_probe([10, 0, 1, 7]);
        let pkt_for_b = make_ipv4_probe([10, 0, 2, 9]);
        assert_eq!(driver.route_outgoing(&pkt_for_a), 0, "user a 下行归 peer a");
        assert_eq!(driver.route_outgoing(&pkt_for_b), 1, "user b 下行归 peer b");
    }

    /// 20 字节 IPv4 头探针（version=4，dst = 最后 4 字节）。
    fn make_ipv4_probe(dst: [u8; 4]) -> Vec<u8> {
        let mut pkt = vec![0u8; 20];
        pkt[0] = 0x40;
        pkt[16..20].copy_from_slice(&dst);
        pkt
    }

    /// GH #492 回归：旧连接的读 task 收尾（EOF）不得清掉重拨后的新连接。
    ///
    /// 修复前 `read_loop` 收尾无条件清槽：A 写失败 → 下一次 send 重拨 B → A 的读侧
    /// 迟到 EOF 仍清掉 B ⇒ 再下一次 send 多拨一次（连接抖动 + 丢包重试）。
    #[tokio::test]
    async fn stale_read_loop_cleanup_preserves_replacement_connection() {
        use std::{
            pin::Pin,
            sync::atomic::{AtomicBool, AtomicUsize, Ordering},
            task::{Context, Poll},
        };

        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

        /// 写永久失败；读侧挂起，直到 `release` 关闭/发消息才返回 EOF。
        struct DeadWriteConn {
            release: mpsc::Receiver<()>,
            polled: Arc<AtomicBool>,
        }

        impl AsyncRead for DeadWriteConn {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                let this = self.as_mut().get_mut();
                match this.release.poll_recv(cx) {
                    Poll::Ready(_) => {
                        this.polled.store(true, Ordering::SeqCst);
                        Poll::Ready(Ok(())) // EOF
                    },
                    Poll::Pending => Poll::Pending,
                }
            }
        }

        impl AsyncWrite for DeadWriteConn {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                Poll::Ready(Err(std::io::Error::other("dead connection")))
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        impl Connection for DeadWriteConn {
            fn remote_addr(&self) -> std::io::Result<Option<SocketAddr>> {
                Ok(None)
            }

            fn local_addr(&self) -> std::io::Result<Option<SocketAddr>> {
                Ok(None)
            }
        }

        /// 可写连接：把每次写入追加到共享缓冲（证明替换连接仍可用且内容正确）。
        struct RecordingConn {
            frames: Arc<Mutex<Vec<Vec<u8>>>>,
        }

        impl AsyncRead for RecordingConn {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }
        }

        impl AsyncWrite for RecordingConn {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                self.frames.lock().push(buf.to_vec());
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        impl Connection for RecordingConn {
            fn remote_addr(&self) -> std::io::Result<Option<SocketAddr>> {
                Ok(None)
            }

            fn local_addr(&self) -> std::io::Result<Option<SocketAddr>> {
                Ok(None)
            }
        }

        let dials = Arc::new(AtomicUsize::new(0));
        let polled = Arc::new(AtomicBool::new(false));
        let frames = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let (release_tx, release_rx) = mpsc::channel::<()>(1);
        let release_slot = Arc::new(Mutex::new(Some(release_rx)));
        let dialer: DialFn = {
            let dials = Arc::clone(&dials);
            let polled = Arc::clone(&polled);
            let frames = Arc::clone(&frames);
            let release_slot = Arc::clone(&release_slot);
            Arc::new(move |_dest: &Destination| {
                let n = dials.fetch_add(1, Ordering::SeqCst);
                let polled = Arc::clone(&polled);
                let frames = Arc::clone(&frames);
                let release_slot = Arc::clone(&release_slot);
                Box::pin(async move {
                    if n == 0 {
                        let release =
                            release_slot.lock().take().expect("first dial owns the gated reader");
                        return Ok(
                            Box::new(DeadWriteConn { release, polled }) as Box<dyn Connection>
                        );
                    }
                    Ok(Box::new(RecordingConn { frames }) as Box<dyn Connection>)
                })
            })
        };
        let dest = Destination::new(
            Address::from_ipv4_bytes([203, 0, 113, 11]),
            Port::new(51820),
            Network::UDP,
        );
        let dialed = Arc::new(DialedUdp::new(test_ctx(), dialer, dest));
        let (queue, _rx, _budget) = test_queue(16);
        dialed.set_queue_tx(queue);

        // ① A 的写失败 → A 出槽
        assert!(Arc::clone(&dialed).send(&[1]).await.is_err(), "A 的写必须失败");
        // ② 重拨 B；A 的读 task 仍挂在读侧
        Arc::clone(&dialed).send(&[2, 2]).await.expect("B installed");
        assert_eq!(dials.load(Ordering::SeqCst), 2, "A 出槽后重拨一次");

        // ③ 放行 A 的读侧 EOF，等它跑到收尾（drop_conn）
        drop(release_tx);
        for _ in 0..1000 {
            if polled.load(Ordering::SeqCst) {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(polled.load(Ordering::SeqCst), "A 的读 task 必须观测到 EOF");

        // ④ 下一次 send 必须复用 B（若 A 的收尾误清槽，会再拨一次并拿走同一份写入）
        Arc::clone(&dialed).send(&[3, 3, 3]).await.expect("B still installed");
        assert_eq!(dials.load(Ordering::SeqCst), 2, "旧读 task 收尾不得清掉替换连接");

        // ⑤ B 收到两帧，证明 B 仍可用
        let wire: Vec<u8> = frames.lock().iter().flatten().copied().collect();
        let mut reader = PacketReader::new(std::io::Cursor::new(&wire[..]));
        for expect in [&[2u8, 2][..], &[3, 3, 3][..]] {
            let pkt = reader.read_packet().expect("parse frame").expect("one packet");
            assert_eq!(pkt.data(), expect);
        }
    }

    /// GH #202：一次读内的多条合帧逐条入队；半帧跨读边界保留；坏帧丢弃重同步。
    ///
    /// 用按块投喂的假连接控制**读边界**（真实流式读无法确定性切开），断言游标消费
    /// 与旧逐帧 `drain` 实现的可观测语义一致。
    #[tokio::test]
    async fn dialed_read_loop_consumes_coalesced_frames_and_recovers() {
        use std::{
            pin::Pin,
            task::{Context, Poll},
        };

        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

        /// 每次 `poll_read` 交出一块（mpsc 一项 = 一次读）；发送端 drop = EOF。
        struct ChunkedConn {
            chunks: mpsc::Receiver<Vec<u8>>,
        }

        impl AsyncRead for ChunkedConn {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                match self.chunks.poll_recv(cx) {
                    Poll::Ready(Some(chunk)) => {
                        buf.put_slice(&chunk);
                        Poll::Ready(Ok(()))
                    },
                    Poll::Ready(None) => Poll::Ready(Ok(())), // EOF
                    Poll::Pending => Poll::Pending,
                }
            }
        }

        impl AsyncWrite for ChunkedConn {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        impl Connection for ChunkedConn {
            fn remote_addr(&self) -> std::io::Result<Option<SocketAddr>> {
                Ok(None)
            }

            fn local_addr(&self) -> std::io::Result<Option<SocketAddr>> {
                Ok(None)
            }
        }

        let dest = Destination::new(
            Address::from_ipv4_bytes([203, 0, 113, 12]),
            Port::new(51820),
            Network::UDP,
        );
        let dialer: DialFn = Arc::new(|_| Box::pin(async { Err("unused".to_string()) }));
        let dialed = Arc::new(DialedUdp::new(test_ctx(), dialer, dest.clone()));
        let (queue, mut rx, budget) = test_queue(16);
        dialed.set_queue_tx(queue);

        let (chunk_tx, chunk_rx) = mpsc::channel(16);
        let conn = Box::new(ChunkedConn { chunks: chunk_rx }) as Box<dyn Connection>;
        let (read, write) = tokio::io::split(conn);
        let cw = Arc::new(ConnWriter { write: AsyncMutex::new(write) });
        let reader = tokio::spawn({
            let dialed = Arc::clone(&dialed);
            async move { dialed.read_loop(read, cw).await }
        });

        let frame = |payload: &[u8]| {
            let mut f = Vec::new();
            PacketWriter::new(&mut f, dest.clone(), [0u8; 8])
                .write_packet(payload)
                .expect("write frame");
            f
        };

        // ① 一次读三条合帧：逐条入队且顺序不变
        let mut coalesced = frame(b"a");
        coalesced.extend_from_slice(&frame(b"bb"));
        coalesced.extend_from_slice(&frame(b"ccc"));
        chunk_tx.send(coalesced).await.expect("send chunk");
        for expect in [&b"a"[..], &b"bb"[..], &b"ccc"[..]] {
            let item = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .expect("queue timeout")
                .expect("queued datagram");
            assert_eq!(item.data.as_slice(), expect);
            drop(item);
        }

        // ② 半帧跨读边界：不提前入队，补齐后交付
        let split = frame(b"spl");
        let cut = split.len() - 2;
        chunk_tx.send(split[..cut].to_vec()).await.expect("head chunk");
        assert!(
            tokio::time::timeout(Duration::from_millis(100), rx.recv()).await.is_err(),
            "半帧不得入队"
        );
        chunk_tx.send(split[cut..].to_vec()).await.expect("tail chunk");
        let item = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("queue timeout")
            .expect("queued datagram");
        assert_eq!(item.data.as_slice(), b"spl");
        drop(item);

        // ③ 坏帧（未知 status）丢弃已累积字节重同步，后续有效帧仍交付
        chunk_tx.send(vec![0x00, 0x04, 0x00, 0x00, 0x7F, 0x00]).await.expect("bad frame");
        chunk_tx.send(frame(b"aft")).await.expect("valid after bad");
        let item = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("queue timeout")
            .expect("queued datagram");
        assert_eq!(item.data.as_slice(), b"aft");
        drop(item);

        // ④ 每条出队后字节预算归还（无滞留）
        assert_eq!(budget.available_permits(), READ_QUEUE_BYTES_CAP, "出队即归还字节预算");

        drop(chunk_tx); // EOF → read_loop 退出
        tokio::time::timeout(Duration::from_secs(2), reader)
            .await
            .expect("reader exits on EOF")
            .expect("no panic");
    }

    /// GH #242：readQueue 按保留字节封顶——混合大小突发不得超上限，出队/关闭即归还。
    #[tokio::test]
    async fn read_queue_byte_budget_bounds_retained_and_releases() {
        let (queue, mut rx, budget) = test_queue(READ_QUEUE_CAP);
        let src: SocketAddr = "203.0.113.7:51820".parse().expect("addr");

        // 满包填满字节账：条目容量（1024）远未用完，证明封顶的是字节不是条数
        let full = READ_QUEUE_BYTES_CAP / UDP_RECV_BUF_SIZE;
        for _ in 0..full {
            queue.send(vec![0u8; UDP_RECV_BUF_SIZE], src).await.expect("fits");
        }
        let retained = READ_QUEUE_BYTES_CAP - budget.available_permits();
        assert_eq!(retained, full * UDP_RECV_BUF_SIZE, "入队即全额记账");

        // 字节账满后继续 send 必须背压（不突破上限、不丢包）
        assert!(
            tokio::time::timeout(Duration::from_millis(100), queue.send(vec![0u8; 100], src))
                .await
                .is_err(),
            "字节预算满时必须背压"
        );

        // 出队一条 → 许可随条目 Drop 归还
        let item = rx.recv().await.expect("queued datagram");
        drop(item);
        assert_eq!(
            budget.available_permits(),
            READ_QUEUE_BYTES_CAP - (full - 1) * UDP_RECV_BUF_SIZE,
            "出队即归还"
        );
        queue.send(vec![0u8; 100], src).await.expect("小包在归还后可入队");

        // 接收端关闭 → send 报错；滞留条目与失败路径许可全部归还（无泄漏）
        drop(rx);
        assert!(queue.send(vec![1u8; 10], src).await.is_err(), "关闭的队列 send 必须报错");
        assert_eq!(budget.available_permits(), READ_QUEUE_BYTES_CAP, "关闭后全部归还");
    }

    /// GH #242：Direct 传输读循环走同一字节账——入队即扣、出队即还、停机退出。
    #[tokio::test]
    async fn direct_read_loop_charges_and_releases_queue_bytes() {
        let sock = bind_udp_socket("127.0.0.1:0").await.expect("bind");
        let addr = sock.local_addr().expect("local addr");
        let (queue, mut rx, budget) = test_queue(READ_QUEUE_CAP);
        let (shut_tx, mut shut_rx) = watch::channel(false);
        let loop_queue = queue.clone();
        let reader = tokio::spawn(async move {
            direct_read_loop(sock, loop_queue, &mut shut_rx).await;
        });

        let peer = UdpSocket::bind("127.0.0.1:0").await.expect("peer bind");
        peer.send_to(&[9, 9, 9, 9], addr).await.expect("send datagram");
        let item = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("queue timeout")
            .expect("queued datagram");
        assert_eq!(item.data, vec![9, 0, 0, 0], "reserved 清零（Go bind.go:145-149）");
        assert_eq!(budget.available_permits(), READ_QUEUE_BYTES_CAP - 4, "入队即记账");
        drop(item);
        assert_eq!(budget.available_permits(), READ_QUEUE_BYTES_CAP, "出队即归还");

        let _ = shut_tx.send(true);
        tokio::time::timeout(Duration::from_secs(2), reader)
            .await
            .expect("read loop stops on shutdown")
            .expect("no panic");
    }
}
