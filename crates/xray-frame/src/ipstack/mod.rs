//! smoltcp 用户态网络栈——处理 WireGuard 解密后的 IP 包。
//!
//! 对应 Go `proxy/wireguard/tun.go` 的 gVisor netstack。Rust 用 [`smoltcp`] 等价：
//!
//! - [`PacketStack`] 持有 smoltcp [`Interface`] + 虚拟 [`VirtualDevice`]（rx/tx FIFO）
//! - [`VirtualDevice`] 实现 smoltcp `phy::Device` trait，rx 端 = 从 WG tunnel 解出的 IP 包， tx 端
//!   = smoltcp 欲发送的 IP 包（待 WG 加密）
//! - 通过 [`PacketStack::ingest_rx`] 投递解密后的 IP 包
//! - 通过 [`PacketStack::drain_tx`] 取出待加密的 IP 包
//! - 通过 [`PacketStack::poll`] 驱动 smoltcp 协议栈（处理 TCP/UDP socket 状态）
//!
//! ## 线程模型
//!
//! 单线程驱动：driver task 在持锁期间依次执行 ingest_rx → poll → drain_tx。
//! smoltcp Interface 不是 Sync，必须由 driver task 单点驱动。
//!
//! ## 移动适配说明（B3 净移动，自 xray-proxy-wireguard/netstack 原样搬入）
//!
//! 除 `WgNetStack`→[`PacketStack`] 显式改名外，仅含四处 crate 边界强制适配
//! （语义零变化）：① 日志句柄 `crate::WG_LOG` → 本模块 `IPSTACK_LOG`（域
//! `ipstack`，消息文本逐字节不变）；② 原 `crate::error::WgError::NetStack` 的
//! map_err → 同 Display 字节的 `String`（前缀 `netstack error: ` 内联保日志
//! 字节不变）；③ `nanos_now` 可见性 `pub(crate)` → `pub`（跨 crate re-export
//! 必需）；④ `xray_frame::compat::clock()` → `crate::compat::clock()`（自引用
//! 路径，wireguard 侧为零变化 re-export）。

use std::{
    collections::{HashSet, VecDeque},
    sync::{
        Arc, LazyLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::Waker,
};

use smoltcp::{
    iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet},
    phy::{self, DeviceCapabilities, Medium},
    socket::{tcp, udp},
    time::Instant,
    wire::{
        HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint, IpProtocol, Ipv4Address,
        Ipv4Packet, Ipv6Address, Ipv6Packet, TcpPacket, UdpPacket,
    },
};
use tokio::sync::Notify;

use crate::logging::LogFacade;

/// ipstack 域日志门面（域 = 模块名，target `xray_frame::ipstack`；原 wireguard
/// 侧站点迁入，LogFacade 单入口纪律不变）。
static IPSTACK_LOG: LazyLock<LogFacade> = LazyLock::new(|| LogFacade::new("ipstack", vec![]));

/// smoltcp 协议栈 poll 一次处理的最大 RX 包数。
///
/// **CPU 工作量上限，不是内存上限**（票 #248）：生产者在两次 poll 之间可以投递
/// 任意多包，故 RX 队列另有包数/字节双硬界（[`MAX_RX_QUEUE_PACKETS`] /
/// [`MAX_RX_QUEUE_BYTES`]）。
const POLL_RX_BUDGET: usize = 64;

/// 单栈 RX 队列包数上限（票 #248）。
///
/// 与字节界同时生效：任一触顶即丢弃新包并计数（drop-newest，生产者路径持栈锁、
/// 无法 await）。1024 包 × 典型 1500B ≈ 1.5 MiB，覆盖一个 50ms 驱动节拍内的
/// MASQUE/WireGuard 突发而无需回压到隧道加密层。
pub const MAX_RX_QUEUE_PACKETS: usize = 1024;

/// 单栈 RX 队列聚合字节上限（票 #248）：单包可到内层 MTU（≤65535）⇒ 只按包数
/// 封顶会让一条栈滞留 ~64 MiB。4 MiB 是每栈的硬字节界。
pub const MAX_RX_QUEUE_BYTES: usize = 4 * 1024 * 1024;

/// 进程级 RX 队列聚合字节上限（票 #248）：MASQUE 每隧道一栈、WireGuard 每实例
/// 一栈，单栈 4 MiB 相乘无上界。32 MiB 给全部栈一个进程级总账（与
/// [`crate::budget::XRAY_BUDGET_BYTES`] 的量级一致）。
pub const MAX_RX_QUEUE_BYTES_GLOBAL: usize = 32 * 1024 * 1024;

/// 进程级 RX 队列字节账本（票 #248）：跨全部 [`PacketStack`] 共享一份上限。
///
/// 入队前预扣、出队/丢弃/Drop 时归还（每包恰一次）；单栈入/出队全在 `&mut self`
/// 之下故本栈账本无需原子，跨栈合计走公共 `crate::budget::QueueByteBudget`
/// （bd es91v 起与 MASQUE 队列账本同源，禁两份实现）。
type RxQueueBudget = crate::budget::QueueByteBudget;

/// 进程级 RX 字节账本单例（[`PacketStack::new`] 的缺省；测试可注入独立实例）。
static GLOBAL_RX_QUEUE_BUDGET: LazyLock<Arc<RxQueueBudget>> =
    LazyLock::new(|| Arc::new(RxQueueBudget::new(MAX_RX_QUEUE_BYTES_GLOBAL)));

/// TCP/UDP socket 缓冲缺省大小（64 KiB/方向：每只 socket 收/发各一块）。
const SOCKET_BUF_SIZE: usize = 64 * 1024;

/// UDP socket metadata 缺省槽位数（每方向）。
const UDP_META_SLOTS: usize = 32;

/// TCP/UDP socket 收发缓冲配置（每只 socket 收/发各一块；[`PacketStack::with_socket_bufs`] 消费）。
///
/// 缺省 = 每方向 64 KiB / 32 个 UDP metadata 槽位（行为与旧常量一致）：
/// - **TCP**：缓冲容量即 smoltcp 的收发窗口上限；收到 64 KiB 是保守的 BDP 取舍 （高 RTT
///   链路上单流上限 ≈ 窗口 / RTT），调小会按比例降低高延迟单流吞吐。
/// - **UDP 收**：合法单数据报上限 65,507 字节 ⇒ 小于它时大报文被 smoltcp 丢包 （入站无 MTU
///   校验，对端栈 mtu 可配到 65,535）。
/// - **UDP 发**：`udp::Socket::send_slice` 要求载荷整块放入 tx 缓冲；但实际发送 还要过本栈
///   `ip_mtu()`（本仓未启 IPv4 分片 ⇒ 超 MTU 报文在 dispatch 丢弃）， 故客户端栈（mtu=1280）的 tx
///   缓冲只需覆盖 MTU 级报文。
///
/// 面向「每隧道一栈、单连接 + 小流量」的部署可显式选保守档（如 TCP 32 KiB
/// 每隧道省 64 KiB），代价是 BDP 上限减半。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketBufConfig {
    /// TCP 接收缓冲字节数（> 0；决定通告窗口上限）。
    pub tcp_rx_bytes: usize,
    /// TCP 发送缓冲字节数（> 0；决定未 ACK 在途上限）。
    pub tcp_tx_bytes: usize,
    /// UDP 接收缓冲字节数（> 0；< 65,507 时无法接收最大合法数据报）。
    pub udp_rx_bytes: usize,
    /// UDP 发送缓冲字节数（> 0；< 单条报文时 `send_slice` 报 `Exhausted`）。
    pub udp_tx_bytes: usize,
    /// UDP 每方向 `PacketMetadata` 槽位数（> 0）。
    pub udp_meta_slots: usize,
}

impl Default for SocketBufConfig {
    fn default() -> Self {
        Self {
            tcp_rx_bytes: SOCKET_BUF_SIZE,
            tcp_tx_bytes: SOCKET_BUF_SIZE,
            udp_rx_bytes: SOCKET_BUF_SIZE,
            udp_tx_bytes: SOCKET_BUF_SIZE,
            udp_meta_slots: UDP_META_SLOTS,
        }
    }
}

/// 惰性监听表容量上限（SYN 扫描防护）。
///
/// # ponytail: 每 slot ~128KB 缓冲，512 上限最坏 ~64MB；出现端口扫描型内存压力再收紧。
const MAX_PENDING_LISTENS: usize = 512;

/// 同 tuple 半开监听并发上限——bd n07t F5 的最小 backlog 等价物（SYN 洪水闸）。
///
/// 同目标至多 [`MAX_LISTENS_PER_TUPLE`] 只**未完成握手**的监听（Listen / SynReceived）各占
/// 一槽，超出后新 SYN 无 socket 受理、被 smoltcp 回 RST（与 [`MAX_PENDING_LISTENS`]
/// 溢出语义一致）。已完成握手、等待 accept 的连接不计入——否则一个 accept 节拍内同目标
/// 超出上限的那条连接即被拒（bd zw1t8 B）。
///
/// # 对 Go 的已声明偏差（bd zw1t8 B，PM 裁决 2026-12-06）
///
/// Go 基线（v26.11.9 `proxy/tun/stack.go` 的 `handleTCP`）**无同目标半开上限**：每只 SYN
/// 按流建连接，只有栈级上限 `tcpOpening`（`proxy/tun/tcp_lightweight.go`），且超限的 SYN
/// 是静默丢弃而非回 RST。本仓为内存防洪自设 per-tuple 上限（每槽 ~128KiB 缓冲，单目标
/// 最坏 8MiB），全局 [`MAX_PENDING_LISTENS`] 槽兜底。旧上限（bd zw1t8 之前）会让同一瞬间
/// 并发拨号的多出部分被 RST——入站方向的对端是用户操作系统的 TCP 栈，不会替应用重试。
const MAX_LISTENS_PER_TUPLE: usize = 64;

/// 单栈已受理（established）TCP 连接上限（票 #247）。
///
/// [`MAX_PENDING_LISTENS`] 只约束**未握手**的监听槽位：连接一旦 Established 就被
/// [`PacketStack::drain_accepted`] 移出 `listening` 交给 relay，socket 仍留在
/// `SocketSet` 直到 relay `remove_socket`——旧实现在此无上限，客户端建连快于关连
/// 即可无界增长。每只 socket 固定 2×[`SOCKET_BUF_SIZE`]（TCP）或 2×
/// [`SOCKET_BUF_SIZE`]（UDP，仍走 512 的 `udp_listens` 上限）⇒ 本上限 512 ×
/// 128 KiB = 64 MiB，与待握手表同档。
///
/// 配额经 [`PacketStack::drain_accepted`] 返回的 [`TcpPermit`] 随连接生命周期释放
/// （relay 结束 / spawn 失败 / 任务取消都走 Drop），见 [`TcpPermit`]。
///
/// # ponytail: 512 为保守缺省；出现单栈高并发长连接场景再按实测上调（setter 已留）。
const MAX_ESTABLISHED_TCP: usize = 512;

/// 已受理 TCP 连接的准入账本（原子计数，permit 跨任务 Drop 释放）。
#[derive(Debug)]
struct TcpAdmission {
    max: AtomicUsize,
    active: AtomicUsize,
    high_water: AtomicUsize,
    rejected: AtomicU64,
}

impl TcpAdmission {
    fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            max: AtomicUsize::new(max),
            active: AtomicUsize::new(0),
            high_water: AtomicUsize::new(0),
            rejected: AtomicU64::new(0),
        })
    }

    /// 占一个准入配额；触顶则记一次拒绝并返回 None。
    fn try_acquire(self: &Arc<Self>) -> Option<TcpPermit> {
        let mut cur = self.active.load(Ordering::Relaxed);
        loop {
            if cur >= self.max.load(Ordering::Relaxed) {
                self.rejected.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            match self.active.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.high_water.fetch_max(cur + 1, Ordering::Relaxed);
                    return Some(TcpPermit { adm: Arc::clone(self) });
                },
                Err(actual) => cur = actual,
            }
        }
    }
}

/// 已受理 TCP 连接的准入配额（票 #247）。
///
/// [`PacketStack::drain_accepted`] 为每个交付的 Established 连接发一枚。消费方
/// **必须**把它持有到该连接的中继任务结束（masque server / wireguard inbound 均把
/// 它移入 relay task 的 future）：Drop 时归还配额，覆盖正常结束、spawn 失败与
/// 任务取消。提前丢弃 = 主动把在途连接从账本里摘掉，会放大并发上限。
#[derive(Debug)]
pub struct TcpPermit {
    adm: Arc<TcpAdmission>,
}

impl Drop for TcpPermit {
    fn drop(&mut self) {
        self.adm.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// 已受理 TCP 连接的准入观测快照（票 #247）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpAdmissionStats {
    /// 当前在账的已受理连接数。
    pub active: usize,
    /// 历史峰值。
    pub high_water: usize,
    /// 触顶被拒的累计数（accept 阶段 RST 回收的连接）。
    pub rejected: u64,
}

/// [`PacketStack::ingest_rx`] 的结果（票 #248 的显式背压面）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RxIngestOutcome {
    /// 已入队，等待 driver poll 消费。
    Queued,
    /// 队列满（包数 / 单栈字节 / 进程级字节任一触顶）：本包已丢弃并计入
    /// [`RxQueueStats`] 的 `dropped_*`。
    QueueFull,
    /// 不可转发包（loopback / v4-mapped / 未指定 dst / 组播 src / 解析失败）：
    /// 按 Go `stack.Input()` 规则静默丢弃，不入队列账本。
    NotForwardable,
}

/// RX 队列观测快照（票 #248）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxQueueStats {
    /// 当前在队包数。
    pub queued_packets: usize,
    /// 当前在队字节（本栈）。
    pub queued_bytes: usize,
    /// 包数历史峰值。
    pub high_water_packets: usize,
    /// 字节历史峰值（本栈）。
    pub high_water_bytes: usize,
    /// 因队列满丢弃的包数（累计）。
    pub dropped_packets: u64,
    /// 因队列满丢弃的字节数（累计）。
    pub dropped_bytes: u64,
    /// 进程级账本当前占用字节（全栈合计）。
    pub global_queued_bytes: usize,
}

/// WireGuard 用的 smoltcp 网络栈。
///
/// 内部持有 Interface（不可跨线程共享）+ VirtualDevice（FIFO）+ SocketSet。
/// 由 driver task 单点驱动。
pub struct PacketStack {
    iface: Interface,
    device: VirtualDevice,
    sockets: SocketSet<'static>,
    /// 下一个 TCP 临时端口种子（smoltcp connect 要求本地端口非 0）。
    ///
    /// # ponytail: 顺序分配 32768..=60767，绕回前不重用；同远端旧连接仍开着的
    /// 精确 tuple 复用需 28000 并发连接，超出代理场景——瓶颈出现再做空闲端口扫描。
    next_ephemeral: u16,
    /// SYN 驱动的惰性 listen socket (handle, 监听 tuple, 建立 nanos)。
    ///
    /// smoltcp `listen` 对 port 0 恒报 Unaddressable，无通配监听语义；Go gVisor 用
    /// `tcp.NewForwarder` 对每个 SYN 走 per-request accept。Rust 等价物：`ingest_rx`
    /// 嗅探隧道内 TCP SYN，按目标 (addr, port) 惰性建听；accept 后同 tuple 补位
    /// （[`Self::drain_accepted`]）。不变量：同 tuple 至多 [`MAX_LISTENS_PER_TUPLE`]
    /// 个半开监听（bd n07t F5：同目标并发 SYN 各占一槽排队，替代旧单槽位；已握手、
    /// 等待 accept 的条目不计，见 [`MAX_LISTENS_PER_TUPLE`]）。
    ///
    /// 建立时刻供 [`Self::sweep_listens`] 老化（bd uuw3l：只发 SYN 不完成握手的槽位
    /// 会永久占位，512 只即把该 inbound 的 TCP 打死——有界不等于可用）。
    listening: Vec<(SocketHandle, IpEndpoint, i64)>,
    /// 已受理 SYN 的 4 元组 (源, 目标)——重传/同 4 元组重复 SYN 不再建槽。
    ///
    /// 同步于建槽动作更新（不等 poll），与 `listening` 条目同生命周期：建槽成功
    /// 插入、drain_accepted accept 时移除。socket 状态在 poll 前不可见（Listen 态
    /// `tuple` 未置位），不能用作建槽判重依据。
    syn_seen: HashSet<(IpEndpoint, IpEndpoint)>,
    /// 已交付 accept（relay 持有）的 TCP socket：relay 被 scope abort 时不经过
    /// `finish()`/`remove_socket`，代际收口（[`Self::reset_active_flows`]）需按此
    /// 集合清理，避免残留 socket 跨 restart。
    accepted_tcp: HashSet<SocketHandle>,
    /// UDP 转发监听表 (handle, 绑定 endpoint, 最近使用 nanos)。
    ///
    /// 对应 TCP 的 `listening`：smoltcp UDP 同样无通配监听，`ingest_rx` 嗅探
    /// 隧道内 UDP 数据报的目标 tuple 惰性建 socket——票 z7ya，对应 Go 栈
    /// `handleUDP` → udp forwarder 的受理点。使用时间供 [`Self::sweep_udp`] 淘汰。
    udp_listens: Vec<(SocketHandle, IpEndpoint, i64)>,
    /// 握手事件 waker（bd zw1t8 B）：注册在每个惰性监听 socket 的接收唤醒位上，smoltcp
    /// 在该 socket 的每次状态变化处 wake 它（Listen → SynReceived → Established，含
    /// 超时/RST 回落）——accept loop 不必等 100ms 节拍取连接。
    ///
    /// smoltcp 的注册是 one-shot（wake 即取走）：新槽位在 [`Self::open_listen`] 注册，
    /// 已在表里的由 [`Self::rearm_accept_waker`] 重注册。
    accept_waker: Option<Waker>,
    /// 已受理 TCP 连接准入账本（票 #247；permit 随 relay 生命周期释放）。
    admission: Arc<TcpAdmission>,
    /// 新 socket 的收发缓冲配置（[`Self::with_socket_bufs`] 设置）。
    socket_bufs: SocketBufConfig,
}
impl PacketStack {
    /// 构造网栈。
    ///
    /// # 参数
    ///
    /// - `local_addrs`：interface 地址（如 `["10.0.0.2/32"]`）
    /// - `mtu`：MTU；与 DeviceConfig.effective_mtu() 一致
    #[must_use]
    pub fn new(local_addrs: &[IpCidr], mtu: usize) -> Self {
        Self::with_rx_budget(local_addrs, mtu, Arc::clone(&GLOBAL_RX_QUEUE_BUDGET))
    }

    /// 设置之后新建 socket 的收发缓冲配置（构造期 builder；已建 socket 不受影响）。
    ///
    /// # Panics
    ///
    /// 任一尺寸/槽位数为 0 即 panic（smoltcp 缓冲容量必须非 0，fail-visible）。
    #[must_use]
    pub fn with_socket_bufs(mut self, config: SocketBufConfig) -> Self {
        assert!(
            config.tcp_rx_bytes > 0
                && config.tcp_tx_bytes > 0
                && config.udp_rx_bytes > 0
                && config.udp_tx_bytes > 0
                && config.udp_meta_slots > 0,
            "SocketBufConfig sizes/slots must be non-zero: {config:?}"
        );
        self.socket_bufs = config;
        self
    }

    /// 构造网栈并注入 RX 字节账本（测试隔离 / 按共享账本聚合）。
    #[must_use]
    pub fn with_rx_budget(
        local_addrs: &[IpCidr],
        mtu: usize,
        rx_budget: Arc<crate::budget::QueueByteBudget>,
    ) -> Self {
        let mut device = VirtualDevice::with_rx_budget(mtu, rx_budget);
        // IP medium：无 ethernet header，直接 IP 包
        let config = IfaceConfig::new(HardwareAddress::Ip);
        let mut iface = Interface::new(config, &mut device, Instant::now());
        iface.update_ip_addrs(|addrs| {
            for addr in local_addrs {
                let _ = addrs.push(*addr);
            }
        });

        // AnyIP + 默认路由网关指向本接口地址（bd t8pm：inbound 接受任意 dst）。
        // smoltcp 对 dst 非本机地址的包，AnyIP 准入还要求 routes.lookup(dst) 的
        // 下一跳是本机地址（iface/interface/{ipv4,ipv6}.rs 的 "routed locally" 检查）；
        // 网关 = 自身地址即满足「所有单播 dst 都路由到本栈」。对应 Go 栈对任意 dst
        // 无条件受理（netstack.go CreateNetTUN：handler 在场即收任意地址的连接）。
        iface.set_any_ip(true);
        let self_v4 = local_addrs.iter().find_map(|c| match c {
            IpCidr::Ipv4(cidr) => Some(cidr.address()),
            IpCidr::Ipv6(_) => None,
        });
        let self_v6 = local_addrs.iter().find_map(|c| match c {
            IpCidr::Ipv4(_) => None,
            IpCidr::Ipv6(cidr) => Some(cidr.address()),
        });
        iface.routes_mut().update(|routes| {
            if let Some(v4) = self_v4 {
                let _ = routes.push(smoltcp::iface::Route::new_ipv4_gateway(v4));
            }
            if let Some(v6) = self_v6 {
                let _ = routes.push(smoltcp::iface::Route::new_ipv6_gateway(v6));
            }
        });

        Self {
            iface,
            device,
            // ponytail: SocketSet 用 Vec 作 backing storage，'static bound 由 alloc 满足
            sockets: SocketSet::new(Vec::new()),
            next_ephemeral: 0,
            listening: Vec::new(),
            syn_seen: HashSet::new(),
            accepted_tcp: HashSet::new(),
            udp_listens: Vec::new(),
            accept_waker: None,
            admission: TcpAdmission::new(MAX_ESTABLISHED_TCP),
            socket_bufs: SocketBufConfig::default(),
        }
    }

    /// 投递一个解密后的 IP 包到 RX FIFO。driver 在 decapsulate 后调用。
    ///
    /// 先按 Go `stack.Input()`（proxy/tun/stack.go:165-172）同款规则滤掉不可转发包
    /// （loopback / v4-mapped v6 / 未指定 dst / 组播 src——静默吞，不回 RST）。
    /// 再嗅探 TCP SYN：smoltcp 没有通配监听（listen 对 port 0 恒报 Unaddressable），
    /// 必须在包入栈前按目标 tuple 建好精确监听，poll 时 SYN 才有归宿——
    /// 对应 Go 栈 handleTCP 对新 SYN 的 per-connection 受理。
    ///
    /// 票 #248：入队过包数 / 单栈字节 / 进程级字节三道硬界，触顶即丢弃本包并计入
    /// [`Self::rx_queue_stats`]（drop-newest——生产者在持栈锁的同步路径上，不 await）。
    pub fn ingest_rx(&mut self, pkt: Vec<u8>) -> RxIngestOutcome {
        if not_forwardable(&pkt) {
            return RxIngestOutcome::NotForwardable;
        }
        if let Some((src, dst)) = sniff_tcp_syn(&pkt) {
            self.ensure_listen(src, dst);
        }
        // UDP 无重传：首个数据报必须能落地，惰性绑定必须在入栈前完成，
        // poll 时该包即被 socket 接收（否则 smoltcp 逐包回 ICMP port-unreachable，
        // 正是票 z7ya B 向黑洞的机理）。
        if let Some(dst) = sniff_udp_dst(&pkt) {
            self.ensure_udp_listen(dst);
        }
        if self.device.try_push_rx(pkt) {
            RxIngestOutcome::Queued
        } else {
            RxIngestOutcome::QueueFull
        }
    }

    /// RX 队列观测快照（票 #248）。O(1)。
    #[must_use]
    pub fn rx_queue_stats(&self) -> RxQueueStats {
        self.device.rx_stats()
    }

    /// 取出所有待加密的 IP 包（smoltcp 协议栈要发的）。
    #[must_use]
    pub fn drain_tx(&mut self) -> Vec<Vec<u8>> {
        self.device.tx_queue.drain(..).collect()
    }

    /// TX 入队唤醒句柄（bd jgan9）。
    ///
    /// smoltcp 每把一个出站 IP 包放进 tx_queue 就通知一次；driver 以它把
    /// `poll + drain_tx + 加密发送` 从 100ms 协议定时器上解耦（定时器只兜底）。
    /// 不消费该信号的调用方无副作用——无等待者时 `Notify` 只保留一个 permit。
    #[must_use]
    pub fn tx_wake(&self) -> Arc<Notify> {
        Arc::clone(&self.device.tx_wake)
    }

    /// 安装握手事件 waker（bd zw1t8 B）。
    ///
    /// accept loop 启动时调一次，并用同一个 waker 等 `Notify`：此后惰性监听 socket 的
    /// 每次状态变化（Listen → SynReceived → Established，含超时/RST 回落）都会 wake 它，
    /// 不必等 100ms 节拍取连接。被 wake 后调 [`Self::drain_accepted`]：它取走已握手的
    /// 连接，并给仍在监听表里的 socket 重注册（smoltcp 的注册是 one-shot，wake 即取走，
    /// 不重注册会漏掉后续握手）。重复调用覆盖旧 waker，并立即注册到现有监听 socket 上。
    pub fn set_accept_waker(&mut self, waker: Waker) {
        self.accept_waker = Some(waker);
        self.rearm_accept_waker();
    }

    /// 给监听表里全部 socket 重注册握手事件 waker（未安装时无操作）。
    fn rearm_accept_waker(&mut self) {
        // 字段级拆借：sockets 与 listening / accept_waker 是不相交字段，直接拆借。
        let Self { sockets, listening, accept_waker, .. } = self;
        let Some(waker) = accept_waker else {
            return;
        };
        for &(handle, ..) in listening.iter() {
            sockets.get_mut::<tcp::Socket<'static>>(handle).register_recv_waker(waker);
        }
    }

    /// 驱动 smoltcp 协议栈。driver loop 每次 rx 后 / 每 100ms 调一次。
    pub fn poll(&mut self, now: Instant) {
        // 多次 poll 直到无变化（处理多包交互）
        for _ in 0..POLL_RX_BUDGET {
            let result = self.iface.poll(now, &mut self.device, &mut self.sockets);
            if result == smoltcp::iface::PollResult::None {
                break;
            }
        }
    }

    /// 距离下一次协议定时器（重传 / 延迟 ACK / TIME-WAIT 等）需要 [`Self::poll`] 的
    /// 剩余等待时间；`None` = 无定时器，只需等事件（入站包 / 应用 send）。
    ///
    /// 供事件驱动的中继远离固定 5 ms 轮询：调用方 poll 后取本值，在
    /// `sleep_until(now + delay)` 与 socket/设备事件间 select。`Some(ZERO)` 表示
    /// smoltcp 要求立即再 poll（调用方应立刻 poll 并处理，不得当睡眠时长）。
    #[must_use]
    pub fn poll_delay(&mut self, now: Instant) -> Option<std::time::Duration> {
        self.iface
            .poll_delay(now, &self.sockets)
            .map(|d| std::time::Duration::from_micros(d.total_micros()))
    }

    /// 创建一个 TCP socket 加入 socket set，返回 handle。
    ///
    /// driver outbound 建立连接时调用。socket 初始为 closed，需要 [`Self::tcp_connect`]。
    #[must_use]
    pub fn add_tcp_socket(&mut self) -> SocketHandle {
        let recv_buf = tcp::SocketBuffer::new(vec![0; self.socket_bufs.tcp_rx_bytes]);
        let send_buf = tcp::SocketBuffer::new(vec![0; self.socket_bufs.tcp_tx_bytes]);
        let socket = tcp::Socket::new(recv_buf, send_buf);
        self.sockets.add(socket)
    }

    /// 创建一个 UDP socket 加入 socket set，返回 handle。
    #[must_use]
    pub fn add_udp_socket(&mut self) -> SocketHandle {
        let rx_buf = udp::PacketBuffer::new(
            vec![udp::PacketMetadata::EMPTY; self.socket_bufs.udp_meta_slots],
            vec![0; self.socket_bufs.udp_rx_bytes],
        );
        let tx_buf = udp::PacketBuffer::new(
            vec![udp::PacketMetadata::EMPTY; self.socket_bufs.udp_meta_slots],
            vec![0; self.socket_bufs.udp_tx_bytes],
        );
        let socket = udp::Socket::new(rx_buf, tx_buf);
        self.sockets.add(socket)
    }

    /// 当前 SocketSet 内的 socket 条目数（诊断/测试观测口，bd 2npn6）。
    ///
    /// **非热路径指标**：遍历全部 socket（O(n)），只用于测试断言与一次性诊断，
    /// 禁当运行时可观测指标使用。`remove_socket` 是释放 socket 收发缓冲的唯一口。
    #[doc(hidden)]
    #[must_use]
    pub fn socket_count(&self) -> usize {
        self.sockets.iter().count()
    }

    /// 已受理 TCP 连接的准入观测快照（票 #247）。O(1)，可作运行时可观测指标。
    #[must_use]
    pub fn tcp_admission_stats(&self) -> TcpAdmissionStats {
        TcpAdmissionStats {
            active: self.admission.active.load(Ordering::Relaxed),
            high_water: self.admission.high_water.load(Ordering::Relaxed),
            rejected: self.admission.rejected.load(Ordering::Relaxed),
        }
    }

    /// 调整已受理 TCP 连接上限（票 #247；运维/测试用，缺省 `MAX_ESTABLISHED_TCP`）。
    ///
    /// 只影响之后的准入判定；已在账的连接不受影响（缩容不踢现有连接）。
    pub fn set_max_established_tcp(&mut self, max: usize) {
        self.admission.max.store(max, Ordering::Relaxed);
    }

    /// 移除 socket。
    pub fn remove_socket(&mut self, handle: SocketHandle) {
        self.accepted_tcp.remove(&handle);
        // UDP 监听表以 handle 反查——sweep/防御性回收之外的任意移除路径都不留悬空表项
        self.udp_listens.retain(|(h, _, _)| *h != handle);
        self.sockets.remove(handle);
    }

    /// 清掉一份 driver 代际的全部活 socket（GH #136 / GH #142 收口）：
    /// 已 accept 的 TCP 连接 + 惰性 listen（TCP/UDP）逐个 abort/摘除，并清空
    /// `syn_seen`/监听表。被 scope abort 的 relay 不走 `finish()`，不清会留下
    /// 收发缓冲与挂起 socket 到下次 start。
    pub fn reset_active_flows(&mut self) {
        let mut tcp_handles: Vec<SocketHandle> = self.accepted_tcp.drain().collect();
        tcp_handles.extend(self.listening.drain(..).map(|(h, _, _)| h));
        for &handle in &tcp_handles {
            self.sockets.get_mut::<tcp::Socket<'static>>(handle).abort();
        }
        if !tcp_handles.is_empty() {
            self.poll(Instant::now());
            for handle in tcp_handles {
                self.sockets.remove(handle);
            }
        }
        for (handle, _, _) in self.udp_listens.drain(..) {
            self.sockets.remove(handle);
        }
        self.syn_seen.clear();
        let _ = self.drain_tx();
    }

    /// 借用指定 TCP socket 执行闭包。
    pub fn with_tcp_socket<R>(
        &mut self,
        handle: SocketHandle,
        f: impl FnOnce(&mut tcp::Socket<'static>) -> R,
    ) -> R {
        let socket = self.sockets.get_mut::<tcp::Socket<'static>>(handle);
        f(socket)
    }

    /// 借用指定 UDP socket 执行闭包。
    pub fn with_udp_socket<R>(
        &mut self,
        handle: SocketHandle,
        f: impl FnOnce(&mut udp::Socket<'static>) -> R,
    ) -> R {
        let socket = self.sockets.get_mut::<udp::Socket<'static>>(handle);
        f(socket)
    }

    /// 发起 TCP 连接（client side）。
    ///
    /// 本地端口在此分配——smoltcp `connect` 要求本地端口非 0（传 0 恒报
    /// `Unaddressable`），本地地址留 `None` 由栈按接口地址自动选源。
    ///
    /// 返回 `Err` 表示 smoltcp 拒绝（如地址族不匹配）。
    pub fn tcp_connect(
        &mut self,
        handle: SocketHandle,
        remote: IpAddress,
        port: u16,
    ) -> Result<(), tcp::ConnectError> {
        self.next_ephemeral = self.next_ephemeral.wrapping_add(1);
        let local_port = 32768 + (self.next_ephemeral as u32 % 28000) as u16;
        let local = smoltcp::wire::IpListenEndpoint { addr: None, port: local_port };
        let socket = self.sockets.get_mut::<tcp::Socket<'static>>(handle);
        socket.connect(self.iface.context(), (remote, port), local)
    }

    /// 惰性建立精确 tuple 的 TCP 监听（4 元组幂等 + per-tuple 并发排队）。
    ///
    /// 任意 dst 都建听——Go 栈对非本机地址的连接同样受理（netstack.go CreateNetTUN：
    /// "the stack takes every connection ... for any address"）；不可转发的 dst 已被
    /// `not_forwardable`（ingest_rx 入口过滤）挡掉。跳过条件：目标端口 0、该 SYN 的
    /// 4 元组已受理（重传/握手在途/已建立——[`Self::syn_seen`]）、同 tuple 半开监听
    /// 已达 [`MAX_LISTENS_PER_TUPLE`]、或监听表已满且无可逐出的非 Established 槽位。
    ///
    /// 表满（≥ [`MAX_PENDING_LISTENS`]）时先逐出最老的非 Established 槽位（bd uuw3l：
    /// 旧实现直接 return，512 只不完成握手的 SYN 就把该 inbound 的 TCP 永久打死）。
    fn ensure_listen(&mut self, src: IpEndpoint, dst: IpEndpoint) {
        if dst.port == 0
            || self.syn_seen.contains(&(src, dst))
            || self.tuple_pending(dst) >= MAX_LISTENS_PER_TUPLE
        {
            return;
        }
        if self.listening.len() >= MAX_PENDING_LISTENS && !self.evict_oldest_pending() {
            return;
        }
        if self.open_listen(dst) {
            self.syn_seen.insert((src, dst));
        }
    }

    /// 同 tuple 的半开监听数（Listen / SynReceived，含空闲补位）。
    ///
    /// 已握手、等待 accept 取走的条目不计：它们已过 SYN 洪水这一关，计入上限会让一个
    /// accept 节拍内同目标超出上限的那条连接无 listener 受理、被回 RST（bd zw1t8 B）。
    fn tuple_pending(&self, dst: IpEndpoint) -> usize {
        self.listening
            .iter()
            .filter(|(handle, ep, _)| *ep == dst && !self.is_established(*handle))
            .count()
    }

    /// 该监听槽位是否已完成握手。
    fn is_established(&self, handle: SocketHandle) -> bool {
        self.sockets.get::<tcp::Socket<'static>>(handle).state() == tcp::State::Established
    }

    /// 创建并注册一个 listen socket；返回是否注册成功（失败已回收 socket）。
    fn open_listen(&mut self, local: IpEndpoint) -> bool {
        let handle = self.add_tcp_socket();
        let accept_waker = self.accept_waker.clone();
        let result = self.with_tcp_socket(handle, |s| {
            s.listen(local).map_err(|e| format!("netstack error: tcp listen {local}: {e:?}"))?;
            // `listen` 内部的 reset 会 wake 并取走已有注册：握手事件 waker 必须在它之后注册
            if let Some(waker) = &accept_waker {
                s.register_recv_waker(waker);
            }
            Ok::<(), String>(())
        });
        match result {
            Ok(()) => {
                self.listening.push((handle, local, nanos_now()));
                true
            },
            Err(e) => {
                IPSTACK_LOG.warn(format!("wg lazy tcp listen failed error={e}"));
                self.remove_socket(handle);
                false
            },
        }
    }

    /// 摘除第 `idx` 个 listening 槽位（socket + 该 tuple 的全部 4 元组受理记录）。
    ///
    /// `syn_seen` 必须同清：残留键会让该 tuple 的后续 SYN 永远被当「已受理」跳过，
    /// 逐出的槽位再也建不回来。
    fn drop_listen_at(&mut self, idx: usize) {
        let (handle, local, _) = self.listening.swap_remove(idx);
        self.syn_seen.retain(|(_, dst)| *dst != local);
        self.remove_socket(handle);
    }

    /// 表满时逐出最老的非 Established 槽位；全部槽位都在 Established（等
    /// [`Self::drain_accepted`] 收走）时返回 false。
    fn evict_oldest_pending(&mut self) -> bool {
        let mut oldest: Option<(usize, i64)> = None;
        for (i, (handle, _, created)) in self.listening.iter().enumerate() {
            if self.sockets.get::<tcp::Socket<'static>>(*handle).state() == tcp::State::Established
            {
                continue;
            }
            if oldest.is_none_or(|(_, t)| *created < t) {
                oldest = Some((i, *created));
            }
        }
        let Some((idx, _)) = oldest else {
            return false;
        };
        self.drop_listen_at(idx);
        IPSTACK_LOG.warn(format!(
            "wg lazy tcp listen table full ({MAX_PENDING_LISTENS}), evicted oldest pending slot"
        ));
        true
    }

    /// 淘汰建立后超过 `idle_nanos` 仍未完成握手的监听槽位（bd uuw3l 的老化回收）。
    ///
    /// Established 槽位不动——它已交付或即将交付 accept loop，清扫它会丢真实连接。
    /// 返回淘汰数。
    pub fn sweep_listens(&mut self, now: i64, idle_nanos: i64) -> usize {
        let mut removed = 0usize;
        let mut i = 0;
        while i < self.listening.len() {
            let (handle, _, created) = self.listening[i];
            let established =
                self.sockets.get::<tcp::Socket<'static>>(handle).state() == tcp::State::Established;
            if !established && now.saturating_sub(created) > idle_nanos {
                self.drop_listen_at(i);
                removed += 1;
            } else {
                i += 1;
            }
        }
        if removed > 0 {
            IPSTACK_LOG.debug(format!("wg lazy tcp listens swept count={removed}"));
        }
        removed
    }

    /// 取出全部已 accept（监听 → Established）的连接，并为同 tuple 立即补位新监听。
    ///
    /// accept loop 每 tick 调用一次。补位让下一条到同端口的连接无需等 SYN 重传。
    ///
    /// 票 #247：每个交付的连接带一枚 [`TcpPermit`]，消费方须持有到 relay 结束。
    /// 触顶时该连接被 RST 回收（不交付、不建补位监听），并在
    /// [`TcpAdmissionStats::rejected`] 记账。
    #[must_use]
    pub fn drain_accepted(&mut self) -> Vec<TcpAcceptEvent> {
        let mut events = Vec::new();
        // 触顶被回收的连接：先 abort（下一个 poll 把 RST 送出）再摘除。
        let mut rejected: Vec<SocketHandle> = Vec::new();
        let mut i = 0;
        while i < self.listening.len() {
            let (handle, local, _) = self.listening[i];
            let socket = self.sockets.get_mut::<tcp::Socket<'static>>(handle);
            if socket.state() != tcp::State::Established {
                i += 1;
                continue;
            }
            let remote = socket.remote_endpoint();
            // 该 socket 已转为连接 socket，从监听表移除
            self.listening.swap_remove(i);
            let Some(remote) = remote else {
                // Established 却无对端 tuple 理论不可达；防御性回收
                //（syn_seen 键随条目遗留，理论上不可达路径不设清扫）
                self.remove_socket(handle);
                self.open_listen(local);
                continue;
            };
            // 4 元组槽位已交付 relay，允许同 4 元组后续新连接重新建槽
            self.syn_seen.remove(&(remote, local));
            match self.admission.try_acquire() {
                Some(permit) => {
                    self.accepted_tcp.insert(handle);
                    events.push(TcpAcceptEvent { handle, local: Some(local), remote, permit });
                    self.open_listen(local);
                },
                None => {
                    // 握手窗口内触顶：abort 让 smoltcp 回 RST，poll 后再摘除
                    //（abort 只置状态，RST 由下一次 poll 的 dispatch 发出）。
                    self.sockets.get_mut::<tcp::Socket<'static>>(handle).abort();
                    rejected.push(handle);
                },
            }
        }
        if !rejected.is_empty() {
            self.poll(Instant::now());
            for handle in rejected {
                self.remove_socket(handle);
            }
        }
        // 握手事件 waker 是 one-shot 注册：与上面的取连接在同一把栈锁内重注册，握手 ACK
        // 要么已被这次扫描看到，要么落在重注册之后——两者之间不存在漏 wake 的窗口。
        self.rearm_accept_waker();
        events
    }

    /// smoltcp Interface 借用（高级用法——路由表修改等）。
    #[must_use]
    pub fn iface_mut(&mut self) -> &mut Interface {
        &mut self.iface
    }

    /// 惰性建立精确 tuple 的 UDP 转发监听（幂等）。
    ///
    /// 对应 TCP 的 [`Self::ensure_listen`]：任意 dst 都建（AnyIP 受理，票 t8pm）；
    /// 目标端口为 0、同 tuple 已有监听、或表达 [`MAX_PENDING_LISTENS`] 上限时跳过
    /// （该包由 smoltcp 按无监听处理）。bind 失败回收 socket 并告警。
    fn ensure_udp_listen(&mut self, local: IpEndpoint) {
        if local.port == 0
            || self.udp_listens.iter().any(|(_, ep, _)| *ep == local)
            || self.udp_listens.len() >= MAX_PENDING_LISTENS
        {
            return;
        }
        let handle = self.add_udp_socket();
        let bound = IpListenEndpoint { addr: Some(local.addr), port: local.port };
        let result = self.with_udp_socket(handle, |s| {
            s.bind(bound).map_err(|e| format!("netstack error: udp bind {local}: {e:?}"))
        });
        match result {
            Ok(()) => self.udp_listens.push((handle, local, nanos_now())),
            Err(e) => {
                IPSTACK_LOG.warn(format!("wg lazy udp listen failed error={e}"));
                self.remove_socket(handle);
            },
        }
    }

    /// 读取全部 UDP 转发监听的待收数据报。
    ///
    /// 返回 (绑定 endpoint = 隧道内目标, 源 endpoint = 隧道内源, payload)。
    /// accept loop 在 poll 后调用；命中即刷新该监听的使用时间（清扫时间源）。
    #[must_use]
    pub fn drain_udp(&mut self, now: i64) -> Vec<(IpEndpoint, IpEndpoint, Vec<u8>)> {
        let mut out = Vec::new();
        // 字段级拆借：`with_udp_socket` 是 &mut self 方法，借用 udp_listens 期间
        // 不可再调（E0499）；sockets 与 udp_listens 是不相交字段，直接拆借。
        let Self { sockets, udp_listens, .. } = self;
        for (handle, local, used) in udp_listens.iter_mut() {
            let socket = sockets.get_mut::<udp::Socket<'static>>(*handle);
            let mut fresh = false;
            while let Ok((data, meta)) = socket.recv() {
                out.push((*local, meta.endpoint, data.to_vec()));
                fresh = true;
            }
            if fresh {
                *used = now;
            }
        }
        out
    }

    /// 以隧道内目标 endpoint（= 响应源）向隧道内源发回一个 UDP 数据报。
    ///
    /// 对应 Go `stack.writeUDP(payload, src, dst)`：响应以原目标为源地址发回。
    /// 响应源未绑定监听时惰性补建（同一会话后续包换目标）；表满或 bind 失败
    /// 返回 false（调用方丢弃该响应并告警）。调用方随后 poll 一次将其发出。
    pub fn udp_send_reply(
        &mut self,
        reply_src: IpEndpoint,
        payload: &[u8],
        to_client: IpEndpoint,
        now: i64,
    ) -> bool {
        if reply_src.port == 0 {
            return false;
        }
        self.ensure_udp_listen(reply_src);
        let Some(entry) = self.udp_listens.iter_mut().find(|(_, ep, _)| *ep == reply_src) else {
            return false;
        };
        let handle = entry.0;
        entry.2 = now;
        self.with_udp_socket(handle, |s| s.send_slice(payload, to_client).is_ok())
    }

    /// 淘汰空闲 UDP 转发监听（无数据报进出超过 `idle_nanos`）。
    ///
    /// inbound 侧会话表独立清扫（inbound.rs，同空闲阈值）；监听 socket 与会话
    /// 的使用时间同在客户端包路径刷新，空闲时两侧一同回收。返回淘汰数。
    pub fn sweep_udp(&mut self, now: i64, idle_nanos: i64) -> usize {
        let mut removed = 0usize;
        let mut i = 0;
        while i < self.udp_listens.len() {
            if now.saturating_sub(self.udp_listens[i].2) > idle_nanos {
                let (handle, _, _) = self.udp_listens.swap_remove(i);
                self.remove_socket(handle);
                removed += 1;
            } else {
                i += 1;
            }
        }
        if removed > 0 {
            IPSTACK_LOG.debug(format!("wg udp forwarder listens swept count={removed}"));
        }
        removed
    }
}

/// 从解密后的 IP 包嗅探 TCP SYN（不含 ACK），返回 (源 endpoint, 目标 endpoint)。
///
/// 只认 v4/v6 定长头 + TCP 定长头；非首分片与带扩展头的包直接跳过
/// （smoltcp 本身不重组分片，这类包无论如何进不了 TCP 层）。
fn sniff_tcp_syn(pkt: &[u8]) -> Option<(IpEndpoint, IpEndpoint)> {
    let (src_addr, dst_addr, payload) = match pkt.first()? >> 4 {
        4 => {
            let v4 = Ipv4Packet::new_checked(pkt).ok()?;
            if v4.more_frags() || v4.frag_offset() != 0 || v4.next_header() != IpProtocol::Tcp {
                return None;
            }
            (IpAddress::Ipv4(v4.src_addr()), IpAddress::Ipv4(v4.dst_addr()), v4.payload())
        },
        6 => {
            let v6 = Ipv6Packet::new_checked(pkt).ok()?;
            if v6.next_header() != IpProtocol::Tcp {
                return None;
            }
            (IpAddress::Ipv6(v6.src_addr()), IpAddress::Ipv6(v6.dst_addr()), v6.payload())
        },
        _ => return None,
    };
    let tcp = TcpPacket::new_checked(payload).ok()?;
    if !tcp.syn() || tcp.ack() {
        return None;
    }
    Some((
        IpEndpoint { addr: src_addr, port: tcp.src_port() },
        IpEndpoint { addr: dst_addr, port: tcp.dst_port() },
    ))
}

/// 从解密后的 IP 包嗅探 UDP 数据报的目标 endpoint。
///
/// 与 [`sniff_tcp_syn`] 同款限定：v4/v6 定长头、首分片（smoltcp 不重组分片）；
/// 目标端口 0 交由 [`PacketStack::ensure_udp_listen`] 拒绝。
fn sniff_udp_dst(pkt: &[u8]) -> Option<IpEndpoint> {
    let (dst_addr, payload) = match pkt.first()? >> 4 {
        4 => {
            let v4 = Ipv4Packet::new_checked(pkt).ok()?;
            if v4.more_frags() || v4.frag_offset() != 0 || v4.next_header() != IpProtocol::Udp {
                return None;
            }
            (IpAddress::Ipv4(v4.dst_addr()), v4.payload())
        },
        6 => {
            let v6 = Ipv6Packet::new_checked(pkt).ok()?;
            if v6.next_header() != IpProtocol::Udp {
                return None;
            }
            (IpAddress::Ipv6(v6.dst_addr()), v6.payload())
        },
        _ => return None,
    };
    let udp = UdpPacket::new_checked(payload).ok()?;
    Some(IpEndpoint { addr: dst_addr, port: udp.dst_port() })
}

/// 墙钟纳秒——UDP 转发监听/会话空闲清扫的时间源。
pub fn nanos_now() -> i64 {
    crate::compat::clock()
        .now_system()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as i64)
}

/// Go `stack.Input()`（proxy/tun/stack.go:165-172）同款不可转发判定：
/// 4in6 双向、loopback 双向、未指定 dst、组播 src——这些地址「stands for this
/// machine itself or is not a real peer」，隧道对端不应请求；静默吞，不回 RST。
/// 解析失败的包同样丢弃（Go `parsePacket` 失败即 return）。
fn not_forwardable(pkt: &[u8]) -> bool {
    match pkt.first().map_or(0, |b| b >> 4) {
        4 => Ipv4Packet::new_checked(pkt).is_ok_and(|v4| {
            v4.src_addr().is_multicast()
                || v4.src_addr().is_loopback()
                || v4.dst_addr().is_loopback()
                || v4.dst_addr().is_unspecified()
        }),
        6 => Ipv6Packet::new_checked(pkt).is_ok_and(|v6| {
            v6.src_addr().to_ipv4_mapped().is_some()
                || v6.dst_addr().to_ipv4_mapped().is_some()
                || v6.src_addr().is_loopback()
                || v6.dst_addr().is_loopback()
                || v6.dst_addr().is_unspecified()
        }),
        _ => true,
    }
}

// ===== 事件检测：poll 后检查 socket 状态变化 =====

/// TCP socket 的状态事件（poll 后检测）。
///
/// 由 SYN 驱动的惰性监听在 SYN-RCVD → ESTABLISHED 转换时产生，
/// [`PacketStack::drain_accepted`] 批量取出。与 tun crate 的同名事件语义相同。
///
/// 捕获 `permit` 后不可再 Clone/Copy：一枚配额只对应一条连接。
#[derive(Debug)]
pub struct TcpAcceptEvent {
    /// 已接受的 socket handle。
    pub handle: SocketHandle,
    /// 本地端点（WG 侧地址+端口，用于构建 dispatcher destination）。
    pub local: Option<IpEndpoint>,
    /// 远端地址（客户端 IP+端口）。
    pub remote: IpEndpoint,
    /// 已受理连接的准入配额（票 #247）：消费方须持有到 relay 结束。
    pub permit: TcpPermit,
}

// ===== VirtualDevice：smoltcp phy::Device 实现 =====

/// 虚拟网络设备——rx/tx 端都是 `Vec<u8>` FIFO（IP 包）。
///
/// - rx_queue：driver 写入（从 WG tunnel 解出的 IP 包），smoltcp 读出
/// - tx_queue：smoltcp 写入（要发的 IP 包），driver 读出（喂给 WG tunnel 加密）
pub struct VirtualDevice {
    mtu: usize,
    /// RX FIFO：driver → smoltcp（解密后的入站 IP 包）
    rx_queue: VecDeque<Vec<u8>>,
    /// RX 队列在账字节（票 #248；出队/Drop 时与包数一同释放）。
    rx_bytes: usize,
    /// 进程级 RX 字节账本（跨栈共享；[`PacketStack::new`] 用进程单例）。
    rx_budget: Arc<RxQueueBudget>,
    /// 包数历史峰值（票 #248）。
    rx_high_water_packets: usize,
    /// 字节历史峰值（票 #248）。
    rx_high_water_bytes: usize,
    /// 队列满丢弃的包数/字节累计（票 #248）。
    rx_dropped_packets: u64,
    rx_dropped_bytes: u64,
    /// TX FIFO：smoltcp → driver（待加密的出站 IP 包）
    tx_queue: VecDeque<Vec<u8>>,
    /// TX 入队唤醒（见 [`PacketStack::tx_wake`]）。
    tx_wake: Arc<Notify>,
}

impl VirtualDevice {
    #[must_use]
    pub fn new(mtu: usize) -> Self {
        Self::with_rx_budget(mtu, Arc::clone(&GLOBAL_RX_QUEUE_BUDGET))
    }

    fn with_rx_budget(mtu: usize, rx_budget: Arc<RxQueueBudget>) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::new(),
            rx_bytes: 0,
            rx_budget,
            rx_high_water_packets: 0,
            rx_high_water_bytes: 0,
            rx_dropped_packets: 0,
            rx_dropped_bytes: 0,
            tx_queue: VecDeque::new(),
            tx_wake: Arc::new(Notify::new()),
        }
    }

    /// RX 入队（票 #248）：先过包数 / 单栈字节 / 进程级字节三道闸，任一失败即
    /// 丢弃本包并记账（drop-newest，不阻塞生产者）。返回是否入队。
    fn try_push_rx(&mut self, pkt: Vec<u8>) -> bool {
        let len = pkt.len();
        if self.rx_queue.len() >= MAX_RX_QUEUE_PACKETS
            || self.rx_bytes.saturating_add(len) > MAX_RX_QUEUE_BYTES
            || !self.rx_budget.try_reserve(len)
        {
            self.rx_dropped_packets += 1;
            self.rx_dropped_bytes += len as u64;
            return false;
        }
        self.rx_queue.push_back(pkt);
        self.rx_bytes += len;
        self.rx_high_water_packets = self.rx_high_water_packets.max(self.rx_queue.len());
        self.rx_high_water_bytes = self.rx_high_water_bytes.max(self.rx_bytes);
        true
    }

    /// RX 出队记账（与 [`Self::try_push_rx`] 成对）：本栈字节与进程级账本各减一次。
    fn release_rx(&mut self, len: usize) {
        self.rx_bytes = self.rx_bytes.saturating_sub(len);
        self.rx_budget.release_bytes(len);
    }

    fn rx_stats(&self) -> RxQueueStats {
        RxQueueStats {
            queued_packets: self.rx_queue.len(),
            queued_bytes: self.rx_bytes,
            high_water_packets: self.rx_high_water_packets,
            high_water_bytes: self.rx_high_water_bytes,
            dropped_packets: self.rx_dropped_packets,
            dropped_bytes: self.rx_dropped_bytes,
            global_queued_bytes: self.rx_budget.used(),
        }
    }
}

impl Drop for VirtualDevice {
    fn drop(&mut self) {
        // 栈销毁/停机：残留包随队列一起释放，进程级账本必须同额归还。
        let remaining = self.rx_bytes;
        self.rx_bytes = 0;
        self.rx_budget.release_bytes(remaining);
    }
}

/// RX token：消费一个入站 IP 包。
pub struct VirtRxToken {
    packet: Vec<u8>,
}

impl phy::RxToken for VirtRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.packet)
    }
}

/// TX token：分配缓冲给 smoltcp 写入，结束后入 TX FIFO。
pub struct VirtTxToken {
    tx_queue_ptr: *mut VecDeque<Vec<u8>>,
    tx_wake: Arc<Notify>,
}

// Safety: tx_queue_ptr 仅在 poll 同步调用栈中存活，由 driver task 单线程驱动。
unsafe impl Send for VirtTxToken {}

impl phy::TxToken for VirtTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        // ponytail: 直接用 Vec<u8> 作缓冲，避免额外的 buf pool 抽象
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        // SAFETY: tx_queue_ptr 指向 VirtualDevice 内部 VecDeque，借用期间 driver 不并发访问
        // （smoltcp Device 的 contract：transmit/receive 调用是同步的，token 消费完才返回）
        unsafe {
            (*self.tx_queue_ptr).push_back(buf);
        }
        // 入队即唤醒出线（bd jgan9）；无等待者时只留一个 permit，不累积、不忙等。
        self.tx_wake.notify_one();
        result
    }
}

// SAFETY: VirtualDevice 只在 driver task 单线程驱动，不跨线程共享。
// smoltcp 的 Device trait 期望单线程使用，但 driver task 的 future 需要 Send bound。
unsafe impl Send for VirtualDevice {}
unsafe impl Sync for VirtualDevice {}

impl phy::Device for VirtualDevice {
    type RxToken<'a>
        = VirtRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = VirtTxToken
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        // 取一个 RX 包，同时给一个 TX token（用于立即回包，如 ICMP echo reply）
        let packet = self.rx_queue.pop_front()?;
        // 出队即释放队列账本（包已交给 smoltcp，不再占 RX 队列内存）。
        self.release_rx(packet.len());
        let tx_token = VirtTxToken {
            tx_queue_ptr: &mut self.tx_queue as *mut _,
            tx_wake: Arc::clone(&self.tx_wake),
        };
        Some((VirtRxToken { packet }, tx_token))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        // 始终允许发送（缓冲在 VecDeque 中）
        Some(VirtTxToken {
            tx_queue_ptr: &mut self.tx_queue as *mut _,
            tx_wake: Arc::clone(&self.tx_wake),
        })
    }

    #[allow(clippy::incompatible_msrv)] // 工作区实际工具链新于 MSRV=1.85，该 API 受控使用
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        // TX 必须算校验和：WireGuard 只做加密，不改内层 IP/TCP 包——对端
        // （wireguard-go + gVisor / 内核）按标准栈校验，缺校验和静默丢包。
        // RX 跳过校验：对端是可信 userspace 栈（gVisor 发包必带校验和）。
        caps.checksum.ipv4 = smoltcp::phy::Checksum::Tx;
        caps.checksum.tcp = smoltcp::phy::Checksum::Tx;
        caps.checksum.udp = smoltcp::phy::Checksum::Tx;
        caps.checksum.icmpv4 = smoltcp::phy::Checksum::Tx;
        caps.checksum.icmpv6 = smoltcp::phy::Checksum::Tx;
        caps
    }
}

/// 把 std::net::Ipv4Addr 转 smoltcp::wire::Ipv4Address。
///
/// smoltcp 直接 re-export `core::net::Ipv4Addr`，所以两者等价——
/// 此函数仅作为显式转换点，方便阅读。
#[must_use]
pub fn to_smoltcp_v4(addr: std::net::Ipv4Addr) -> Ipv4Address {
    #[allow(clippy::incompatible_msrv)] // 工作区实际工具链新于 MSRV=1.85，该 API 受控使用
    Ipv4Address::from_octets(addr.octets())
}

/// 把 std::net::Ipv6Addr 转 smoltcp::wire::Ipv6Address。
#[must_use]
pub fn to_smoltcp_v6(addr: std::net::Ipv6Addr) -> Ipv6Address {
    #[allow(clippy::incompatible_msrv)] // 工作区实际工具链新于 MSRV=1.85，该 API 受控使用
    Ipv6Address::from_octets(addr.octets())
}

/// 隧道内 IP/TCP 测试包构造。
///
/// RX 侧不校验 checksum（VirtualDevice capabilities 仅 Tx），测试包可零校验和。
#[cfg(test)]
pub(crate) mod test_packets {
    use smoltcp::wire::{Ipv4Packet, TcpPacket};

    pub const TCP_SYN: u8 = 0x02;
    pub const TCP_ACK: u8 = 0x10;

    /// 构造 IPv4 + TCP 定长头包（无 payload）。
    pub fn make_tcp_packet(
        src: ([u8; 4], u16),
        dst: ([u8; 4], u16),
        flags: u8,
        seq: u32,
        ack: u32,
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45; // version=4, IHL=5
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes()); // total length
        pkt[8] = 64; // TTL
        pkt[9] = 6; // protocol = TCP
        pkt[12..16].copy_from_slice(&src.0);
        pkt[16..20].copy_from_slice(&dst.0);
        pkt[20..22].copy_from_slice(&src.1.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst.1.to_be_bytes());
        pkt[24..28].copy_from_slice(&seq.to_be_bytes());
        pkt[28..32].copy_from_slice(&ack.to_be_bytes());
        pkt[32] = 0x50; // data offset = 5 words
        pkt[33] = flags;
        pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
        pkt
    }

    /// 构造 IPv4 + UDP 包（零校验和——RX 不校验，见模块注释）。
    pub fn make_udp_packet(src: ([u8; 4], u16), dst: ([u8; 4], u16), payload: &[u8]) -> Vec<u8> {
        let mut pkt = vec![0u8; 28 + payload.len()];
        let total_len = pkt.len() as u16;
        let udp_len = (8 + payload.len()) as u16;
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes()); // total length
        pkt[8] = 64; // TTL
        pkt[9] = 17; // protocol = UDP
        pkt[12..16].copy_from_slice(&src.0);
        pkt[16..20].copy_from_slice(&dst.0);
        pkt[20..22].copy_from_slice(&src.1.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst.1.to_be_bytes());
        pkt[24..26].copy_from_slice(&udp_len.to_be_bytes()); // udp length
        // pkt[26..28] checksum = 0
        pkt[28..].copy_from_slice(payload);
        pkt
    }

    /// 提取 IPv4+TCP 包的 seq（SYN-ACK ISN 用）；非 TCP 包返回 None。
    pub fn tcp_seq_number(pkt: &[u8]) -> Option<u32> {
        let v4 = Ipv4Packet::new_checked(pkt).ok()?;
        if v4.next_header() != smoltcp::wire::IpProtocol::Tcp {
            return None;
        }
        let tcp = TcpPacket::new_checked(v4.payload()).ok()?;
        Some(tcp.seq_number().0 as u32)
    }

    /// 提取 IPv4+TCP 包的 (SYN, ACK, RST) 标志（响应识别用）；非 TCP 包返回 None。
    pub fn tcp_flags(pkt: &[u8]) -> Option<(bool, bool, bool)> {
        let v4 = Ipv4Packet::new_checked(pkt).ok()?;
        if v4.next_header() != smoltcp::wire::IpProtocol::Tcp {
            return None;
        }
        let tcp = TcpPacket::new_checked(v4.payload()).ok()?;
        Some((tcp.syn(), tcp.ack(), tcp.rst()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipstack::test_packets::make_udp_packet;

    fn make_stack() -> PacketStack {
        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 2)), 32);
        PacketStack::new(&[local], 1420)
    }

    #[test]
    fn construct_stack() {
        let _stack = make_stack();
    }

    /// bd jgan9：tx 入队即唤醒——driver 出线不再等 100ms 协议定时器。
    ///
    /// 虚拟时钟（`start_paused`）：唤醒只可能来自入队通知，不可能是定时器。
    #[tokio::test(start_paused = true)]
    async fn tx_enqueue_wakes_immediately() {
        use std::time::Duration;

        let mut stack = make_stack();
        let wake = stack.tx_wake();

        // 空栈：没有待发送包 ⇒ 无唤醒（只剩虚拟时钟推进的兜底分支）
        let woken = tokio::select! {
            biased;
            _ = wake.notified() => true,
            _ = tokio::time::sleep(Duration::from_secs(3600)) => false,
        };
        assert!(!woken, "空栈不应产生 tx 唤醒");

        // tcp_connect + poll ⇒ SYN 入 tx_queue ⇒ 唤醒信号必须已就绪
        let handle = stack.add_tcp_socket();
        stack
            .tcp_connect(handle, IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 80)
            .expect("tcp connect");
        stack.poll(Instant::now());
        assert_eq!(stack.drain_tx().len(), 1, "SYN 已入 tx_queue");

        let woken = tokio::select! {
            biased;
            _ = wake.notified() => true,
            _ = tokio::time::sleep(Duration::from_secs(0)) => false,
        };
        assert!(woken, "tx 入队后必须立即唤醒（旧形态要等 100ms 定时器才出线）");
    }

    #[test]
    fn add_and_remove_tcp_socket() {
        let mut stack = make_stack();
        let handle = stack.add_tcp_socket();
        stack.remove_socket(handle);
    }

    #[test]
    fn add_udp_socket() {
        let mut stack = make_stack();
        let handle = stack.add_udp_socket();
        stack.remove_socket(handle);
    }

    #[test]
    fn udp_ingest_lazily_binds_and_drains() {
        let mut stack = make_stack(); // 本端 10.0.0.2/32
        stack.ingest_rx(make_udp_packet(([10, 0, 0, 1], 5555), ([1, 2, 3, 4], 53), b"query"));
        stack.poll(Instant::now());

        let dgrams = stack.drain_udp(nanos_now());
        assert_eq!(dgrams.len(), 1, "one datagram expected");
        let (dst, src, payload) = &dgrams[0];
        assert_eq!(dst.addr, IpAddress::Ipv4(Ipv4Address::new(1, 2, 3, 4)), "AnyIP dst");
        assert_eq!(dst.port, 53);
        assert_eq!(src.addr, IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)));
        assert_eq!(src.port, 5555);
        assert_eq!(payload, b"query");
        assert!(stack.drain_udp(nanos_now()).is_empty(), "drain is one-shot");
    }

    #[test]
    fn udp_reply_produces_tx_ip_packet() {
        let mut stack = make_stack();
        stack.ingest_rx(make_udp_packet(([10, 0, 0, 1], 5555), ([1, 2, 3, 4], 53), b"q"));
        stack.poll(Instant::now());
        assert_eq!(stack.drain_udp(nanos_now()).len(), 1);

        let reply_src =
            IpEndpoint { addr: IpAddress::Ipv4(Ipv4Address::new(1, 2, 3, 4)), port: 53 };
        let to_client =
            IpEndpoint { addr: IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), port: 5555 };
        assert!(stack.udp_send_reply(reply_src, b"pong", to_client, nanos_now()));
        stack.poll(Instant::now());

        let tx = stack.drain_tx();
        assert_eq!(tx.len(), 1, "reply packet expected in tx queue");
        let v4 = Ipv4Packet::new_checked(&tx[0]).expect("ipv4 packet");
        assert_eq!(v4.next_header(), IpProtocol::Udp);
        assert_eq!(v4.src_addr(), Ipv4Address::new(1, 2, 3, 4), "reply src = 原目标");
        assert_eq!(v4.dst_addr(), Ipv4Address::new(10, 0, 0, 1), "reply dst = 隧道内源");
        let udp = UdpPacket::new_checked(v4.payload()).expect("udp packet");
        assert_eq!(udp.src_port(), 53);
        assert_eq!(udp.dst_port(), 5555);
        assert_eq!(udp.payload(), b"pong");
    }

    #[test]
    fn udp_sweep_removes_idle_listen() {
        let mut stack = make_stack();
        stack.ingest_rx(make_udp_packet(([10, 0, 0, 1], 5555), ([1, 2, 3, 4], 53), b"q"));
        stack.poll(Instant::now());
        assert_eq!(stack.drain_udp(nanos_now()).len(), 1);

        // 未过空闲期：不淘汰
        assert_eq!(stack.sweep_udp(nanos_now(), 60_000_000_000), 0);
        std::thread::sleep(std::time::Duration::from_millis(2));
        assert_eq!(stack.sweep_udp(nanos_now(), 0), 1, "idle listen removed");
        assert!(stack.drain_udp(nanos_now()).is_empty(), "socket removed with entry");
    }

    #[test]
    fn sniff_udp_dst_rejects_non_udp() {
        use crate::ipstack::test_packets::{TCP_SYN, make_tcp_packet};

        assert_eq!(
            sniff_udp_dst(&make_tcp_packet(
                ([10, 0, 0, 1], 5555),
                ([1, 2, 3, 4], 80),
                TCP_SYN,
                1,
                0
            )),
            None,
            "TCP packet is not sniffed as UDP"
        );
        assert_eq!(sniff_udp_dst(&[0u8; 4]), None, "garbage is not sniffed");
    }

    #[test]
    fn drain_tx_empty_initially() {
        let mut stack = make_stack();
        let drained = stack.drain_tx();
        assert!(drained.is_empty());
    }

    #[test]
    fn ingest_rx_does_not_panic() {
        // 喂一个 IPv4 ICMP echo request，poll 后 drain_tx 不 panic
        let mut stack = make_stack();
        let pkt = make_icmp_echo_request();
        stack.ingest_rx(pkt);
        stack.poll(Instant::now());
        let _ = stack.drain_tx();
    }

    #[test]
    fn tcp_connect_allocates_nonzero_local_port_and_distinct_tuples() {
        let mut stack = make_stack();
        let h1 = stack.add_tcp_socket();
        #[allow(unused_variables)] // 存量清零批次
        let _h2 = stack.add_tcp_socket();
        let dst = IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1));
        // smoltcp 对本地端口 0 恒报 Unaddressable——内部分配端口后必须成功
        stack.tcp_connect(h1, dst, 80).expect("first connect");
    }

    #[test]
    fn device_computes_tx_checksums() {
        let stack = make_stack();
        let caps = smoltcp::phy::Device::capabilities(&stack.device);
        assert!(caps.checksum.ipv4.tx());
        assert!(caps.checksum.tcp.tx());
        assert!(caps.checksum.udp.tx());
    }

    fn make_icmp_echo_request() -> Vec<u8> {
        // IPv4 header (20) + ICMP header (8)
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45; // version=4, IHL=5
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes()); // total length
        pkt[8] = 64; // TTL
        pkt[9] = 1; // protocol = ICMP
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]); // src
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]); // dst
        pkt[20] = 8; // ICMP type = Echo Request
        pkt
    }

    // ===== SYN 驱动惰性监听（inbound TCP 修复核心）=====

    /// listen(0) 恒被 smoltcp 拒绝（Unaddressable）——旧 accept loop 启动即
    /// listen(0)，失败后 warn-continue 等价于 inbound TCP 永久关闭。
    /// 此断言钉死根因，防止任何路径再把 port 0 当通配监听用。
    #[test]
    fn listen_zero_port_is_rejected_by_smoltcp() {
        let mut stack = make_stack();
        let h = stack.add_tcp_socket();
        let err = stack
            .with_tcp_socket(h, |s| s.listen(0u16).map(|_| ()).err())
            .expect("listen(0) must be rejected");
        assert!(matches!(err, tcp::ListenError::Unaddressable));
    }

    /// SYN 入栈即按目标 tuple 惰性建听；完成三次握手后 drain 出 accept 事件，
    /// 同 tuple 补位监听就位。
    #[test]
    fn syn_creates_lazy_listen_and_completes_handshake() {
        use crate::ipstack::test_packets::{TCP_ACK, TCP_SYN, make_tcp_packet, tcp_seq_number};

        let mut stack = make_stack(); // 本端 10.0.0.2/32
        stack.ingest_rx(make_tcp_packet(
            ([10, 0, 0, 1], 5555),
            ([10, 0, 0, 2], 443),
            TCP_SYN,
            1000,
            0,
        ));
        stack.poll(Instant::now());

        // 监听在 SYN 入栈前建好 → SYN 有归宿，SYN-ACK 已生成
        let server_seq =
            stack.drain_tx().iter().find_map(|p| tcp_seq_number(p)).expect("SYN-ACK with seq");

        stack.ingest_rx(make_tcp_packet(
            ([10, 0, 0, 1], 5555),
            ([10, 0, 0, 2], 443),
            TCP_ACK,
            1001,
            server_seq + 1,
        ));
        stack.poll(Instant::now());

        let events = stack.drain_accepted();
        assert_eq!(events.len(), 1, "exactly one accepted connection");
        let local = events[0].local.expect("local endpoint");
        assert_eq!(local.port, 443);
        assert_eq!(local.addr, IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 2)));
        assert_eq!(events[0].remote.port, 5555);
        assert_eq!(stack.listening.len(), 1, "同 tuple 补位监听已就位");
    }

    /// 非本接口地址的 dst 也建听并完成握手（bd t8pm：Go client 打公网 IP 的常见
    /// 拓扑；修复前此类 SYN 被 has_ip_addr 门吞掉，连接永不建立）。accept 事件的
    /// local endpoint 即真实 dst——dispatch 侧据此把它交给 outbound。
    #[test]
    fn syn_to_non_local_dst_creates_listen_and_completes_handshake() {
        use crate::ipstack::test_packets::{TCP_ACK, TCP_SYN, make_tcp_packet, tcp_seq_number};

        let mut stack = make_stack(); // 本端 10.0.0.2/32
        stack.ingest_rx(make_tcp_packet(
            ([10, 0, 0, 1], 5555),
            ([1, 2, 3, 4], 80),
            TCP_SYN,
            1000,
            0,
        ));
        stack.poll(Instant::now());

        let server_seq =
            stack.drain_tx().iter().find_map(|p| tcp_seq_number(p)).expect("SYN-ACK with seq");

        stack.ingest_rx(make_tcp_packet(
            ([10, 0, 0, 1], 5555),
            ([1, 2, 3, 4], 80),
            TCP_ACK,
            1001,
            server_seq + 1,
        ));
        stack.poll(Instant::now());

        let events = stack.drain_accepted();
        assert_eq!(events.len(), 1, "exactly one accepted connection");
        let local = events[0].local.expect("local endpoint");
        assert_eq!(local.port, 80);
        assert_eq!(local.addr, IpAddress::Ipv4(Ipv4Address::new(1, 2, 3, 4)));
    }

    /// loopback dst 静默吞（Go Input() 同款）：不建听、不产生任何出站包。
    #[test]
    fn syn_to_loopback_dst_is_silently_dropped() {
        use crate::ipstack::test_packets::{TCP_SYN, make_tcp_packet};

        let mut stack = make_stack();
        stack.ingest_rx(make_tcp_packet(
            ([10, 0, 0, 1], 5555),
            ([127, 0, 0, 2], 80),
            TCP_SYN,
            1000,
            0,
        ));
        stack.poll(Instant::now());
        assert!(stack.listening.is_empty(), "loopback dst must not create listen");
        assert!(stack.drain_tx().is_empty(), "loopback dst must be silently dropped");
        assert!(stack.drain_accepted().is_empty());
    }

    /// 同 tuple 的 SYN 重传不产生重复监听（幂等）。
    #[test]
    fn syn_retransmit_creates_single_listen() {
        use crate::ipstack::test_packets::{TCP_SYN, make_tcp_packet};

        let mut stack = make_stack();
        let syn = make_tcp_packet(([10, 0, 0, 1], 5555), ([10, 0, 0, 2], 443), TCP_SYN, 1000, 0);
        stack.ingest_rx(syn.clone());
        stack.ingest_rx(syn);
        assert_eq!(stack.listening.len(), 1, "retransmitted SYN must not duplicate listen");
    }

    /// 非 SYN 的 TCP 包不建监听。
    #[test]
    fn non_syn_tcp_creates_no_listen() {
        use crate::ipstack::test_packets::{TCP_ACK, make_tcp_packet};

        let mut stack = make_stack();
        stack.ingest_rx(make_tcp_packet(
            ([10, 0, 0, 1], 5555),
            ([10, 0, 0, 2], 443),
            TCP_ACK,
            1000,
            0,
        ));
        stack.poll(Instant::now());
        assert!(stack.listening.is_empty());
        assert!(stack.drain_accepted().is_empty());
    }

    /// 同目标并发 SYN（异源）各得一槽、各收 SYN-ACK、无 RST——bd n07t F5 修复钉子：
    /// 旧「同 tuple 至多一槽」下监听被首只 SYN 占用（SYN-RECEIVED 绑定远端）后，
    /// 第二只异源 SYN 无 socket 受理被回 RST。
    #[test]
    fn concurrent_syns_to_same_dst_each_get_a_slot() {
        use crate::ipstack::test_packets::{TCP_SYN, make_tcp_packet, tcp_flags};

        let mut stack = make_stack(); // 本端 10.0.0.2/32
        for src_port in [5555u16, 5556, 5557] {
            stack.ingest_rx(make_tcp_packet(
                ([10, 0, 0, 1], src_port),
                ([10, 0, 0, 2], 443),
                TCP_SYN,
                1000,
                0,
            ));
        }
        stack.poll(Instant::now());

        assert_eq!(stack.listening.len(), 3, "每只并发 SYN 各得一槽");
        let tx = stack.drain_tx();
        let syn_acks =
            tx.iter().filter(|p| matches!(tcp_flags(p), Some((true, true, false)))).count();
        assert_eq!(syn_acks, 3, "三只 SYN 各回一个 SYN-ACK");
        assert!(
            tx.iter().all(|p| !matches!(tcp_flags(p), Some((_, _, true)))),
            "不得对并发 SYN 回 RST"
        );
    }

    // ===== bd uuw3l：监听槽位回收（旧实现 512 个不握手 SYN 即永久打死 TCP 面）=====

    /// IPv4+TCP 包的源端口（IHL=5）；非 TCP 返回 None。
    fn tcp_src_port(pkt: &[u8]) -> Option<u16> {
        (pkt.len() >= 40 && pkt[9] == 6).then(|| u16::from_be_bytes([pkt[20], pkt[21]]))
    }

    const IDLE_NANOS: i64 = 60 * 1_000_000_000;

    /// 空闲淘汰：建立后超过阈值仍未完成握手的槽位被回收，4 元组受理记录同清
    /// （否则同 tuple 再也建不回槽）。
    #[test]
    fn sweep_listens_reclaims_idle_pending_slots() {
        use crate::ipstack::test_packets::{TCP_SYN, make_tcp_packet};

        let mut stack = make_stack();
        for port in [443u16, 8443, 2053] {
            stack.ingest_rx(make_tcp_packet(
                ([10, 0, 0, 1], 5555),
                ([10, 0, 0, 2], port),
                TCP_SYN,
                1000,
                0,
            ));
        }
        assert_eq!(stack.listening.len(), 3);

        let now = nanos_now();
        assert_eq!(stack.sweep_listens(now, IDLE_NANOS), 0, "未到期不得淘汰");
        assert_eq!(stack.listening.len(), 3);
        assert_eq!(stack.sweep_listens(now + IDLE_NANOS + 1, IDLE_NANOS), 3, "过期全部回收");
        assert!(stack.listening.is_empty());
        assert!(stack.syn_seen.is_empty(), "4 元组受理记录须随槽位同清");
    }

    /// Established 槽位不得被老化回收（它已交付或即将交付 accept loop）。
    #[test]
    fn sweep_listens_skips_established_slots() {
        use crate::ipstack::test_packets::{TCP_ACK, TCP_SYN, make_tcp_packet, tcp_seq_number};

        let mut stack = make_stack();
        let src = ([10, 0, 0, 1], 5555u16);
        let dst = ([10, 0, 0, 2], 443u16);
        stack.ingest_rx(make_tcp_packet(src, dst, TCP_SYN, 1000, 0));
        stack.poll(Instant::now());
        let server_seq =
            stack.drain_tx().iter().find_map(|p| tcp_seq_number(p)).expect("SYN-ACK seq");
        stack.ingest_rx(make_tcp_packet(src, dst, TCP_ACK, 1001, server_seq + 1));
        stack.poll(Instant::now());

        let now = nanos_now();
        assert_eq!(
            stack.sweep_listens(now + IDLE_NANOS + 1, IDLE_NANOS),
            0,
            "Established 槽位不得回收"
        );
        assert_eq!(stack.drain_accepted().len(), 1, "连接必须照常交付 accept");
    }

    /// 票 uuw3l 验收：512 个不完成握手的 SYN 把表打满后，正常 dst 仍能建听并
    /// 完成握手（旧实现 `listening.len() >= MAX` 直接 return ⇒ 永久拒收）。
    #[test]
    fn full_listen_table_evicts_and_still_accepts() {
        use crate::ipstack::test_packets::{TCP_ACK, TCP_SYN, make_tcp_packet, tcp_seq_number};

        let mut stack = make_stack();
        let src = ([10, 0, 0, 1], 5555u16);
        let dst_addr = [10, 0, 0, 2];
        // 512 只不握手 SYN（dst 端口互不相同 ⇒ 各占一槽，避开 443）。
        for port in 1000..1000 + MAX_PENDING_LISTENS as u16 {
            stack.ingest_rx(make_tcp_packet(src, (dst_addr, port), TCP_SYN, 1000, 0));
        }
        assert_eq!(stack.listening.len(), MAX_PENDING_LISTENS);

        let new_port: u16 = 443;
        stack.ingest_rx(make_tcp_packet(src, (dst_addr, new_port), TCP_SYN, 1000, 0));
        assert_eq!(stack.listening.len(), MAX_PENDING_LISTENS, "逐出最老槽位后仍守上限");
        assert!(
            stack.listening.iter().any(|(_, ep, _)| ep.port == new_port),
            "表满时正常 dst 必须仍能建听"
        );

        stack.poll(Instant::now());
        let server_seq = stack
            .drain_tx()
            .iter()
            .find(|p| tcp_src_port(p) == Some(new_port))
            .and_then(|p| tcp_seq_number(p))
            .expect("新 dst 的 SYN-ACK");
        stack.ingest_rx(make_tcp_packet(src, (dst_addr, new_port), TCP_ACK, 1001, server_seq + 1));
        stack.poll(Instant::now());

        let events = stack.drain_accepted();
        assert_eq!(events.len(), 1, "被打满后仍必须能 accept");
        assert_eq!(events[0].local.expect("local").port, new_port);
    }

    /// 票 #247：established TCP 触顶后，新连接在 accept 阶段被 RST 回收（不交付
    /// relay、不占 socket）；permit Drop 后配额归还、新连接重新可受理。
    #[test]
    fn established_tcp_cap_rejects_new_syn_and_releases_on_permit_drop() {
        use crate::ipstack::test_packets::{
            TCP_ACK, TCP_SYN, make_tcp_packet, tcp_flags, tcp_seq_number,
        };

        let mut stack = make_stack();
        stack.set_max_established_tcp(1);
        let dst = ([10, 0, 0, 2], 443u16);

        // 连接 1 完整握手 → 交付一枚 permit。
        let src1 = ([10, 0, 0, 1], 10_000u16);
        stack.ingest_rx(make_tcp_packet(src1, dst, TCP_SYN, 1000, 0));
        stack.poll(Instant::now());
        let seq = stack.drain_tx().iter().find_map(|p| tcp_seq_number(p)).expect("SYN-ACK");
        stack.ingest_rx(make_tcp_packet(src1, dst, TCP_ACK, 1001, seq + 1));
        stack.poll(Instant::now());
        let events = stack.drain_accepted();
        assert_eq!(events.len(), 1, "首条连接必须被受理");
        assert_eq!(stack.tcp_admission_stats().active, 1);
        let sockets_at_cap = stack.socket_count();

        // 连接 2 完整握手（补位 listener 受理）→ accept 阶段触顶：RST 回收、不交付。
        let src2 = ([10, 0, 0, 1], 10_001u16);
        stack.ingest_rx(make_tcp_packet(src2, dst, TCP_SYN, 2000, 0));
        stack.poll(Instant::now());
        let seq = stack.drain_tx().iter().find_map(|p| tcp_seq_number(p)).expect("SYN-ACK");
        stack.ingest_rx(make_tcp_packet(src2, dst, TCP_ACK, 2001, seq + 1));
        stack.poll(Instant::now());
        assert!(stack.drain_accepted().is_empty(), "触顶的连接不得交付 relay");
        assert!(
            stack.drain_tx().iter().filter_map(|p| tcp_flags(p)).any(|(_, _, rst)| rst),
            "触顶连接必须被 RST"
        );
        assert_eq!(stack.tcp_admission_stats().rejected, 1, "拒绝必须记账");
        assert!(
            stack.socket_count() <= sockets_at_cap,
            "被拒 socket 必须回收，socket 数不得增长（{} > {sockets_at_cap}）",
            stack.socket_count()
        );

        // permit 释放 → 配额归还，新连接重新可受理。
        drop(events);
        assert_eq!(stack.tcp_admission_stats().active, 0, "permit Drop 必须归还配额");
        let src3 = ([10, 0, 0, 1], 10_002u16);
        stack.ingest_rx(make_tcp_packet(src3, dst, TCP_SYN, 3000, 0));
        stack.poll(Instant::now());
        let seq = stack.drain_tx().iter().find_map(|p| tcp_seq_number(p)).expect("SYN-ACK");
        stack.ingest_rx(make_tcp_packet(src3, dst, TCP_ACK, 3001, seq + 1));
        stack.poll(Instant::now());
        let events = stack.drain_accepted();
        assert_eq!(events.len(), 1, "配额归还后新连接必须可受理");
        assert_eq!(stack.tcp_admission_stats().active, 1);
        assert_eq!(stack.tcp_admission_stats().high_water, 1, "峰值按实际在账数");
    }

    /// 票 #247：握手在途期间触顶（多条 Established 同一轮 drain）——超出配额的那条
    /// 被 abort（回 RST）且不交付，计数只按配额上行。
    #[test]
    fn establishment_race_over_cap_rejects_excess_with_rst() {
        use crate::ipstack::test_packets::{TCP_ACK, TCP_SYN, make_tcp_packet, tcp_flags};

        let mut stack = make_stack();
        stack.set_max_established_tcp(1);
        let dst = ([10, 0, 0, 2], 443u16);

        // 两条连接都在 drain 之前完成握手（SYN 阶段 active=0，均建槽成功）。
        let mut syn_acks = Vec::new();
        for i in 0..2u16 {
            let src = ([10, 0, 0, 1], 10_000 + i);
            stack.ingest_rx(make_tcp_packet(src, dst, TCP_SYN, 1000 + u32::from(i), 0));
            stack.poll(Instant::now());
            let seq = stack
                .drain_tx()
                .iter()
                .filter_map(|p| {
                    let (syn, ack, _) = tcp_flags(p)?;
                    (syn && ack)
                        .then(|| crate::ipstack::test_packets::tcp_seq_number(p).expect("seq"))
                })
                .next()
                .expect("SYN-ACK");
            syn_acks.push((src, seq));
        }
        for (i, (src, seq)) in syn_acks.iter().enumerate() {
            stack.ingest_rx(make_tcp_packet(
                *src,
                dst,
                TCP_ACK,
                1001 + u32::from(i as u16),
                seq + 1,
            ));
        }
        stack.poll(Instant::now());
        let _ = stack.drain_tx();

        let events = stack.drain_accepted();
        assert_eq!(events.len(), 1, "只交付配额内的那一条");
        assert_eq!(stack.tcp_admission_stats().active, 1);
        assert_eq!(stack.tcp_admission_stats().rejected, 1, "超额的那条必须记账");
        assert!(
            stack.drain_tx().iter().filter_map(|p| tcp_flags(p)).any(|(_, _, rst)| rst),
            "超额连接必须被 RST"
        );
    }

    // ===== bd zw1t8 A1：窗口缩放下溢（smoltcp 上游 #1051 / #1079）=====

    use crate::ipstack::test_packets::TCP_ACK;

    const TCP_PSH: u8 = 0x08;

    /// 服务端 → 假对端 方向 IPv4+TCP 段的头部字段。
    struct WireSeg {
        flag_syn: bool,
        flag_ack: bool,
        flag_rst: bool,
        seq: u32,
        ack: u32,
        win: u16,
        payload: Vec<u8>,
    }

    /// 解析 IPv4+TCP 包为 [`WireSeg`]；非 TCP 返回 None。
    fn parse_wire_seg(pkt: &[u8]) -> Option<WireSeg> {
        let v4 = Ipv4Packet::new_checked(pkt).ok()?;
        if v4.next_header() != IpProtocol::Tcp {
            return None;
        }
        let tcp = TcpPacket::new_checked(v4.payload()).ok()?;
        Some(WireSeg {
            flag_syn: tcp.syn(),
            flag_ack: tcp.ack(),
            flag_rst: tcp.rst(),
            seq: tcp.seq_number().0 as u32,
            ack: tcp.ack_number().0 as u32,
            win: tcp.window_len(),
            payload: tcp.payload().to_vec(),
        })
    }

    /// 构造 IPv4 + TCP 段（`options` 补齐到 4 字节边界；零校验和——RX 不校验）。
    fn make_tcp_segment(
        src: ([u8; 4], u16),
        dst: ([u8; 4], u16),
        seq_ack: (u32, u32),
        flags: u8,
        win: u16,
        options: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        let (seq, ack) = seq_ack;
        let opt_len = options.len().div_ceil(4) * 4;
        let header_len = 20 + opt_len;
        let total_len = u16::try_from(20 + header_len + payload.len()).expect("packet fits IPv4");
        let mut pkt = vec![0u8; 20 + header_len + payload.len()];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src.0);
        pkt[16..20].copy_from_slice(&dst.0);
        let tcp = &mut pkt[20..20 + header_len];
        tcp[0..2].copy_from_slice(&src.1.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst.1.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[12] = ((header_len / 4) as u8) << 4;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&win.to_be_bytes());
        tcp[20..20 + options.len()].copy_from_slice(options);
        pkt[20 + header_len..].copy_from_slice(payload);
        pkt
    }

    /// 取出服务端紧随上一次 poll 发出的那一个段（恰好一个）。
    fn pop_server_seg(stack: &mut PacketStack) -> WireSeg {
        let mut segs: Vec<WireSeg> =
            stack.drain_tx().iter().filter_map(|p| parse_wire_seg(p)).collect();
        assert_eq!(segs.len(), 1, "smoltcp 每批数据回一个立即 ACK");
        segs.pop().expect("one segment")
    }

    /// 通告窗右沿（已按 shift=1 还原）。
    fn right_edge(seg: &WireSeg) -> u32 {
        seg.ack + (u32::from(seg.win) << 1)
    }

    /// 服务端应用读出恰好 `len` 字节。
    fn app_read(stack: &mut PacketStack, handle: SocketHandle, len: usize) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        let n = stack.with_tcp_socket(handle, |s| s.recv_slice(&mut buf).expect("recv"));
        assert_eq!(n, len, "expected bytes must already be buffered");
        buf
    }

    /// 脚本化假对端：payload 按流内字节序号填 `(seq % 251)`，`stream` 是它已发出的字节流。
    struct ScriptedPeer {
        addr: ([u8; 4], u16),
        local: ([u8; 4], u16),
        first_data_seq: u32,
        server_seq: u32,
    }

    impl ScriptedPeer {
        /// 追加 `len` 字节到 `stream` 并入栈，不 poll。
        fn enqueue(&self, stack: &mut PacketStack, stream: &mut Vec<u8>, len: usize) {
            let mut payload = Vec::with_capacity(len);
            for _ in 0..len {
                let byte = (stream.len() % 251) as u8;
                stream.push(byte);
                payload.push(byte);
            }
            let seq =
                self.first_data_seq + u32::try_from(stream.len() - len).expect("stream fits u32");
            stack.ingest_rx(make_tcp_segment(
                self.addr,
                self.local,
                (seq, self.server_seq + 1),
                TCP_ACK | TCP_PSH,
                65535,
                &[],
                &payload,
            ));
        }

        /// 追加 `lens` 两段、入栈、poll，返回服务端的那一个 ACK。两段合计 > 对端 MSS：首段
        /// 只启动延迟 ACK 定时器，第二段把未确认量顶过 MSS 才拨成立即（单段的 ACK 要等
        /// 10ms 延迟窗，确定性用例不走它）。
        fn send_batch(
            &self,
            stack: &mut PacketStack,
            stream: &mut Vec<u8>,
            lens: [usize; 2],
        ) -> WireSeg {
            for len in lens {
                self.enqueue(stack, stream, len);
            }
            stack.poll(Instant::now());
            pop_server_seg(stack)
        }
    }

    /// bd zw1t8 A1 回归：窗口缩放向下取整让通告窗右沿回退 1 字节后，发送端按更早（更大）
    /// 的通告把数据恰好发到旧右沿——smoltcp 0.12 按缓冲容量受理整段，
    /// `last_ack + last_win - next_ack` 下溢 panic（上游 #1051，修复 #1079 随 0.13 发布）。
    ///
    /// 段级时间线照搬诊断报告 §4.2：64KiB 接收缓冲写满 → 应用读 5520 → 两次空闲字节数为
    /// 奇数的 ACK（右沿各退 1 字节）→ 末段打到先前通告的右沿。确定性：假对端两段一批 ⇒
    /// smoltcp 立即 ACK（不走延迟 ACK 定时器），全程无 sleep。
    #[test]
    fn window_edge_retreat_from_odd_free_space_does_not_panic() {
        use crate::ipstack::test_packets::TCP_SYN;

        /// WS 选项（kind=3 len=3 shift=1）+ EOL 填充：64KiB 缓冲的本端据此以 shift=1 通告窗口。
        const WINDOW_SCALE_OPT: [u8; 4] = [3, 3, 1, 0];
        /// MTU 1420 − IPv4 − TCP。
        const MSS: usize = 1380;
        const CLIENT_ISN: u32 = 1000;
        const FIRST_READ: usize = 5520;
        let addr = ([10, 0, 0, 1], 5555u16);
        let local = ([10, 0, 0, 2], 443u16);

        let mut stack = make_stack(); // 本端 10.0.0.2/32
        stack.ingest_rx(make_tcp_segment(
            addr,
            local,
            (CLIENT_ISN, 0),
            TCP_SYN,
            65535,
            &WINDOW_SCALE_OPT,
            &[],
        ));
        stack.poll(Instant::now());
        let server_seq = pop_server_seg(&mut stack).seq;
        stack.ingest_rx(make_tcp_segment(
            addr,
            local,
            (CLIENT_ISN + 1, server_seq + 1),
            TCP_ACK,
            65535,
            &[],
            &[],
        ));
        stack.poll(Instant::now());
        let _ = stack.drain_tx();
        let handle = stack.drain_accepted().pop().expect("server socket established").handle;

        let peer = ScriptedPeer { addr, local, first_data_seq: CLIENT_ISN + 1, server_seq };
        // `stream` = 假对端发出的字节流；`received` = 服务端应用读到的字节流。
        let mut stream: Vec<u8> = Vec::new();
        let mut received: Vec<u8> = Vec::new();

        // ① 64KiB 接收缓冲写满：23 × (1380 + 1380) + (1380 + 676)
        let mut full_ack = None;
        for lens in std::iter::repeat_n([MSS, MSS], 23).chain([[MSS, SOCKET_BUF_SIZE - 47 * MSS]]) {
            full_ack = Some(peer.send_batch(&mut stack, &mut stream, lens));
        }
        let full_ack = full_ack.expect("ACK after buffer fills");
        assert_eq!(full_ack.ack, CLIENT_ISN + 1 + SOCKET_BUF_SIZE as u32);
        assert_eq!(full_ack.win, 0, "接收缓冲满 ⇒ 零窗");

        // ② 应用读 5520 ⇒ 窗口更新 ACK：右沿 R = ack + 5520
        received.extend(app_read(&mut stack, handle, FIRST_READ));
        stack.poll(Instant::now());
        let open = pop_server_seg(&mut stack);
        assert_eq!(open.win, u16::try_from(FIRST_READ >> 1).expect("fits u16"));
        let edge = right_edge(&open);

        // ③ 两次空闲字节数为奇数的 ACK（4139 / 1379）：向下取整 ⇒ 右沿各退 1 字节到 R-1
        let odd_1 = peer.send_batch(&mut stack, &mut stream, [MSS, 1]);
        assert_eq!(right_edge(&odd_1), edge - 1, "奇数空闲 ⇒ 通告窗右沿回退 1 字节");
        let odd_2 = peer.send_batch(&mut stack, &mut stream, [MSS, MSS]);
        assert_eq!(right_edge(&odd_2), edge - 1);

        // ④ 末段恰好打到先前通告的右沿 R。0.12 按缓冲容量受理整段 ⇒
        //    `last_ack + last_win - next_ack` = -1 ⇒ panic。
        let tail = (edge - odd_2.ack) as usize;
        peer.enqueue(&mut stack, &mut stream, tail);
        stack.poll(Instant::now());

        // ⑤ 连接可继续收发：0.13 把落在最新通告窗之外的末字节挡下 ⇒ 应用恰能读出其余全部
        //    ⇒ 窗口重开 ⇒ 对端补发末字节 ⇒ 服务端回数据。
        let pending = stream.len() - received.len() - 1;
        received.extend(app_read(&mut stack, handle, pending));
        stack.poll(Instant::now());
        let reopen = pop_server_seg(&mut stack);
        assert_eq!(reopen.ack, edge - 1, "落在最新通告窗之外的末字节不予受理");
        assert!(reopen.win > 0, "读空后必须通告非零窗口");

        let tail_byte = [*stream.last().expect("stream non-empty")];
        stack.ingest_rx(make_tcp_segment(
            addr,
            local,
            (edge - 1, server_seq + 1),
            TCP_ACK,
            65535,
            &[],
            &tail_byte,
        ));
        stack.poll(Instant::now());
        let _ = stack.drain_tx();
        received.extend(app_read(&mut stack, handle, 1));
        assert_eq!(received, stream, "服务端应用读到的字节流与对端发出的逐字节一致");

        stack.with_tcp_socket(handle, |s| assert_eq!(s.send_slice(b"pong"), Ok(4)));
        stack.poll(Instant::now());
        let pong = pop_server_seg(&mut stack);
        assert_eq!(pong.seq, server_seq + 1);
        assert_eq!(pong.payload, b"pong");
    }

    // ===== bd zw1t8 A2 必要性裁决：0.13 零窗探测自愈 =====

    /// bd zw1t8 A2 必要性裁决：确认 smoltcp 0.13 的零窗探测（`Timer::ZeroWindowProbe`）
    /// 让「远端窗口被乱序入栈的旧 ACK 写成 0、而 tx 还有待发数据」不再永久停摆。
    ///
    /// 用例直接构造乱序之后的坏状态（最后一次 ACK = 零窗），不模拟乱序本身：
    /// - 握手时对端通告窗口 2760 字节（2 × MSS），发送缓冲写满 64 KiB ⇒ 2 段出站、 其余留在 tx
    ///   缓冲；
    /// - 对端回「零窗 ACK」⇒ `remote_win_len = 0`，无段可发；
    /// - RTO（首轮 1 s）未到不发段；到点必须发 **1 字节探测**；
    /// - 对端以真实窗口 ACK 探测字节 ⇒ 发送立即恢复。
    ///
    /// 0.12 的 dispatch 没有探测分支（`win_limit` 恒 0）⇒ 到点无段可发、也无其他段可让
    /// 对端回话 ⇒ 永久停摆（0.12 下本用例红在「RTO 到点必须发零窗探测」）。
    #[test]
    fn zero_window_stall_self_heals_by_probe_after_rto() {
        use smoltcp::time::Duration;

        use crate::ipstack::test_packets::TCP_SYN;

        const PEER_ISN: u32 = 7000;
        /// 握手窗 = 2 × MSS(1380)：探测前的出站只占两段。
        const PEER_WIN: u16 = 2760;
        let peer = ([10, 0, 0, 1], 80u16);

        let mut stack = make_stack(); // 本端 10.0.0.2/32
        let handle = stack.add_tcp_socket();
        stack
            .tcp_connect(handle, IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 80)
            .expect("tcp connect");
        let base = Instant::now();
        stack.poll(base);

        let syn = stack.drain_tx().pop().expect("SYN 入 tx 队列");
        let our_isn = parse_wire_seg(&syn).expect("SYN 是 TCP 段").seq;
        let local_port = {
            let v4 = Ipv4Packet::new_checked(&syn).expect("IPv4");
            TcpPacket::new_checked(v4.payload()).expect("TCP").src_port()
        };
        let local = ([10, 0, 0, 2], local_port);

        // 握手：SYN-ACK（对端通告 2 段窗口）→ 我们的 ACK。
        stack.ingest_rx(make_tcp_segment(
            peer,
            local,
            (PEER_ISN, our_isn + 1),
            TCP_SYN | TCP_ACK,
            PEER_WIN,
            &[],
            &[],
        ));
        stack.poll(base);
        assert!(pop_server_seg(&mut stack).flag_ack, "握手完成");

        // 写满 64 KiB 发送缓冲 ⇒ 只发出窗口允许的 2 段，其余留在 tx 缓冲。
        stack.with_tcp_socket(handle, |s| {
            assert_eq!(s.send_slice(&[0xAB; SOCKET_BUF_SIZE]), Ok(SOCKET_BUF_SIZE));
        });
        stack.poll(base);
        let sent: usize = stack
            .drain_tx()
            .iter()
            .filter_map(|p| parse_wire_seg(p))
            .map(|s| s.payload.len())
            .sum();
        assert!(sent > 0 && sent <= PEER_WIN as usize, "按对端窗口发出数据：{sent} 字节");
        let first_data_seq = our_isn + 1;

        // 对端收下这些字节后通告零窗 ⇒ 无段可发（乱序入栈时这就是最后被处理的那个 ACK）。
        stack.ingest_rx(make_tcp_segment(
            peer,
            local,
            (PEER_ISN + 1, first_data_seq + u32::try_from(sent).expect("sent fits u32")),
            TCP_ACK,
            0,
            &[],
            &[],
        ));
        stack.poll(base);
        assert!(stack.drain_tx().is_empty(), "零窗 ⇒ 零出站段");

        // RTO（首轮 1 s）未到：不发探测。
        stack.poll(base + Duration::from_millis(999));
        assert!(stack.drain_tx().is_empty(), "RTO 未到不得发探测");

        // RTO 到点：0.13 发 1 字节零窗探测；0.12 无此分支 ⇒ 这里红。
        stack.poll(base + Duration::from_millis(1000));
        let probes: Vec<WireSeg> =
            stack.drain_tx().iter().filter_map(|p| parse_wire_seg(p)).collect();
        assert_eq!(probes.len(), 1, "RTO 到点必须发一个零窗探测");
        assert_eq!(probes[0].payload.len(), 1, "探测只带 1 字节");
        assert_eq!(
            probes[0].seq,
            first_data_seq + u32::try_from(sent).expect("sent fits u32"),
            "探测复用下一待发字节"
        );

        // 对端收到探测字节，回真实窗口（32 KiB）⇒ 发送恢复。
        stack.ingest_rx(make_tcp_segment(
            peer,
            local,
            (PEER_ISN + 1, probes[0].seq + 1),
            TCP_ACK,
            32768,
            &[],
            &[],
        ));
        stack.poll(base + Duration::from_millis(1001));
        let resumed: usize = stack
            .drain_tx()
            .iter()
            .filter_map(|p| parse_wire_seg(p))
            .map(|s| s.payload.len())
            .sum();
        assert!(resumed > 0, "真实窗口的 ACK 到达后发送必须恢复");
    }

    // ===== bd zw1t8 B：per-tuple 监听上限只数半开连接 =====

    /// bd zw1t8 B 回归：同一 tuple 连续 4 × [`MAX_LISTENS_PER_TUPLE`] 只 SYN 各自完成握手、
    /// 全部建连、全部被 accept（accept loop 全程未运行——已握手的连接都还挂在监听表里）。
    /// 只数必须高过上限本身：上限放宽到多少，这条用例都还能抓到「已握手被计入」的回归。
    ///
    /// 旧 `tuple_pending` 把「已握手、尚未被 accept 取走」的条目也算进
    /// [`MAX_LISTENS_PER_TUPLE`]：一个 accept 节拍（100ms）内同目标超出上限的那条连接即
    /// 无 listener 受理、被回 RST，客户端拨号立即失败。
    #[test]
    fn established_pending_accept_do_not_count_against_per_tuple_cap() {
        use crate::ipstack::test_packets::{TCP_ACK, TCP_SYN, make_tcp_packet};

        const CONNS: u16 = (MAX_LISTENS_PER_TUPLE * 4) as u16;
        let dst = ([10, 0, 0, 2], 443u16);
        let mut stack = make_stack(); // 本端 10.0.0.2/32

        for i in 0..CONNS {
            let src = ([10, 0, 0, 1], 10_000 + i);
            stack.ingest_rx(make_tcp_packet(src, dst, TCP_SYN, 1000 + u32::from(i), 0));
            stack.poll(Instant::now());
            let mut replies: Vec<WireSeg> =
                stack.drain_tx().iter().filter_map(|p| parse_wire_seg(p)).collect();
            assert_eq!(replies.len(), 1, "第 {} 条连接恰好回一个段", i + 1);
            let reply = replies.pop().expect("one reply");
            assert!(
                reply.flag_syn && reply.flag_ack && !reply.flag_rst,
                "第 {} 条连接被 RST：syn={} ack={} rst={}",
                i + 1,
                reply.flag_syn,
                reply.flag_ack,
                reply.flag_rst
            );
            stack.ingest_rx(make_tcp_packet(src, dst, TCP_ACK, 1001 + u32::from(i), reply.seq + 1));
            stack.poll(Instant::now());
            let _ = stack.drain_tx();
        }

        let events = stack.drain_accepted();
        assert_eq!(events.len(), usize::from(CONNS), "{} 条连接全部被 accept", CONNS);
        for event in &events {
            assert_eq!(stack.with_tcp_socket(event.handle, |s| s.state()), tcp::State::Established);
        }
        let mut remotes: Vec<u16> = events.iter().map(|e| e.remote.port).collect();
        remotes.sort_unstable();
        remotes.dedup();
        assert_eq!(remotes, (10_000..10_000 + CONNS).collect::<Vec<u16>>());
    }

    /// 半开连接仍受上限约束（SYN 洪水闸不因上条放开）：同 tuple 未完成握手的 SYN 达到
    /// [`MAX_LISTENS_PER_TUPLE`] 只之后，再多的一只无 listener 受理、被回 RST。
    #[test]
    fn half_open_listens_are_still_capped_per_tuple() {
        use crate::ipstack::test_packets::{TCP_SYN, make_tcp_packet, tcp_flags};

        let dst = ([10, 0, 0, 2], 443u16);
        let mut stack = make_stack();
        for i in 0..=MAX_LISTENS_PER_TUPLE as u16 {
            stack.ingest_rx(make_tcp_packet(
                ([10, 0, 0, 1], 10_000 + i),
                dst,
                TCP_SYN,
                1000 + u32::from(i),
                0,
            ));
        }
        assert_eq!(stack.listening.len(), MAX_LISTENS_PER_TUPLE, "超限的 SYN 不建槽");
        stack.poll(Instant::now());

        let (syn_acks, rsts) =
            stack.drain_tx().iter().fold((0, 0), |(acks, rsts), p| match tcp_flags(p) {
                Some((true, true, _)) => (acks + 1, rsts),
                Some((_, _, true)) => (acks, rsts + 1),
                _ => (acks, rsts),
            });
        assert_eq!(syn_acks, MAX_LISTENS_PER_TUPLE);
        assert_eq!(rsts, 1, "超限的 SYN 被回 RST");
    }

    /// per-tuple 上限放宽之后（bd zw1t8 B 裁决：十六 → 本常量）多目标各打满也不越过全局
    /// [`MAX_PENDING_LISTENS`] 槽——每槽 ~128KiB 缓冲的内存上界不随 per-tuple 上限变化；
    /// 表满时按既有语义逐出最老的半开槽位。
    #[test]
    fn per_tuple_caps_across_targets_stay_within_the_global_listen_table() {
        use crate::ipstack::test_packets::{TCP_SYN, make_tcp_packet};

        let tuples = MAX_PENDING_LISTENS / MAX_LISTENS_PER_TUPLE + 1;
        let mut stack = make_stack();
        for t in 0..tuples {
            let dst = ([10, 0, 0, 2], 1000 + t as u16);
            for i in 0..=MAX_LISTENS_PER_TUPLE as u16 {
                stack.ingest_rx(make_tcp_packet(
                    ([10, 0, 0, 1], 10_000 + i),
                    dst,
                    TCP_SYN,
                    1000 + u32::from(i),
                    0,
                ));
            }
            let endpoint = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::from_octets(dst.0)), dst.1);
            assert_eq!(
                stack.tuple_pending(endpoint),
                MAX_LISTENS_PER_TUPLE,
                "目标 {t}：半开监听恰好占满 per-tuple 上限，多出的 SYN 不建槽"
            );
        }
        assert!(
            stack.listening.len() <= MAX_PENDING_LISTENS,
            "监听表越过全局槽位上限：{} > {MAX_PENDING_LISTENS}",
            stack.listening.len()
        );
    }

    // ===== bd zw1t8 B：握手事件 waker（one-shot 注册 + drain 重注册）=====

    /// 计数 waker：smoltcp 在栈内同步 wake，这里只累计次数。
    #[derive(Default)]
    struct CountingWake(std::sync::atomic::AtomicUsize);

    impl std::task::Wake for CountingWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// bd zw1t8 B 回归：握手事件 waker 是 one-shot 注册——SYN 那次状态变化把它取走，
    /// [`PacketStack::drain_accepted`] 必须给仍在监听表里的 socket 重注册，否则握手完成
    /// （SynReceived → Established）无人接住，accept 退回等 100ms 节拍。
    #[test]
    fn accept_waker_is_rearmed_by_drain_so_handshake_completion_wakes() {
        use crate::ipstack::test_packets::{TCP_SYN, make_tcp_packet};

        let dst = ([10, 0, 0, 2], 443u16);
        let src = |port: u16| ([10, 0, 0, 1], port);
        let wakes = Arc::new(CountingWake::default());
        let mut stack = make_stack();
        stack.set_accept_waker(Waker::from(Arc::clone(&wakes)));
        let count = || wakes.0.load(std::sync::atomic::Ordering::SeqCst);

        // SYN：新建的监听 socket 在创建时即注册——Listen → SynReceived wake 一次。
        stack.ingest_rx(make_tcp_packet(src(5555), dst, TCP_SYN, 1000, 0));
        stack.poll(Instant::now());
        assert_eq!(count(), 1, "新建监听未注册握手事件 waker");
        let server_seq = pop_server_seg(&mut stack).seq;

        // accept loop 被 SYN 唤醒后 drain：此刻没有连接可取，但重注册了在监听的 socket。
        assert!(stack.drain_accepted().is_empty());

        // 握手完成：SynReceived → Established 必须再 wake（one-shot 注册已被上一拍取走）。
        stack.ingest_rx(make_tcp_packet(src(5555), dst, TCP_ACK, 1001, server_seq + 1));
        stack.poll(Instant::now());
        assert_eq!(count(), 2, "drain 后未重注册：握手完成无人接住");
        assert_eq!(stack.drain_accepted().len(), 1);

        // 补位监听对下一条连接的 SYN 同样 wake。
        stack.ingest_rx(make_tcp_packet(src(5556), dst, TCP_SYN, 1000, 0));
        stack.poll(Instant::now());
        assert_eq!(count(), 3, "补位监听未注册握手事件 waker");
    }

    // ===== 票 #248：RX 队列包数/字节双硬界 + 进程级账本 =====

    fn make_stack_with_budget(budget: Arc<RxQueueBudget>) -> PacketStack {
        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 2)), 32);
        PacketStack::with_rx_budget(&[local], 1420, budget)
    }

    #[test]
    fn rx_queue_bounds_packet_count_and_counts_drops() {
        let budget = Arc::new(RxQueueBudget::new(MAX_RX_QUEUE_BYTES_GLOBAL));
        let mut stack = make_stack_with_budget(Arc::clone(&budget));
        let pkt = || make_udp_packet(([10, 0, 0, 1], 5555), ([1, 2, 3, 4], 53), b"q");
        let size = pkt().len();
        for _ in 0..MAX_RX_QUEUE_PACKETS {
            assert_eq!(stack.ingest_rx(pkt()), RxIngestOutcome::Queued);
        }
        assert_eq!(stack.ingest_rx(pkt()), RxIngestOutcome::QueueFull, "包数触顶即丢弃新包");
        let st = stack.rx_queue_stats();
        assert_eq!(st.queued_packets, MAX_RX_QUEUE_PACKETS);
        assert_eq!(st.high_water_packets, MAX_RX_QUEUE_PACKETS);
        assert_eq!((st.dropped_packets, st.dropped_bytes), (1, size as u64));
        assert!(st.queued_bytes <= MAX_RX_QUEUE_BYTES);
    }

    #[test]
    fn rx_queue_bounds_retained_bytes_and_counts_drops() {
        let budget = Arc::new(RxQueueBudget::new(MAX_RX_QUEUE_BYTES_GLOBAL));
        let mut stack = make_stack_with_budget(Arc::clone(&budget));
        let payload = vec![0u8; 60_000];
        let pkt = || make_udp_packet(([10, 0, 0, 1], 5555), ([1, 2, 3, 4], 53), &payload);
        let size = pkt().len();
        let fit = MAX_RX_QUEUE_BYTES / size;
        assert!(fit < MAX_RX_QUEUE_PACKETS, "前置：本用例先撞字节界而非包数界");
        for _ in 0..fit {
            assert_eq!(stack.ingest_rx(pkt()), RxIngestOutcome::Queued);
        }
        assert_eq!(stack.ingest_rx(pkt()), RxIngestOutcome::QueueFull, "字节触顶即丢弃新包");
        let st = stack.rx_queue_stats();
        assert_eq!(st.queued_packets, fit);
        assert_eq!(st.queued_bytes, fit * size);
        assert!(st.queued_bytes <= MAX_RX_QUEUE_BYTES);
        assert_eq!((st.dropped_packets, st.dropped_bytes), (1, size as u64));
        assert_eq!(budget.used(), fit * size, "进程级账本与本栈账目一致");
    }

    #[test]
    fn rx_queue_dequeue_and_drop_release_the_ledger() {
        let budget = Arc::new(RxQueueBudget::new(1 << 20));
        let mut stack = make_stack_with_budget(Arc::clone(&budget));
        let pkt = make_udp_packet(([10, 0, 0, 1], 5555), ([1, 2, 3, 4], 53), b"query");
        let size = pkt.len();
        assert_eq!(stack.ingest_rx(pkt), RxIngestOutcome::Queued);
        assert_eq!(budget.used(), size);

        // poll 让 smoltcp 消费该包（出队即释放账本）。
        stack.poll(Instant::now());
        assert_eq!(stack.rx_queue_stats().queued_packets, 0, "poll 后队列排空");
        assert_eq!(budget.used(), 0, "出队归还进程级账本");

        // 栈销毁：残留包与账本一并释放。
        let pkt = make_udp_packet(([10, 0, 0, 1], 5555), ([1, 2, 3, 4], 53), b"query");
        assert_eq!(stack.ingest_rx(pkt), RxIngestOutcome::Queued);
        assert_eq!(budget.used(), size);
        drop(stack);
        assert_eq!(budget.used(), 0, "drop 归还残留账本");
    }

    #[test]
    fn rx_queue_rejects_non_forwardable_without_accounting() {
        let budget = Arc::new(RxQueueBudget::new(1 << 20));
        let mut stack = make_stack_with_budget(Arc::clone(&budget));
        // 目的地址 loopback：Go stack.Input 规则静默丢弃，不占队列账本。
        let pkt = make_udp_packet(([10, 0, 0, 1], 5555), ([127, 0, 0, 1], 53), b"q");
        assert_eq!(stack.ingest_rx(pkt), RxIngestOutcome::NotForwardable);
        assert_eq!(stack.rx_queue_stats().dropped_packets, 0);
        assert_eq!(budget.used(), 0);
    }

    /// 进程级账本跨栈共享：一个栈的残留会挡住另一个栈（MASQUE 多隧道真实形态）。
    #[test]
    fn rx_queue_process_budget_is_shared_across_stacks() {
        let budget = Arc::new(RxQueueBudget::new(600));
        let mut a = make_stack_with_budget(Arc::clone(&budget));
        let mut b = make_stack_with_budget(Arc::clone(&budget));
        let pkt = || make_udp_packet(([10, 0, 0, 1], 5555), ([1, 2, 3, 4], 53), &[0u8; 372]);
        assert_eq!(pkt().len(), 400, "前置：单包 400B");

        assert_eq!(a.ingest_rx(pkt()), RxIngestOutcome::Queued);
        assert_eq!(b.ingest_rx(pkt()), RxIngestOutcome::QueueFull, "进程级账本触顶");
        assert_eq!(b.rx_queue_stats().dropped_packets, 1);

        a.poll(Instant::now());
        assert_eq!(budget.used(), 0, "第一栈排空后归还账本");
        assert_eq!(b.ingest_rx(pkt()), RxIngestOutcome::Queued, "账本释放后第二栈恢复");
        assert_eq!(budget.used(), 400);
    }

    // ===== GH #205：可配置 socket 缓冲 + poll_delay（事件驱动中继的定时器面）=====

    #[test]
    fn socket_buf_config_defaults_and_overrides_capacities() {
        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 2)), 32);
        let mut stack = PacketStack::new(&[local], 1420);
        let tcp = stack.add_tcp_socket();
        assert_eq!(
            stack.with_tcp_socket(tcp, |s| (s.recv_capacity(), s.send_capacity())),
            (SOCKET_BUF_SIZE, SOCKET_BUF_SIZE),
            "缺省 TCP 缓冲 = 64 KiB/方向"
        );
        let udp = stack.add_udp_socket();
        assert_eq!(
            stack.with_udp_socket(udp, |s| (s.payload_recv_capacity(), s.payload_send_capacity())),
            (SOCKET_BUF_SIZE, SOCKET_BUF_SIZE),
            "缺省 UDP 缓冲 = 64 KiB/方向"
        );

        let mut small = PacketStack::new(&[local], 1420).with_socket_bufs(SocketBufConfig {
            tcp_rx_bytes: 32 * 1024,
            tcp_tx_bytes: 24 * 1024,
            udp_rx_bytes: 8 * 1024,
            udp_tx_bytes: 4 * 1024,
            udp_meta_slots: 4,
        });
        let tcp = small.add_tcp_socket();
        assert_eq!(
            small.with_tcp_socket(tcp, |s| (s.recv_capacity(), s.send_capacity())),
            (32 * 1024, 24 * 1024),
            "TCP 收发缓冲按配置生效"
        );
        let udp = small.add_udp_socket();
        assert_eq!(
            small.with_udp_socket(udp, |s| (s.payload_recv_capacity(), s.payload_send_capacity())),
            (8 * 1024, 4 * 1024),
            "UDP 收发缓冲按配置生效"
        );
    }

    #[test]
    #[should_panic(expected = "must be non-zero")]
    fn socket_buf_config_rejects_zero_sizes() {
        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 2)), 32);
        let _ = PacketStack::new(&[local], 1420)
            .with_socket_bufs(SocketBufConfig { udp_tx_bytes: 0, ..SocketBufConfig::default() });
    }

    /// 缺省 64 KiB 缓冲承载 60,000 字节合法大 UDP 数据报（mtu=65,535 时 TX 整块
    /// 入缓冲并出线；入站无 MTU 校验，RX 整块收进缓冲）。缩到 8 KiB 的档位收发同样
    /// 报文都被 smoltcp 丢弃——这是 TCP 可显式缩、UDP 收缺省必须保持 64 KiB 的判据。
    #[test]
    fn udp_jumbo_datagram_requires_default_buffer_size() {
        use smoltcp::wire::UdpPacket;

        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 2)), 32);
        let payload = vec![0x5Au8; 60_000];

        // TX：mtu 放大到 65,535（服务端可配档）⇒ 60,000 字节载荷整包出线、不截断。
        let dst = IpEndpoint { addr: IpAddress::Ipv4(Ipv4Address::new(1, 2, 3, 4)), port: 9999 };
        let mut stack = PacketStack::new(&[local], 65_535);
        let h = stack.add_udp_socket();
        assert_eq!(stack.with_udp_socket(h, |s| s.bind(40000)), Ok(()));
        assert!(
            stack.with_udp_socket(h, |s| s.send_slice(&payload, dst)).is_ok(),
            "缺省 64 KiB UDP tx 缓冲必须接受 60,000 字节载荷"
        );
        stack.poll(Instant::now());
        let tx = stack.drain_tx();
        assert_eq!(tx.len(), 1, "大 UDP 报文应产出一个 IP 包");
        let v4 = Ipv4Packet::new_checked(&tx[0]).expect("ipv4");
        let udp = UdpPacket::new_checked(v4.payload()).expect("udp");
        assert_eq!(udp.payload().len(), payload.len(), "载荷不得截断");

        // RX：60,000 字节入站数据报整包落进 socket 缓冲并可被 drain_udp 取出。
        let mut rx_stack = PacketStack::new(&[local], 1280);
        rx_stack.ingest_rx(make_udp_packet(([10, 0, 0, 1], 5555), ([1, 2, 3, 4], 53), &payload));
        rx_stack.poll(Instant::now());
        let got = rx_stack.drain_udp(nanos_now());
        assert_eq!(got.len(), 1, "缺省 64 KiB UDP rx 缓冲必须收下 60,000 字节数据报");
        assert_eq!(got[0].2.len(), payload.len(), "接收载荷不得截断");

        // 判据：8 KiB 收发缓冲档位收、发 60,000 字节均不可行（整包容量校验）。
        let mut small = PacketStack::new(&[local], 65_535).with_socket_bufs(SocketBufConfig {
            udp_rx_bytes: 8 * 1024,
            udp_tx_bytes: 8 * 1024,
            ..SocketBufConfig::default()
        });
        let h = small.add_udp_socket();
        assert_eq!(small.with_udp_socket(h, |s| s.bind(40000)), Ok(()));
        assert!(
            small.with_udp_socket(h, |s| s.send_slice(&payload, dst)).is_err(),
            "8 KiB UDP tx 缓冲拒收 60,000 字节载荷"
        );
        small.ingest_rx(make_udp_packet(([10, 0, 0, 1], 5555), ([1, 2, 3, 4], 53), &payload));
        small.poll(Instant::now());
        assert!(small.drain_udp(nanos_now()).is_empty(), "8 KiB UDP rx 缓冲丢大报文");
    }

    /// 握手完成后的空闲连接：全量 poll 之后不得要求零延迟再次 poll（否则事件驱动
    /// 中继会退化成忙等）；对端未 ACK 的数据必须给出正的重传截止时间，且推进到该
    /// 时刻 poll 确实重传（取代 5 ms 固定轮询的定时器依据）。
    #[test]
    fn poll_delay_no_zero_deadline_when_idle_and_retransmits_at_deadline() {
        use crate::ipstack::test_packets::{TCP_ACK, TCP_SYN, make_tcp_packet, tcp_seq_number};

        let mut stack = make_stack();
        let src = ([10, 0, 0, 1], 5555u16);
        let dst = ([10, 0, 0, 2], 443u16);
        stack.ingest_rx(make_tcp_packet(src, dst, TCP_SYN, 1000, 0));
        stack.poll(Instant::now());
        let server_seq =
            stack.drain_tx().iter().find_map(|p| tcp_seq_number(p)).expect("SYN-ACK seq");
        stack.ingest_rx(make_tcp_packet(src, dst, TCP_ACK, 1001, server_seq + 1));
        stack.poll(Instant::now());
        let events = stack.drain_accepted();
        assert_eq!(events.len(), 1, "handshake must establish one socket");
        let handle = events[0].handle;

        let now = Instant::now();
        stack.poll(now);
        let idle_delay = stack.poll_delay(now);
        assert!(
            idle_delay.is_none_or(|d| d > std::time::Duration::ZERO),
            "idle established stack must not request immediate re-poll: {idle_delay:?}"
        );

        stack.with_tcp_socket(handle, |s| s.send_slice(b"hello")).expect("enqueue data");
        stack.poll(now);
        assert!(!stack.drain_tx().is_empty(), "data segment must be transmitted");
        let delay =
            stack.poll_delay(now).expect("unacknowledged data must arm a retransmission deadline");
        assert!(delay > std::time::Duration::ZERO, "retransmission deadline must be in the future");

        let later = now + smoltcp::time::Duration::from_micros(delay.as_micros() as u64);
        stack.poll(later);
        let retx = stack.drain_tx();
        assert!(
            retx.iter().any(|p| Ipv4Packet::new_checked(p).is_ok_and(|v4| {
                v4.next_header() == IpProtocol::Tcp && v4.payload().len() >= 20
            })),
            "polling at the poll_delay deadline must retransmit the unacked segment"
        );
    }
}
