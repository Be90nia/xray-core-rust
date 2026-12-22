//! TUN 用户态网络栈——基于 smoltcp 处理 TUN 设备的原始 IP 包。
//!
//! 对应 Go `proxy/tun/stack.go` 的 gVisor netstack。Rust 用 [`smoltcp`] 等价：
//!
//! - [`TunNetStack`] 持有 smoltcp [`Interface`] + 虚拟 [`VirtualDevice`]（rx/tx FIFO）
//! - [`VirtualDevice`] 实现 smoltcp `phy::Device` trait，rx 端 = TUN 设备读出的 IP 包， tx 端 =
//!   smoltcp 欲发送的 IP 包（直接写回 TUN 设备）
//! - 通过 [`TunNetStack::ingest_rx`] 投递 TUN 读出的 IP 包
//! - 通过 [`TunNetStack::drain_tx`] 取出 smoltcp 要发的 IP 包
//! - 通过 [`TunNetStack::poll`] 驱动 smoltcp 协议栈（处理 TCP/UDP socket 状态）
//!
//! ## 线程模型
//!
//! 单线程驱动：inbound handler task 在持锁期间依次执行 ingest_rx → poll → drain_tx。
//! smoltcp Interface 不是 Sync，必须由 driver task 单点驱动。

use std::{
    collections::{HashMap, VecDeque},
    fmt,
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
};

use smoltcp::{
    iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet},
    phy::{self, DeviceCapabilities, Medium},
    socket::{icmp, tcp, udp},
    time::Instant,
    wire::{
        HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpProtocol, Ipv4Address, Ipv4Packet,
        Ipv4Repr, Ipv6Address, Ipv6Packet, Ipv6Repr, UdpPacket, UdpRepr,
    },
};
use tokio::sync::{Notify, OwnedSemaphorePermit};
use xray_transport::handshake_gate::ConnectionGate;

/// smoltcp 协议栈 poll 一次处理的最大 RX 包数。
const POLL_RX_BUDGET: usize = 64;

/// TCP/UDP socket 缓冲大小。
const SOCKET_BUF_SIZE: usize = 64 * 1024;

/// 惰性 TCP listen 缓存硬顶（bd 2e47r）。
///
/// 修复前无任何上限：TUN 面上任意未认证 SYN 都能让 [`TunNetStack::tcp_listens`]
/// 与 socket 集合单调增长（每槽 64K×2 = 128KiB）直至 OOM。512 与 wireguard netstack
/// 对齐，最坏常驻 ~64MiB；触顶即拒并记账（fail-visible）。
const MAX_TCP_LISTENS: usize = 512;

/// 未完成握手的 listen 条目老化阈值：建立后超过该时长仍非 Established 即视为
/// 扫描/半开堆积，由 [`TunNetStack::sweep_tcp_listens`] 回收（与 UDP 会话空闲同档）。
const TCP_LISTEN_IDLE_NANOS: i64 = 60 * 1_000_000_000;

/// 触顶被拒的 SYN 累计数（fail-visible 记账，`MAX_TCP_LISTENS` 命中即递增）。
static TCP_LISTEN_REJECTED_TOTAL: AtomicU64 = AtomicU64::new(0);

/// 单栈已建立（Established）TCP 连接上限（票 #178）。
///
/// `MAX_TCP_LISTENS` 只约束**未握手**的监听槽位：连接一旦 Established 就被
/// `TunNetStack::check_tcp_accepts` 移出 `tcp_listens` 交给 relay，socket 却留在
/// `SocketSet` 直到 relay 结束——旧实现在此无上限，客户端建连快于关连即可无界
/// 增长。每只已建立 socket 固定 2×`SOCKET_BUF_SIZE`（128 KiB），外加两条
/// 64 KiB duplex（`inbound::DUPLEX_BUF`）⇒ 512 × ~256 KiB ≈ 128 MiB 上界。
///
/// 与 wireguard netstack 的 `MAX_ESTABLISHED_TCP` 同值（#247），但**独立记账**
/// （每栈一份；#178 与 #247 不互为重复票）。
///
/// # ponytail: 512 为保守缺省（与 `MAX_TCP_LISTENS` 同档）；出现单栈高并发长连接
/// 场景再按实测上调。上限是构造期定死的闸容量，不做运行时调参。
pub const MAX_ESTABLISHED_TCP: usize = 512;

/// 单条已建立连接的最坏字节占用（票 #178）：socket 收发各 `SOCKET_BUF_SIZE`
/// （64 KiB）+ relay 双向 duplex 各 `inbound::DUPLEX_BUF`（64 KiB）= 256 KiB。
/// 账本单一事实源：`xray-core::memory_budget` 硬账直引
/// `MAX_ESTABLISHED_TCP × ESTABLISHED_CONN_BOOKED_BYTES`（每 TUN inbound 一份）。
pub const ESTABLISHED_CONN_BOOKED_BYTES: usize =
    2 * SOCKET_BUF_SIZE + 2 * crate::inbound::DUPLEX_BUF;

/// UDP socket metadata 槽位数。
const UDP_META_SLOTS: usize = 32;

/// ICMP socket metadata 槽位数。
///
/// 取 `POLL_RX_BUDGET`：一次 poll 最多把这么多 echo request 交给 ICMP socket，
/// 槽位更少时 smoltcp 在入队阶段静默丢弃多出的请求（票 152 的 16 槽丢包）；
/// 回复侧 TX 槽同量，配合 `process_icmp_echo` 的「满即 poll 排空」背压。
const ICMP_META_SLOTS: usize = POLL_RX_BUDGET;

/// ICMP TX 满/单包超限被丢弃的回复数（fail-visible 记账）。
static ICMP_TX_DROPPED_TOTAL: AtomicU64 = AtomicU64::new(0);

/// 超过按 MTU 定的收缓冲、被 smoltcp 截断的 echo request 数（票 181）。
static ICMP_TRUNCATED_TOTAL: AtomicU64 = AtomicU64::new(0);

/// IP 分片 identification 生成器（IPv4 16 位取低半、IPv6 32 位全用）。
static IP_FRAG_IDENT: AtomicU32 = AtomicU32::new(1);

/// ICMP 错误传播计数器（GH #150；未知/过期流错误按计数忽略，不刷日志）。
static ICMP_PMTU_APPLIED_TOTAL: AtomicU64 = AtomicU64::new(0);
static ICMP_UNREACHABLE_APPLIED_TOTAL: AtomicU64 = AtomicU64::new(0);
static ICMP_ERROR_IGNORED_TOTAL: AtomicU64 = AtomicU64::new(0);

/// RFC 791/8200 最小 MTU 与 Go `tcpSmallest`（48）下限（GH #150）。
const IPV4_SMALLEST_MTU: usize = 576;
const IPV6_SMALLEST_MTU: usize = 1280;
const TCP_SMALLEST_MSS: usize = 48;
const TCP_HEADER_LEN: usize = 20;

/// ICMP 收/发缓冲容量：按 MTU 定，留 64 字节给最坏 IP 头（60）+ ICMP 头（8）。
///
/// 修复前固定 16 KiB（票 181）：MTU > 16 KiB 时满载荷 echo 被 `recv_slice` 判
/// `Truncated` 丢弃。
fn icmp_buf_size(mtu: usize) -> usize {
    mtu.saturating_add(64)
}

/// 惰性 TCP listen 缓存条目（票 2e47r）：socket 句柄 + 建立时刻（老化判据）。
struct TcpListen {
    handle: SocketHandle,
    /// 建听时刻（wall-clock 纳秒），供 [`TunNetStack::sweep_tcp_listens`] 老化。
    created_nanos: i64,
}

/// TUN 用的 smoltcp 网络栈。
///
/// 内部持有 Interface（不可跨线程共享）+ VirtualDevice（FIFO）+ SocketSet。
/// 由 inbound handler task 单点驱动。
pub struct TunNetStack {
    iface: Interface,
    device: VirtualDevice,
    sockets: SocketSet<'static>,
    /// ICMP socket handle（用于自动回复 echo request）。
    icmp_handle: SocketHandle,
    /// echo request 读取缓冲（按 MTU 定容，见 [`icmp_buf_size`]）。
    icmp_buf: Vec<u8>,
    /// 惰性 TCP listen socket 缓存（票 ipb5）：key = SYN 的 dst (addr, port)。
    ///
    /// smoltcp 无通配端口监听（`listen(0)==Err(Unaddressable)`），须按实际包 dst
    /// 逐个注册。accept 后条目即摘除（socket 已转为连接 socket），下个 SYN 重建。
    /// 容量受 `MAX_TCP_LISTENS` 约束、空闲条目由 [`Self::sweep_tcp_listens`] 回收
    /// （票 2e47r：修复前无上限也无老化，任意未认证 SYN 即可无界增长到 OOM）。
    tcp_listens: HashMap<IpEndpoint, TcpListen>,
    /// 设备 MTU（GH #150 ICMP PMTU 上界与默认 MSS 推导）。
    mtu: usize,
    /// 活跃 TCP 流索引（GH #150）：(local, remote) → socket handle。
    tcp_flows: HashMap<(IpEndpoint, IpEndpoint), SocketHandle>,
    /// 反向索引（remove_socket / 清理用）：handle → (local, remote)。
    tcp_flow_keys: HashMap<SocketHandle, (IpEndpoint, IpEndpoint)>,
    /// 每流 PMTU 推导的 MSS 上限（GH #150；仅记录已收缩的流）。
    tcp_mss_caps: HashMap<SocketHandle, usize>,
    /// 已交付 accept（relay 持有）的 TCP socket（GH #136 清理面）：relay 被 abort
    /// 时不经过 `finish()`，driver 退出/close 需按此集合清掉残留 socket。
    accepted_tcp: std::collections::HashSet<SocketHandle>,
    /// 已建立 TCP 连接准入闸（票 #178）：直接用全仓已建立连接准入的统一件
    /// [`ConnectionGate`]（GH #224，quic/hysteria/tuic/websocket 等同款），permit
    /// 随 relay 生命周期 Drop 归还。
    admission: Arc<ConnectionGate>,
}

impl TunNetStack {
    /// 构造网栈。
    ///
    /// # 参数
    ///
    /// - `local_addrs`：interface 地址（如 `["10.0.0.1/24"]`）
    /// - `mtu`：MTU；与 TunDevice 配置一致
    #[must_use]
    pub fn new(local_addrs: &[IpCidr], mtu: usize) -> Self {
        Self::with_established_limit(local_addrs, mtu, MAX_ESTABLISHED_TCP)
    }

    /// 构造网栈并指定已建立 TCP 连接准入上限（测试面：闸容量构造期定死，小上限
    /// 才能确定性触顶；生产走 [`Self::new`] 的 [`MAX_ESTABLISHED_TCP`]）。
    #[must_use]
    pub(crate) fn with_established_limit(
        local_addrs: &[IpCidr],
        mtu: usize,
        established_limit: usize,
    ) -> Self {
        let mut device = VirtualDevice::new(mtu);
        // IP medium：无 ethernet header，直接 IP 包
        let config = IfaceConfig::new(HardwareAddress::Ip);
        let mut iface = Interface::new(config, &mut device, Instant::now());
        iface.update_ip_addrs(|addrs| {
            for addr in local_addrs {
                let _ = addrs.push(*addr);
            }
        });

        // 默认路由 + AnyIP（票 ipb5）：TUN 截获的包 dst 是真实目标地址（公网 IP），
        // 不是本机接口地址。smoltcp `process_ipv4/ipv6` 在 `any_ip=false` 时直接丢弃
        // 此类包；`any_ip=true` 时仅当 `routes.lookup(dst)` 返回**本机地址**才放行——
        // 因此默认路由的 gateway 必须指向本机地址（对应 Go gVisor netstack 的
        // NIC 全收行为），出站方向 smoltcp 据此找到下一跳（TUN medium 无 ARP）。
        let v4_local = local_addrs.iter().find_map(|c| match c {
            IpCidr::Ipv4(c) => Some(c.address()),
            _ => None,
        });
        let v6_local = local_addrs.iter().find_map(|c| match c {
            IpCidr::Ipv6(c) => Some(c.address()),
            _ => None,
        });
        iface.routes_mut().update(|routes| {
            if let Some(v4) = v4_local {
                let _ = routes.push(smoltcp::iface::Route::new_ipv4_gateway(v4));
            }
            if let Some(v6) = v6_local {
                let _ = routes.push(smoltcp::iface::Route::new_ipv6_gateway(v6));
            }
        });
        iface.set_any_ip(true);

        let mut stack = Self {
            iface,
            device,
            // ponytail: SocketSet 用 Vec 作 backing storage，'static bound 由 alloc 满足
            sockets: SocketSet::new(Vec::new()),
            icmp_handle: SocketHandle::default(),
            icmp_buf: vec![0; icmp_buf_size(mtu)],
            tcp_listens: HashMap::new(),
            mtu,
            tcp_flows: HashMap::new(),
            tcp_flow_keys: HashMap::new(),
            tcp_mss_caps: HashMap::new(),
            accepted_tcp: std::collections::HashSet::new(),
            admission: ConnectionGate::new(established_limit),
        };

        // 自动创建 ICMP socket 并绑定到 ident 0——smoltcp 收到 ICMP echo request 时
        // 通过 ICMP socket 传递到上层（对应 Go stackGVisor 的 handleICMPEchoPacket）。
        // smoltcp 与 gVisor 不同：gVisor 在 netstack 层自动回复 echo request，
        // smoltcp 只通过 ICMP socket 传递，需在 driver loop 中手动构建 echo reply。
        // 详见 inbound::handle_icmp_echo_reply。
        let icmp_handle = stack.add_icmp_socket(mtu);
        stack.icmp_handle = icmp_handle;

        stack
    }

    /// 投递一个 IP 包到 RX FIFO。handler 从 TUN 设备 recv 后调用。
    pub fn ingest_rx(&mut self, pkt: Vec<u8>) {
        self.device.rx_queue.push_back(pkt);
    }

    /// 取出所有 smoltcp 要发送的 IP 包（待写回 TUN 设备）。
    #[must_use]
    pub fn drain_tx(&mut self) -> Vec<Vec<u8>> {
        self.device.tx_queue.drain(..).collect()
    }

    /// TX 入队唤醒句柄（fc9sa）：driver loop 等它而非只靠 100ms 定时器。
    #[must_use]
    pub fn tx_wake(&self) -> Arc<Notify> {
        Arc::clone(&self.device.tx_wake)
    }

    /// 驱动 smoltcp 协议栈。handler loop 每次 recv 后 / 每 100ms 调一次。
    pub fn poll(&mut self, now: Instant) {
        // 多次 poll 直到无变化（处理多包交互）
        for _ in 0..POLL_RX_BUDGET {
            let result = self.iface.poll(now, &mut self.device, &mut self.sockets);
            if result == smoltcp::iface::PollResult::None {
                break;
            }
        }
    }

    /// 处理 ICMP echo request 并自动回复 echo reply。
    ///
    /// smoltcp 与 gVisor 不同：gVisor netstack 层自动回复 echo request，
    /// smoltcp 只通过 ICMP socket 传递 echo request 到上层。
    /// 此方法在 poll() 后调用，读取所有待处理的 echo request 并构建 echo reply。
    ///
    /// 票 152：TX 槽/缓冲满时先 poll 把已排队的回复写进 tx_queue 再重试，不再
    /// `let _ = send_slice(...)` 静默丢包；单条仍放不下才丢并计数。
    pub fn process_icmp_echo(&mut self) {
        loop {
            // 背压：TX 槽满 → 驱动协议栈排空已排队的回复；仍满说明这一条连
            // 单个包都放不下（或槽数与请求量失衡），丢并记账，不静默。
            if !self.sockets.get::<icmp::Socket<'static>>(self.icmp_handle).can_send() {
                self.iface.poll(Instant::now(), &mut self.device, &mut self.sockets);
                if !self.sockets.get::<icmp::Socket<'static>>(self.icmp_handle).can_send() {
                    ICMP_TX_DROPPED_TOTAL.fetch_add(1, Ordering::Relaxed);
                    crate::TUN_LOG.debug("icmp: tx buffer full, echo reply dropped");
                    return;
                }
            }
            let (n, remote) = {
                let socket = self.sockets.get_mut::<icmp::Socket<'static>>(self.icmp_handle);
                match socket.recv_slice(&mut self.icmp_buf) {
                    Ok(result) => result,
                    Err(icmp::RecvError::Truncated) => {
                        // 单条 request 超出按 MTU 定的收缓冲（票 181：旧实现与
                        // 「队列空」同分支 break，整批剩余请求一起丢）。
                        ICMP_TRUNCATED_TOTAL.fetch_add(1, Ordering::Relaxed);
                        crate::TUN_LOG.debug("icmp: echo request larger than rx buffer, dropped");
                        continue;
                    },
                    Err(icmp::RecvError::Exhausted) => break,
                }
            };
            let pkt = &self.icmp_buf[..n];
            if pkt.len() < 8 {
                continue;
            }
            // ICMP type 8 = Echo Request → 回复 type 0 = Echo Reply
            if pkt[0] != 8 {
                continue;
            }
            // GH #148：源侧入站过滤（回环/4-in-6/组播源不回 reply）。dst 侧已由
            // driver loop 在 smoltcp 之前挡下；ICMP socket 只给出对端，故以对端
            // 代入 dst 位置再判一次源侧规则。
            if ingress_addr_reject_reason(remote, remote).is_some() {
                continue;
            }
            let mut reply = pkt.to_vec();
            reply[0] = 0; // Echo Reply
            reply[2] = 0;
            reply[3] = 0;
            let cksum = icmp_checksum(&reply);
            reply[2..4].copy_from_slice(&cksum.to_be_bytes());
            let mut sent = self
                .sockets
                .get_mut::<icmp::Socket<'static>>(self.icmp_handle)
                .send_slice(&reply, remote);
            if sent.is_err() {
                // payload 环满（can_send 只看 metadata）：排空后重试一次
                self.iface.poll(Instant::now(), &mut self.device, &mut self.sockets);
                sent = self
                    .sockets
                    .get_mut::<icmp::Socket<'static>>(self.icmp_handle)
                    .send_slice(&reply, remote);
            }
            if sent.is_err() {
                ICMP_TX_DROPPED_TOTAL.fetch_add(1, Ordering::Relaxed);
                crate::TUN_LOG.debug("icmp: echo reply enqueue failed, dropped");
            }
        }
        // poll 一次让 smoltcp 把发送队列的包写进 tx_queue
        self.iface.poll(Instant::now(), &mut self.device, &mut self.sockets);
    }

    /// 创建一个 TCP socket 加入 socket set，返回 handle。
    ///
    /// 后续 dispatcher 桥接时调用。socket 初始为 closed，需要 [`Self::tcp_connect`]。
    #[must_use]
    pub fn add_tcp_socket(&mut self) -> SocketHandle {
        let recv_buf = tcp::SocketBuffer::new(vec![0; SOCKET_BUF_SIZE]);
        let send_buf = tcp::SocketBuffer::new(vec![0; SOCKET_BUF_SIZE]);
        let socket = tcp::Socket::new(recv_buf, send_buf);
        self.sockets.add(socket)
    }

    /// 创建一个 ICMP socket 加入 socket set，返回 handle。
    ///
    /// 用于自动回复 ICMP echo request（对应 Go stackGVisor.handleICMPEchoPacket）。
    /// smoltcp 的 ICMP socket 绑定到 `Endpoint::Ident(0)` 后，协议栈收到 echo request
    /// 时会自动生成 echo reply 并放入 TX 队列。
    ///
    /// 收发缓冲按 `mtu` 定容（票 181：修复前固定 16 KiB，MTU > 16 KiB 时满载荷
    /// echo 被截断丢弃）。
    #[must_use]
    pub fn add_icmp_socket(&mut self, mtu: usize) -> SocketHandle {
        let buf_size = icmp_buf_size(mtu);
        let rx_buf = icmp::PacketBuffer::new(
            vec![icmp::PacketMetadata::EMPTY; ICMP_META_SLOTS],
            vec![0; buf_size],
        );
        let tx_buf = icmp::PacketBuffer::new(
            vec![icmp::PacketMetadata::EMPTY; ICMP_META_SLOTS],
            vec![0; buf_size],
        );
        let socket = icmp::Socket::new(rx_buf, tx_buf);
        let handle = self.sockets.add(socket);
        // 绑定到 ident 0——接收所有 echo request（ident 过滤为 0 表示通配）
        let _ = self.icmp_bind(handle);
        handle
    }

    /// 绑定 ICMP socket。
    ///
    /// 返回 `Err` 表示 smoltcp 拒绝（socket 已绑定 / 状态非法）。
    pub fn icmp_bind(&mut self, handle: SocketHandle) -> Result<(), icmp::BindError> {
        let socket = self.sockets.get_mut::<icmp::Socket<'static>>(handle);
        socket.bind(icmp::Endpoint::Ident(0))
    }

    /// 创建一个 UDP socket 加入 socket set，返回 handle。
    #[must_use]
    pub fn add_udp_socket(&mut self) -> SocketHandle {
        let rx_buf = udp::PacketBuffer::new(
            vec![udp::PacketMetadata::EMPTY; UDP_META_SLOTS],
            vec![0; SOCKET_BUF_SIZE],
        );
        let tx_buf = udp::PacketBuffer::new(
            vec![udp::PacketMetadata::EMPTY; UDP_META_SLOTS],
            vec![0; SOCKET_BUF_SIZE],
        );
        let socket = udp::Socket::new(rx_buf, tx_buf);
        self.sockets.add(socket)
    }

    /// 移除 socket。
    pub fn remove_socket(&mut self, handle: SocketHandle) {
        self.accepted_tcp.remove(&handle);
        if let Some(key) = self.tcp_flow_keys.remove(&handle) {
            self.tcp_flows.remove(&key);
        }
        self.tcp_mss_caps.remove(&handle);
        self.sockets.remove(handle);
    }

    /// 清掉全部 TCP socket（已 accept 连接 + 未完成 listen；GH #136 driver 退出 /
    /// close 收口）：abort 各连接并 poll 一次（尽力送出 RST），随后从 SocketSet
    /// 摘除并清空 `tcp_listens`——relay 被 scope abort 时不经过 `finish()`，
    /// 不清会留下收发缓冲（每连接 128KiB）直到下次 start 重建网栈。
    pub fn abort_all_tcp(&mut self) {
        self.tcp_flows.clear();
        self.tcp_flow_keys.clear();
        self.tcp_mss_caps.clear();
        let mut handles: Vec<SocketHandle> = self.accepted_tcp.drain().collect();
        handles.extend(self.tcp_listens.drain().map(|(_, e)| e.handle));
        if handles.is_empty() {
            return;
        }
        for &handle in &handles {
            self.sockets.get_mut::<tcp::Socket<'static>>(handle).abort();
        }
        self.poll(Instant::now());
        for handle in handles {
            self.sockets.remove(handle);
        }
        // 发往设备已关闭/停机的 RST 不保留在队列里。
        let _ = self.drain_tx();
    }

    /// 当前流被 ICMP PMTU 收缩后的 MSS 上限（GH #150；无收缩返回 `None`）。
    ///
    /// relay 据此把进入 smoltcp 发送缓冲的在途字节限制在单段内（smoltcp 0.13
    /// 未暴露 per-socket MSS setter），保证后续段不超过 PMTU 推导的 MSS。
    #[must_use]
    pub fn tcp_flow_mss(&self, handle: SocketHandle) -> Option<usize> {
        self.tcp_mss_caps.get(&handle).copied()
    }

    /// 处理一个入站 ICMP 错误包（GH #150）：IPv4 Fragmentation Needed /
    /// Destination Unreachable、IPv6 Packet Too Big / Destination Unreachable。
    ///
    /// 返回 `true` = 该包是已识别的 ICMP 错误（无论是否命中流，调用方都不应再
    /// 交 smoltcp）；`false` = 非错误 ICMP 或非 ICMP，沿用既有路径。
    ///
    /// 命中的活跃流：PMTU 收缩该流 MSS 上限（协议最小 MTU/48 MSS 夹逼，只降不升）；
    /// Unreachable 直接 `abort` 该 socket（唤醒 relay 走收尾）。未命中/畸形引用/
    /// 过期流计入 `ICMP_ERROR_IGNORED_TOTAL` 后忽略。
    pub fn apply_icmp_error(&mut self, pkt: &[u8]) -> bool {
        let Some((kind, local, remote)) = parse_icmp_flow_error(pkt) else {
            return false;
        };
        let Some(&handle) = self.tcp_flows.get(&(local, remote)) else {
            ICMP_ERROR_IGNORED_TOTAL.fetch_add(1, Ordering::Relaxed);
            return true;
        };
        let state = self.sockets.get::<tcp::Socket<'static>>(handle).state();
        if matches!(state, tcp::State::Closed | tcp::State::TimeWait) {
            ICMP_ERROR_IGNORED_TOTAL.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        match kind {
            IcmpFlowErrorKind::Pmtu { mtu } => {
                let Some(mss) = self.mss_cap_for(local.addr, mtu) else {
                    ICMP_ERROR_IGNORED_TOTAL.fetch_add(1, Ordering::Relaxed);
                    return true;
                };
                let default_mss = self.default_mss(local.addr);
                let current = self.tcp_mss_caps.get(&handle).copied().unwrap_or(default_mss);
                if mss < current {
                    self.tcp_mss_caps.insert(handle, mss);
                    ICMP_PMTU_APPLIED_TOTAL.fetch_add(1, Ordering::Relaxed);
                    crate::TUN_LOG.debug(format!(
                        "icmp: pmtu shrink handle={handle:?} mss={mss} (default {default_mss})"
                    ));
                } else {
                    ICMP_ERROR_IGNORED_TOTAL.fetch_add(1, Ordering::Relaxed);
                }
            },
            IcmpFlowErrorKind::Unreachable => {
                self.sockets.get_mut::<tcp::Socket<'static>>(handle).abort();
                self.poll(Instant::now());
                ICMP_UNREACHABLE_APPLIED_TOTAL.fetch_add(1, Ordering::Relaxed);
                crate::TUN_LOG
                    .debug(format!("icmp: flow unreachable, socket aborted handle={handle:?}"));
            },
        }
        true
    }

    fn default_mss(&self, addr: IpAddress) -> usize {
        let ip_hdr: usize = match addr {
            IpAddress::Ipv4(_) => 20,
            IpAddress::Ipv6(_) => 40,
        };
        self.mtu.saturating_sub(ip_hdr + TCP_HEADER_LEN).max(TCP_SMALLEST_MSS)
    }

    fn mss_cap_for(&self, addr: IpAddress, advertised_mtu: usize) -> Option<usize> {
        let ip_hdr: usize = match addr {
            IpAddress::Ipv4(_) => 20,
            IpAddress::Ipv6(_) => 40,
        };
        let smallest = match addr {
            IpAddress::Ipv4(_) => IPV4_SMALLEST_MTU,
            IpAddress::Ipv6(_) => IPV6_SMALLEST_MTU,
        };
        let pmtu = advertised_mtu.max(smallest);
        let overhead = ip_hdr.checked_add(TCP_HEADER_LEN)?;
        let mss = pmtu.saturating_sub(overhead);
        (mss >= TCP_SMALLEST_MSS).then_some(mss)
    }

    /// 当前 SocketSet 内的 socket 条目数（诊断/测试观测口）。
    ///
    /// **非热路径指标**：遍历全部 socket（O(n)），只用于测试断言与一次性诊断，
    /// 禁当运行时可观测指标使用。`remove_socket` 是释放 socket 收发缓冲的唯一口。
    #[doc(hidden)]
    #[must_use]
    pub fn socket_count(&self) -> usize {
        self.sockets.iter().count()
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
    /// 返回 `Err` 表示 smoltcp 拒绝（如地址族不匹配）。
    pub fn tcp_connect(
        &mut self,
        handle: SocketHandle,
        remote: IpAddress,
        port: u16,
    ) -> Result<(), tcp::ConnectError> {
        let socket = self.sockets.get_mut::<tcp::Socket<'static>>(handle);
        // local_endpoint 用 0.0.0.0:0（让 smoltcp 自动选 src 地址）
        socket.connect(self.iface.context(), (remote, port), 0)
    }

    /// TCP 惰性监听（票 ipb5）。对应 Go `tcp.NewForwarder(stack, 0, 65535)` 的
    /// 通配端口语义——smoltcp 无此能力（`listen(0)==Err(Unaddressable)`），
    /// 改为在 IP 层解析 SYN 的 dst 后按具体 (addr, port) 注册。
    ///
    /// 缓存命中且 socket 仍处 Listen / SYN-RECEIVED → 复用；未命中/已失效 →
    /// 新建 listen socket
    /// 并入缓存。accept（[`Self::check_tcp_accepts`]）后条目摘除，同 dst 的新
    /// SYN 自动重建。
    ///
    /// 容量硬顶 `MAX_TCP_LISTENS`：触顶即拒（`Err` + 计数 + error 日志，绝不静默
    /// 丢），空闲条目由 [`Self::sweep_tcp_listens`] 老化回收（票 2e47r）。
    ///
    /// # 错误
    ///
    /// - `TunError::TcpListenFailed`：port=0（smoltcp 拒绝）、socket 状态非法， 或监听表已达
    ///   `MAX_TCP_LISTENS`
    pub fn ensure_tcp_listen(&mut self, dst: IpEndpoint) -> Result<(), crate::error::TunError> {
        if let Some(entry) = self.tcp_listens.get(&dst) {
            let handle = entry.handle;
            let state = self.sockets.get_mut::<tcp::Socket<'static>>(handle).state();
            // GH #133：半开（SYN-RECEIVED）继续用同一 socket——重建会打断半握手；
            // 重传的 SYN 由 smoltcp 忽略（SynReceived 无对应状态迁移），SYN-ACK 由
            // 重传定时器补发。`created_nanos` 不刷新，老化仍从首个 SYN 起算。
            if matches!(state, tcp::State::Listen | tcp::State::SynReceived) {
                return Ok(());
            }
            // 占用（已 accept）或已失效：摘除后重建。socket 必须一并摘除——否则
            // 每重建一次就永久泄漏一份收发缓冲（bd ndn15；对照 `sweep_tcp_listens`）。
            self.tcp_listens.remove(&dst);
            self.sockets.remove(handle);
        }
        if self.tcp_listens.len() >= MAX_TCP_LISTENS {
            TCP_LISTEN_REJECTED_TOTAL.fetch_add(1, Ordering::Relaxed);
            return Err(crate::error::TunError::TcpListenFailed(format!(
                "lazy tcp listen cache full ({MAX_TCP_LISTENS}), rejecting SYN dst={dst:?}"
            )));
        }
        let handle = self.add_tcp_socket();
        let listen = self.sockets.get_mut::<tcp::Socket<'static>>(handle).listen(dst);
        if let Err(e) = listen {
            // GH #135：listen 失败必须摘掉刚分配的 socket——失败条目不在
            // `tcp_listens` 表里，容量闸与 sweep 都看不见，逐包泄漏收发缓冲。
            self.sockets.remove(handle);
            return Err(crate::error::TunError::TcpListenFailed(format!("{e:?}")));
        }
        self.tcp_listens
            .insert(dst, TcpListen { handle, created_nanos: crate::inbound::now_nanos() });
        Ok(())
    }

    /// 淘汰建立后超过 `TCP_LISTEN_IDLE_NANOS` 仍未完成握手的 listen 条目
    /// （票 2e47r 的老化回收；与 `sweep_udp_sessions` 同档阈值）。
    ///
    /// Established 条目不动——它已交付或即将交付 accept 收集，回收会丢真实连接。
    /// 条目摘除时 socket 一并从 SocketSet 移除（否则 socket 泄漏，缓冲照占）。
    /// 返回淘汰数。
    pub fn sweep_tcp_listens(&mut self, now_nanos: i64) -> usize {
        let expired: Vec<IpEndpoint> = self
            .tcp_listens
            .iter()
            .filter(|(_, e)| now_nanos.saturating_sub(e.created_nanos) > TCP_LISTEN_IDLE_NANOS)
            .filter(|(_, e)| {
                self.sockets.get::<tcp::Socket<'static>>(e.handle).state()
                    != tcp::State::Established
            })
            .map(|(k, _)| *k)
            .collect();
        for dst in &expired {
            if let Some(entry) = self.tcp_listens.remove(dst) {
                self.sockets.remove(entry.handle);
            }
        }
        if !expired.is_empty() {
            crate::TUN_LOG.debug(format!("tun lazy tcp listens swept count={}", expired.len()));
        }
        expired.len()
    }

    /// UDP 绑定（server side）。对应 Go `udp.NewForwarder` 的 bind 语义。
    ///
    /// 把 socket 绑定到指定端口，接收发往该端口的 UDP 数据报。
    /// 后续用 [`Self::udp_recv`] 检查是否有数据报到达。
    ///
    /// # 参数
    ///
    /// - `handle`：UDP socket handle（必须处于 Closed 状态）
    /// - `port`：绑定端口
    ///
    /// # 错误
    ///
    /// - `TunError::UdpBindFailed`：socket 状态非法或地址不可用
    pub fn udp_bind(
        &mut self,
        handle: SocketHandle,
        port: u16,
    ) -> Result<(), crate::error::TunError> {
        let socket = self.sockets.get_mut::<udp::Socket<'static>>(handle);
        socket.bind(port).map_err(|e| crate::error::TunError::UdpBindFailed(format!("{e:?}")))
    }

    /// 检查所有惰性 listen socket 是否有新连接已 accept（票 ipb5）。
    ///
    /// 对应 Go `tcp.NewForwarder` 的 callback：poll 后扫描缓存，状态进入
    /// Established 的 socket 即完成 accept。返回的 socket 已从 listen 缓存摘除
    /// （转为连接 socket，由上层 relay 持有），可继续用 `with_tcp_socket` 读写。
    ///
    /// 票 #178：每个交付的连接带一枚 [`ConnectionGate`] 许可，消费方须持有到 relay 结束。
    /// 触顶时该连接被 RST 回收（不交付、不建 relay/duplex），经
    /// [`ConnectionGate::record_reject`] 计数并限频告警。
    ///
    /// # 返回
    ///
    /// - `Vec<TcpAcceptEvent>`：本轮全部新 accept 的连接（可为空）
    #[must_use]
    pub fn check_tcp_accepts(&mut self) -> Vec<TcpAcceptEvent> {
        let mut events = Vec::new();
        // 触顶被回收的连接：先 abort（下一个 poll 把 RST 送出）再摘除。
        let mut rejected: Vec<SocketHandle> = Vec::new();
        let handles: Vec<SocketHandle> = self.tcp_listens.values().map(|e| e.handle).collect();
        for handle in handles {
            let socket = self.sockets.get_mut::<tcp::Socket<'static>>(handle);
            if socket.state() != tcp::State::Established {
                continue;
            }
            let local = socket.local_endpoint();
            let Some(remote) = socket.remote_endpoint() else {
                continue;
            };
            // accept 完成：从 listen 缓存摘除（同 dst 的下一个 SYN 会重建 listen）
            self.tcp_listens.retain(|_, e| e.handle != handle);
            match self.admission.try_admit() {
                Some(permit) => {
                    self.accepted_tcp.insert(handle);
                    if let Some(local_ep) = local {
                        let key = (local_ep, remote);
                        self.tcp_flows.insert(key, handle);
                        self.tcp_flow_keys.insert(handle, key);
                    }
                    events.push(TcpAcceptEvent { handle, local, remote, permit });
                },
                None => {
                    // 触顶：记一次拒绝（限频 WARN 由闸负责）+ abort 让 smoltcp 回 RST
                    //（不建 relay/duplex，不派发任务）；poll 后再摘除 socket
                    //（abort 只置状态，RST 由下一次 poll 发出）。
                    self.admission.record_reject("tun");
                    self.sockets.get_mut::<tcp::Socket<'static>>(handle).abort();
                    rejected.push(handle);
                },
            }
        }
        if !rejected.is_empty() {
            self.poll(smoltcp::time::Instant::now());
            for handle in rejected {
                self.remove_socket(handle);
            }
        }
        events
    }

    /// 已建立 TCP 连接准入闸（票 #178 观测面：`active()` 在账数 / `rejected()` 累计拒绝）。
    #[must_use]
    pub fn established_tcp_gate(&self) -> &ConnectionGate {
        &self.admission
    }

    /// 从 UDP socket 读取一个数据报（如果存在）。
    ///
    /// 对应 Go `udpForwarder.HandlePacket` 的数据报接收：上层创建绑定 socket，
    /// poll 后用此方法读取到达的数据报。
    ///
    /// # 参数
    ///
    /// - `handle`：已绑定的 UDP socket handle
    ///
    /// # 返回
    ///
    /// - `Some(UdpRecvEvent)`：有数据报到达
    /// - `None`：无数据
    #[must_use]
    pub fn udp_recv(&mut self, handle: SocketHandle) -> Option<UdpRecvEvent> {
        let socket = self.sockets.get_mut::<udp::Socket<'static>>(handle);
        let local_endpoint = socket.endpoint();
        let local_port = local_endpoint.port;
        let local_addr = local_endpoint.addr;
        // recv_slice 返回 (n, meta)，失败表示无数据
        let mut buf = vec![0u8; SOCKET_BUF_SIZE];
        match socket.recv_slice(&mut buf) {
            Ok((n, meta)) => {
                buf.truncate(n);
                Some(UdpRecvEvent {
                    handle,
                    remote: meta.endpoint,
                    local_addr,
                    local_port,
                    payload: buf,
                })
            },
            Err(_) => None,
        }
    }

    /// 向 UDP socket 发送数据报（回包）。
    ///
    /// 对应 Go `udpForwarder` 的回包路径：dispatcher 处理后把响应发回原 socket。
    ///
    /// # 返回
    ///
    /// - `Ok(())`：已放入发送缓冲
    /// - `Err`：缓冲满 / 地址不可达
    pub fn udp_send(
        &mut self,
        handle: SocketHandle,
        remote: IpEndpoint,
        data: &[u8],
    ) -> Result<(), udp::SendError> {
        let socket = self.sockets.get_mut::<udp::Socket<'static>>(handle);
        socket.send_slice(data, remote)
    }

    /// smoltcp Interface 借用（高级用法——路由表修改等）。
    #[must_use]
    pub fn iface_mut(&mut self) -> &mut Interface {
        &mut self.iface
    }
}

// ===== 事件检测：poll 后检查 socket 状态变化 =====

/// TCP socket 的状态事件（poll 后检测）。
///
/// 对应 Go `tcp.NewForwarder` 的 callback：新连接到达时通知上层。
///
/// smoltcp 的 accept 语义与 gVisor 不同：gVisor 显式 `CreateEndpoint` 创建新 socket；
/// smoltcp 在 Listen socket 的 SYN-RCVD → ESTABLISHED 转换时完成 accept，
/// `accept()` 返回 remote endpoint。
///
/// 策略（bd ipb5）：listen socket 按 SYN dst 惰性注册（[`TunNetStack::ensure_tcp_listen`]），
/// 每次 poll 后 [`TunNetStack::check_tcp_accepts`] 扫描缓存，发现 Established 即 accept。
///
/// 票 #178：携带准入许可后不可再 Clone/Copy——一枚 [`ConnectionGate`] 许可只对应
/// 一条连接，消费方须把它持有到 relay 结束。
#[derive(Debug)]
pub struct TcpAcceptEvent {
    /// 已接受的 socket handle。
    pub handle: SocketHandle,
    /// 本地端点（TUN 侧地址+端口，用于构建 dispatcher destination）。
    pub local: Option<IpEndpoint>,
    /// 远端地址（客户端 IP+端口）。
    pub remote: IpEndpoint,
    /// 已建立连接的准入许可（票 #178，[`ConnectionGate::try_admit`] 所得）：持有到
    /// relay 结束，Drop 归还。
    pub permit: OwnedSemaphorePermit,
}

/// UDP 数据报到达事件（poll 后检测）。
///
/// 对应 Go `udpForwarder.HandlePacket`：收到 UDP 数据报后交给 dispatcher。
#[derive(Debug, Clone)]
pub struct UdpRecvEvent {
    /// 收到数据的 socket handle。
    pub handle: SocketHandle,
    /// 远端地址（发送方 IP+端口）。
    pub remote: IpEndpoint,
    /// 本地绑定的地址（TUN 侧 dest，用于 dispatcher destination）。
    pub local_addr: Option<IpAddress>,
    /// 本地端口。
    pub local_port: u16,
    /// 负载。
    pub payload: Vec<u8>,
}

// ===== VirtualDevice：smoltcp phy::Device 实现 =====

/// 虚拟网络设备——rx/tx 端都是 `Vec<u8>` FIFO（IP 包）。
///
/// - rx_queue：handler 从 TUN 设备读出后写入，smoltcp 读出
/// - tx_queue：smoltcp 写入（要发的 IP 包），handler 读出后写回 TUN 设备
pub struct VirtualDevice {
    mtu: usize,
    /// RX FIFO：handler → smoltcp（从 TUN 读出的入站 IP 包）
    rx_queue: VecDeque<Vec<u8>>,
    /// TX FIFO：smoltcp → handler（待写回 TUN 的出站 IP 包）
    tx_queue: VecDeque<Vec<u8>>,
    /// TX 入队唤醒（fc9sa）：包一入队就唤醒 driver loop 立即 drain_tx。
    tx_wake: Arc<Notify>,
}

impl VirtualDevice {
    #[must_use]
    pub fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
            tx_wake: Arc::new(Notify::new()),
        }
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

// Safety: tx_queue_ptr 仅在 poll 同步调用栈中存活，由 handler task 单线程驱动。
unsafe impl Send for VirtTxToken {}

impl phy::TxToken for VirtTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        // ponytail: 直接用 Vec<u8> 作缓冲，避免额外的 buf pool 抽象
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        // SAFETY: tx_queue_ptr 指向 VirtualDevice 内部 VecDeque，借用期间 handler 不并发访问
        // （smoltcp Device 的 contract：transmit/receive 调用是同步的，token 消费完才返回）
        unsafe {
            (*self.tx_queue_ptr).push_back(buf);
        }
        // 入队即唤醒出线（fc9sa）；无等待者时只留一个 permit，不累积。
        self.tx_wake.notify_one();
        result
    }
}

// SAFETY: VirtualDevice 只在 handler task 单线程驱动，不跨线程共享。
// smoltcp 的 Device trait 期望单线程使用，但 handler task 的 future 需要 Send bound。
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
        self.rx_queue.pop_front().map(|packet| {
            let tx_token = VirtTxToken {
                tx_queue_ptr: &mut self.tx_queue as *mut _,
                tx_wake: Arc::clone(&self.tx_wake),
            };
            (VirtRxToken { packet }, tx_token)
        })
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        // 始终允许发送（缓冲在 VecDeque 中）
        Some(VirtTxToken {
            tx_queue_ptr: &mut self.tx_queue as *mut _,
            tx_wake: Arc::clone(&self.tx_wake),
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        // 校验和：Tx **必须填**（Checksum::Tx），Rx 不校验。
        //
        // 此前是 `ignored()`（既不算也不校验），注释称「TUN userspace path 自己算」，
        // 但实际只有 ICMP 路径手工算过，TCP/UDP 从没算——真机抓包实证：smoltcp 发出的
        // SYN-ACK 的 IP 头校验和与 TCP 校验和**均为 0**（tcpdump `bad cksum 0`），
        // 对端内核直接丢包 → TUN 的 TCP 永远建不了连接（Windows wintun 无 vnet 头，
        // 同样中招）。vnet 头的卸载（NEEDS_CSUM）我们也没置标志，故不能指望内核补。
        // Rx 侧不校验：包由本机内核产出，校验和本就正确；若内核按卸载语义投递，
        // 校验会误判丢包。
        let tx_only = smoltcp::phy::Checksum::Tx;
        let mut ck = smoltcp::phy::ChecksumCapabilities::ignored();
        ck.ipv4 = tx_only;
        ck.udp = tx_only;
        ck.tcp = tx_only;
        caps.checksum = ck;
        caps
    }
}

/// 把 std::net::Ipv4Addr 转 smoltcp::wire::Ipv4Address。
///
/// smoltcp 直接 re-export `core::net::Ipv4Addr`，所以两者等价——
/// 此函数仅作为显式转换点，方便阅读。
#[must_use]
#[allow(clippy::incompatible_msrv)] // smoltcp 仅暴露 from_octets 构造（字段私有），workspace MSRV 声明滞后
pub fn to_smoltcp_v4(addr: std::net::Ipv4Addr) -> Ipv4Address {
    Ipv4Address::from_octets(addr.octets())
}

/// 把 std::net::Ipv6Addr 转 smoltcp::wire::Ipv6Address。
#[must_use]
#[allow(clippy::incompatible_msrv)] // 同上：from_octets 为 smoltcp 唯一公开构造
pub fn to_smoltcp_v6(addr: std::net::Ipv6Addr) -> Ipv6Address {
    Ipv6Address::from_octets(addr.octets())
}

/// 解析的 UDP 4 元组（IP+UDP 头中提取的 src/dst）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpPacketMeta {
    pub src: IpEndpoint,
    pub dst: IpEndpoint,
}

/// 目的地址是组播（multicast）或广播（broadcast）→ 不应进 relay。
///
/// - IPv4：组播 `224.0.0.0/4`（含 SSDP `239.255.255.250`）+ 受限广播
///   `255.255.255.255`；子网定向广播（如 `192.168.1.255`）需知前缀长度，
///   本层无从判定，故不在此列（Go 侧同样不判）。
/// - IPv6：组播 `ff00::/8`（含 mDNS `[ff02::1:3]`）。
///
/// # Go 侧参照
///
/// Go 的 TUN stack 在包入口过滤的是**源**组播（`proxy/tun/stack.go:172`
/// `p.src.IsMulticast()`），**不**丢目的组播——它让目的组播走正常出站，
/// 并在 socket 层补组播接口（`transport/internet/sockopt_windows.go:51-56`
/// 设 `IP_MULTICAST_IF`、`:60-65` 设 `IPV6_MULTICAST_IF`），同时把本地
/// 组播发现留在 LAN 侧（`proxy/tun/tun_windows_wfp.go:390-415` 放行 IPv6
/// 邻居/组播监听发现）。
///
/// Rust 侧没有该 sockopt 通路：组播外发在 Windows 上直接 WSAENOBUFS(10055)
/// 失败（实测），故在**进 relay 之前**丢弃目的组播/广播（票 ijn7）。
#[must_use]
pub fn is_multicast_or_broadcast_dst(addr: &IpAddress) -> bool {
    match addr {
        IpAddress::Ipv4(v4) => {
            let o = v4.octets();
            o[0] & 0xF0 == 0xE0 || o == [255, 255, 255, 255]
        },
        IpAddress::Ipv6(v6) => v6.octets()[0] == 0xFF,
    }
}

/// TUN 入站地址被拒的原因（GH #148 / bd 11xg0）。
///
/// 对应 Go `proxy/tun/stack.go` 的 `stack.input` 入站过滤：这些地址不可能是
/// TUN 对端该用的源/目的，命中即整包丢弃，**不**进入协议分发（UDP bypass、
/// TCP 惰性监听、ICMP echo 回复都不该看到它们）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngressReject {
    /// 源或目的为 IPv4-mapped IPv6（`::ffff:a.b.c.d`）——它代表的是本机的 v4
    /// 地址，对端无权以之通信（Go `Is4In6` 无条件拒，不按归一后的 v4 放行）。
    Ipv4MappedIpv6,
    /// 源或目的为回环（`127.0.0.0/8` / `::1`）。
    Loopback,
    /// 目的未指定（`0.0.0.0` / `::`）。
    UnspecifiedDst,
    /// 源为组播（目的组播不在此列，见 [`is_multicast_or_broadcast_dst`]）。
    MulticastSrc,
}

/// TUN 入站地址过滤（GH #148 / bd 11xg0）：`Some(reason)` = 该包必须丢弃。
///
/// 与 Go `stack.input` 同序：4-in-6 → 回环源/目的 → 未指定目的 → 组播源。
#[must_use]
pub fn ingress_addr_reject_reason(src: IpAddress, dst: IpAddress) -> Option<IngressReject> {
    fn is_loopback(addr: IpAddress) -> bool {
        match addr {
            IpAddress::Ipv4(v4) => v4.is_loopback(),
            IpAddress::Ipv6(v6) => v6.is_loopback(),
        }
    }
    fn is_ipv4_mapped(addr: IpAddress) -> bool {
        matches!(addr, IpAddress::Ipv6(v6) if v6.to_ipv4_mapped().is_some())
    }
    if is_ipv4_mapped(src) || is_ipv4_mapped(dst) {
        return Some(IngressReject::Ipv4MappedIpv6);
    }
    if is_loopback(src) || is_loopback(dst) {
        return Some(IngressReject::Loopback);
    }
    if dst.is_unspecified() {
        return Some(IngressReject::UnspecifiedDst);
    }
    if src.is_multicast() {
        return Some(IngressReject::MulticastSrc);
    }
    None
}

/// 原始 IP 包的入站地址过滤（GH #148）：driver loop 在协议分发前逐包调用。
///
/// 只读 IP 头固定偏移的 src/dst（长度/校验和留给后续解析）。非 v4/v6 或过短
/// 的包返回 `None`，保持「畸形包按既有路径处理」的原语义。
#[must_use]
pub fn packet_ingress_reject_reason(pkt: &[u8]) -> Option<IngressReject> {
    let (src, dst) = match pkt.first()? >> 4 {
        4 => {
            let src = pkt.get(12..16)?;
            let dst = pkt.get(16..20)?;
            (
                IpAddress::Ipv4(Ipv4Address::new(src[0], src[1], src[2], src[3])),
                IpAddress::Ipv4(Ipv4Address::new(dst[0], dst[1], dst[2], dst[3])),
            )
        },
        6 => {
            let octets = |range: std::ops::Range<usize>| -> Option<[u8; 16]> {
                pkt.get(range)?.try_into().ok()
            };
            (
                IpAddress::Ipv6(Ipv6Address::from(u128::from_be_bytes(octets(8..24)?))),
                IpAddress::Ipv6(Ipv6Address::from(u128::from_be_bytes(octets(24..40)?))),
            )
        },
        _ => return None,
    };
    ingress_addr_reject_reason(src, dst)
}

/// ICMP 错误类别（GH #150）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IcmpFlowErrorKind {
    /// PMTU 反馈：携带通告 MTU（已按协议最小 MTU 夹逼）。
    Pmtu { mtu: usize },
    /// 目的不可达（无 MTU）。
    Unreachable,
}

/// v4-mapped IPv6 归一为 IPv4（ICMP 引用包可能带映射地址）。
fn normalize_mapped(addr: IpAddress) -> IpAddress {
    match addr {
        IpAddress::Ipv6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddress::Ipv4(v4),
            None => IpAddress::Ipv6(v6),
        },
        v4 => v4,
    }
}

/// 解析被 ICMP 错误引用的原始 IP/TCP 包，返回 (本端 src endpoint, 对端 dst
/// endpoint)；仅取端口与序列号所需的前 8 字节（RFC 792/4443 最小引用长度）。
fn parse_quoted_tcp(q: &[u8]) -> Option<(IpEndpoint, IpEndpoint)> {
    let version = q.first()? >> 4;
    match version {
        4 => {
            if q.len() < 20 {
                return None;
            }
            let ihl = usize::from(q[0] & 0x0f) * 4;
            if ihl < 20 || q.len() < ihl + 8 || q[9] != 6 {
                return None;
            }
            let local = IpEndpoint::new(
                normalize_mapped(IpAddress::Ipv4(Ipv4Address::new(q[12], q[13], q[14], q[15]))),
                u16::from_be_bytes([q[ihl], q[ihl + 1]]),
            );
            let remote = IpEndpoint::new(
                normalize_mapped(IpAddress::Ipv4(Ipv4Address::new(q[16], q[17], q[18], q[19]))),
                u16::from_be_bytes([q[ihl + 2], q[ihl + 3]]),
            );
            Some((local, remote))
        },
        6 => {
            if q.len() < 40 {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([q[4], q[5]]));
            let end = (40 + payload_len).min(q.len());
            if end < 40 {
                return None;
            }
            let src =
                IpAddress::Ipv6(Ipv6Address::from(u128::from_be_bytes(q[8..24].try_into().ok()?)));
            let dst =
                IpAddress::Ipv6(Ipv6Address::from(u128::from_be_bytes(q[24..40].try_into().ok()?)));
            let (proto, l4) = walk_ipv6_next_header(&q[..end], 40, IpProtocol::from(q[6]))?;
            if proto != IpProtocol::Tcp || end < l4 + 8 {
                return None;
            }
            let local =
                IpEndpoint::new(normalize_mapped(src), u16::from_be_bytes([q[l4], q[l4 + 1]]));
            let remote =
                IpEndpoint::new(normalize_mapped(dst), u16::from_be_bytes([q[l4 + 2], q[l4 + 3]]));
            Some((local, remote))
        },
        _ => None,
    }
}

/// 解析入站 ICMP 错误 → (类别, 被引用流本地 endpoint, 远端 endpoint)。
///
/// 只接受 Go `handleICMP` 同款门槛：IPv4 type 3 code 4（Frag Needed）/ type 3
/// （Dst Unreachable），IPv6 type 2 code 0（Packet Too Big）/ type 1（Dst
/// Unreachable）。IPv6 校验伪首部校验和；畸形/截断/无关类型返回 None。
fn parse_icmp_flow_error(pkt: &[u8]) -> Option<(IcmpFlowErrorKind, IpEndpoint, IpEndpoint)> {
    let version = pkt.first()? >> 4;
    match version {
        4 => {
            if pkt.len() < 20 || pkt[9] != 1 {
                return None;
            }
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            let total = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
            if ihl < 20 || total < ihl + 8 || total > pkt.len() {
                return None;
            }
            let icmp = &pkt[ihl..total];
            let (kind, quoted) = match (icmp[0], icmp[1]) {
                (3, 4) => {
                    let advertised = usize::from(u16::from_be_bytes([icmp[6], icmp[7]]));
                    (IcmpFlowErrorKind::Pmtu { mtu: advertised.max(IPV4_SMALLEST_MTU) }, &icmp[8..])
                },
                (3, _) => (IcmpFlowErrorKind::Unreachable, &icmp[8..]),
                _ => return None,
            };
            let (local, remote) = parse_quoted_tcp(quoted)?;
            Some((kind, local, remote))
        },
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
            let end = 40 + payload_len;
            if end > pkt.len() {
                return None;
            }
            let (proto, l4) = walk_ipv6_next_header(&pkt[..end], 40, IpProtocol::from(pkt[6]))?;
            if proto != IpProtocol::Icmpv6 || end < l4 + 8 {
                return None;
            }
            let icmp = &pkt[l4..end];
            if !icmpv6_checksum_valid(pkt, icmp) {
                return None;
            }
            let (kind, quoted) = match icmp[0] {
                2 if icmp[1] == 0 => {
                    let advertised =
                        u32::from_be_bytes([icmp[4], icmp[5], icmp[6], icmp[7]]) as usize;
                    (IcmpFlowErrorKind::Pmtu { mtu: advertised.max(IPV6_SMALLEST_MTU) }, &icmp[8..])
                },
                1 => (IcmpFlowErrorKind::Unreachable, &icmp[8..]),
                _ => return None,
            };
            let (local, remote) = parse_quoted_tcp(quoted)?;
            Some((kind, local, remote))
        },
        _ => None,
    }
}

/// ICMPv6 伪首部校验和验证（RFC 4443）：src/dst 取外层 IPv6 头字节 8..24 / 24..40，
/// upper-layer length = ICMPv6 报文长度，next header = 58。校验和正确 ⇒ 折叠和 0。
fn icmpv6_checksum_valid(pkt: &[u8], icmp: &[u8]) -> bool {
    let mut sum: u32 = 0;
    sum = sum_16(sum, &pkt[8..24]);
    sum = sum_16(sum, &pkt[24..40]);
    let len = icmp.len() as u32;
    sum = sum_16(sum, &len.to_be_bytes());
    sum = sum_16(sum, &[0, 0, 0, 58]);
    sum = sum_16(sum, icmp);
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16) == 0
}

fn sum_16(mut sum: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let Some(&b) = chunks.remainder().first() {
        sum += u32::from(b) << 8;
    }
    sum
}

/// 从原始 IP 包解析 UDP 4 元组 + payload。
///
/// 对应 Go `stackGVisor.Start` 的 UDP handler：从 IP+UDP 头读取 src/dst，
/// 把 raw UDP payload 交给 dispatcher（不是 smoltcp UDP socket）。
///
/// # 为什么不用 smoltcp UDP socket 接收
///
/// smoltcp 的 `udp::Socket::bind` 禁止 port 0（`BindError::Unaddressable`，
/// `socket/udp.rs:222`），且 `accepts` 严格匹配 `endpoint.port == dst_port`
/// （`iface/interface/udp.rs:481`）——无法"接收任意端口的 UDP"。TUN 的语义是
/// 截获所有进站 UDP，必须在 IP 层解析。
///
/// TCP 的同款限制（`listen(0)==Err(Unaddressable)`）由 [`parse_tcp_syn_dst`] +
/// [`TunNetStack::ensure_tcp_listen`] 以同思路解决（票 ipb5）。
///
/// # 返回
///
/// - `Some((meta, payload))`：UDP 包解析成功
/// - `None`：非 UDP 包 / 包太短 / 校验和错
#[must_use]
pub fn parse_udp_packet(pkt: &[u8]) -> Option<(UdpPacketMeta, &[u8])> {
    if pkt.is_empty() {
        return None;
    }
    let version = pkt[0] >> 4;
    match version {
        4 => {
            let packet = Ipv4Packet::new_checked(pkt).ok()?;
            let repr =
                Ipv4Repr::parse(&packet, &smoltcp::phy::ChecksumCapabilities::ignored()).ok()?;
            if repr.next_header != IpProtocol::Udp {
                return None;
            }
            let payload_start = packet.header_len() as usize;
            let payload_end = payload_start + repr.payload_len;
            if payload_end > pkt.len() {
                return None;
            }
            let udp_pkt = UdpPacket::new_checked(&pkt[payload_start..payload_end]).ok()?;
            // GH #151：不用 `UdpRepr::parse` 做验收门——它把 dst_port==0 判非法
            //（smoltcp 政策，wire/udp.rs:229），Go `handleUDP` 只做长度校验后照发。
            // `new_checked` 已覆盖结构校验（头 ≥8、长度字段 ≥8 且不超 IP payload），
            // 端口直读、保留 0 值交 dispatcher 路由；校验和维持 ignored 口径不变。
            // GH #148：入站地址过滤（Go `stack.input` 同位），命中即整包丢弃。
            let (src, dst) = (IpAddress::Ipv4(repr.src_addr), IpAddress::Ipv4(repr.dst_addr));
            if ingress_addr_reject_reason(src, dst).is_some() {
                return None;
            }
            let meta = UdpPacketMeta {
                src: IpEndpoint::new(src, udp_pkt.src_port()),
                dst: IpEndpoint::new(dst, udp_pkt.dst_port()),
            };
            Some((meta, udp_pkt.payload()))
        },
        6 => {
            let packet = Ipv6Packet::new_checked(pkt).ok()?;
            let repr = Ipv6Repr::parse(&packet).ok()?;
            // GH #130：穿过 Hop-by-Hop/Routing/Destination Options/AH 扩展头再判
            // UDP（改前只看基础头 next_header，带扩展头的 UDP 永远到不了 bypass）。
            // Fragment(44) 仍返回 None——分片须先经 FragmentReassembler。
            let (proto, payload_start) =
                walk_ipv6_next_header(pkt, packet.header_len(), repr.next_header)?;
            if proto != IpProtocol::Udp {
                return None;
            }
            let payload_end = packet.header_len() + repr.payload_len;
            if payload_end > pkt.len() || payload_start > payload_end {
                return None;
            }
            let udp_pkt = UdpPacket::new_checked(&pkt[payload_start..payload_end]).ok()?;
            // GH #151：同 IPv4 臂——绕开 `UdpRepr::parse` 的 dst_port==0 拒绝。
            // GH #148：入站地址过滤（Go `stack.input` 同位），命中即整包丢弃。
            let (src, dst) = (IpAddress::Ipv6(repr.src_addr), IpAddress::Ipv6(repr.dst_addr));
            if ingress_addr_reject_reason(src, dst).is_some() {
                return None;
            }
            let meta = UdpPacketMeta {
                src: IpEndpoint::new(src, udp_pkt.src_port()),
                dst: IpEndpoint::new(dst, udp_pkt.dst_port()),
            };
            Some((meta, udp_pkt.payload()))
        },
        _ => None,
    }
}

/// 从原始 IP 包解析 TCP SYN 的 dst endpoint（票 ipb5）。
///
/// 对应 UDP 路径的 [`parse_udp_packet`]：smoltcp 无通配端口监听，须先在 IP 层
/// 识别 SYN、取 dst (addr, port)，交 [`TunNetStack::ensure_tcp_listen`] 惰性注册。
/// 仅纯 SYN（SYN 置位、ACK 清零）触发注册——三次握手的 ACK/数据段交给既有
/// socket 处理。
///
/// # 返回
///
/// - `Some(IpEndpoint)`：TCP SYN 包的 dst endpoint
/// - `None`：非 TCP 包 / 非 SYN / 包太短 / 解析错
#[must_use]
pub fn parse_tcp_syn_dst(pkt: &[u8]) -> Option<IpEndpoint> {
    if pkt.is_empty() {
        return None;
    }
    let version = pkt[0] >> 4;
    match version {
        4 => {
            let packet = Ipv4Packet::new_checked(pkt).ok()?;
            let repr =
                Ipv4Repr::parse(&packet, &smoltcp::phy::ChecksumCapabilities::ignored()).ok()?;
            if repr.next_header != IpProtocol::Tcp {
                return None;
            }
            // GH #148：被拒地址的 SYN 不得分配惰性 listen（Go 在分发前丢弃）。
            if ingress_addr_reject_reason(
                IpAddress::Ipv4(repr.src_addr),
                IpAddress::Ipv4(repr.dst_addr),
            )
            .is_some()
            {
                return None;
            }
            parse_syn_dst_from_tcp_header(
                &pkt[packet.header_len() as usize..],
                repr.dst_addr.into(),
            )
        },
        6 => {
            let packet = Ipv6Packet::new_checked(pkt).ok()?;
            let repr = Ipv6Repr::parse(&packet).ok()?;
            // GH #144：先走扩展头再判 TCP——改前只认紧邻 IPv6 头的 TCP，带
            // Hop-by-Hop/Routing 等扩展头的 SYN 永远到不了惰性 listen 注册。
            let (nh, l4_off) = walk_ipv6_next_header(pkt, packet.header_len(), repr.next_header)?;
            if nh != IpProtocol::Tcp {
                return None;
            }
            // GH #148：被拒地址的 SYN 不得分配惰性 listen（Go 在分发前丢弃）。
            if ingress_addr_reject_reason(
                IpAddress::Ipv6(repr.src_addr),
                IpAddress::Ipv6(repr.dst_addr),
            )
            .is_some()
            {
                return None;
            }
            parse_syn_dst_from_tcp_header(&pkt[l4_off..], repr.dst_addr.into())
        },
        _ => None,
    }
}

/// GH #144/#130：有界 IPv6 扩展头遍历，返回 (L4 协议, L4 头偏移)。
///
/// 穿透 Hop-by-Hop(0) / Routing(43) / Destination Options(60)（8×(1+HdrExtLen)）
/// 与 AH(51)（(PayloadLen+2)×4）；Fragment(44) 不穿透（分片须先经
/// [`crate::fragments::FragmentReassembler`]），未知头返回 None。
/// 防环上限 8 个头，逐段做界检查，不 panic。
fn walk_ipv6_next_header(pkt: &[u8], off: usize, proto: IpProtocol) -> Option<(IpProtocol, usize)> {
    const HOP_BY_HOP: u8 = 0;
    const TCP: u8 = 6;
    const UDP: u8 = 17;
    const ICMP: u8 = 1;
    const ICMPV6: u8 = 58;
    const ROUTING: u8 = 43;
    const AH: u8 = 51;
    const DEST_OPTS: u8 = 60;
    let mut nh = u8::from(proto);
    let mut off = off;
    for _ in 0..8 {
        match nh {
            TCP | UDP | ICMPV6 | ICMP => return Some((IpProtocol::from(nh), off)),
            HOP_BY_HOP | ROUTING | DEST_OPTS => {
                // 扩展头首字节 = NextHeader，次字节 = HdrExtLen（单位 8 字节，不含首 8 字节）
                if off + 2 > pkt.len() {
                    return None;
                }
                let next = pkt[off];
                off = off.checked_add(8 * (1 + usize::from(pkt[off + 1])))?;
                if off > pkt.len() {
                    return None;
                }
                nh = next;
            },
            AH => {
                if off + 2 > pkt.len() {
                    return None;
                }
                let next = pkt[off];
                off = off.checked_add((usize::from(pkt[off + 1]) + 2) * 4)?;
                if off > pkt.len() {
                    return None;
                }
                nh = next;
            },
            _ => return None,
        }
    }
    None
}

/// TCP 头（裸字节）→ SYN 判定 + dst endpoint。`dst_addr` 来自 IP 头。
fn parse_syn_dst_from_tcp_header(tcp: &[u8], dst_addr: IpAddress) -> Option<IpEndpoint> {
    // TCP 头固定 20 字节（data offset 高 4 位 = 5，TUN 场景无 TCP 选项时不短于 20；
    // SYN 包带选项时 data offset > 5，头仍以 20 字节固定字段解析）
    if tcp.len() < 20 {
        return None;
    }
    // GH #146：与 smoltcp `Repr::parse` 同口径校验 data offset——< 5 或超段长
    // 的畸形 SYN 不得分配惰性 listen（否则被 smoltcp 拒后仍占表直到老化）。
    let data_offset = usize::from(tcp[12] >> 4) * 4;
    if data_offset < 20 || data_offset > tcp.len() {
        return None;
    }
    // flags 字节（低 9 位标志中的低 8 位在此）：bit0=FIN bit1=SYN bit2=RST bit4=ACK
    let flags = tcp[13];
    // GH #146：只认纯 SYN——RST/FIN/ACK 置位的段不得分配惰性 listen
    //（SYN+RST / SYN+FIN 以不同 dst 洪泛会占满 512 张 listen 表）。
    if flags & 0x02 == 0 || flags & 0x15 != 0 {
        return None;
    }
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    Some(IpEndpoint::new(dst_addr, dst_port))
}

/// [`build_udp_response`] 拒绝装包的原因（调用方落日志后丢包，fail-visible）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpReplyError {
    /// src/dst 家族不匹配（v4 TUN 客户端 ↔ v6 上游，或反向）。
    FamilyMismatch,
    /// UDP payload 超出该家族的 IP 长度上界。
    PayloadTooLarge,
    /// MTU 连一个 8 字节对齐的分片体都放不下。
    MtuTooSmall,
}

impl fmt::Display for UdpReplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FamilyMismatch => write!(f, "ip family mismatch"),
            Self::PayloadTooLarge => write!(f, "udp payload exceeds ip length limit"),
            Self::MtuTooSmall => write!(f, "mtu too small for ip fragmentation"),
        }
    }
}

/// 构造 UDP 响应 IP 包（IPv4/IPv6，src/dst 已交换），超过 MTU 时按 IP 分片返回多包。
///
/// 对应 Go `stackGVisor.writeRawUDPPacket` + `stack.sendUDP`：dispatcher 处理完
/// 一包后，把响应 payload 装回 IP+UDP 头，src = 原 dst、dst = 原 src，写回 TUN；
/// `len(header)+len(payload) > mtu` 时 Go `write` 调 `writeFragments`
/// （proxy/tun/packet.go:238）分片，本函数同位实现（票 182）。
///
/// src/dst 家族不匹配（票 x1fz：v4 TUN 客户端 ↔ v6 上游）→ 返回
/// [`UdpReplyError::FamilyMismatch`]，调用方降级丢包——Go `stack.sendUDP` 对
/// `srcIP.Is4() != dstIP.Is4()` 同样返回 error 丢包不 crash（stack.go:347-351）。
///
/// # 参数
///
/// - `src_ip` / `dst_ip`：同族（IPv4 或 IPv6），异族返回错误
/// - `src_port` / `dst_port`：UDP 端口
/// - `payload`：UDP payload
/// - `mtu`：TUN MTU；单包超界时切成每片 ≤ mtu 的 IP 分片
///
/// # 错误
///
/// - [`UdpReplyError::FamilyMismatch`]：src/dst 异族
/// - [`UdpReplyError::PayloadTooLarge`]：payload 超出 IP 长度字段上界
/// - [`UdpReplyError::MtuTooSmall`]：mtu 容不下分片头 + 8 字节对齐分片体
pub fn build_udp_response(
    src_ip: IpAddress,
    src_port: u16,
    dst_ip: IpAddress,
    dst_port: u16,
    payload: &[u8],
    mtu: usize,
) -> Result<Vec<Vec<u8>>, UdpReplyError> {
    // IP 长度字段上界（含各自的 IP/UDP 头）。
    let max_payload = match (src_ip, dst_ip) {
        (IpAddress::Ipv4(_), IpAddress::Ipv4(_)) => 65_535 - 20 - 8,
        (IpAddress::Ipv6(_), IpAddress::Ipv6(_)) => 65_535 - 8,
        _ => return Err(UdpReplyError::FamilyMismatch),
    };
    if payload.len() > max_payload {
        return Err(UdpReplyError::PayloadTooLarge);
    }
    let packet = match (src_ip, dst_ip) {
        (IpAddress::Ipv4(s4), IpAddress::Ipv4(d4)) => {
            let udp_repr = UdpRepr { src_port, dst_port };
            let ip_repr = Ipv4Repr {
                src_addr: s4,
                dst_addr: d4,
                next_header: IpProtocol::Udp,
                payload_len: udp_repr.header_len() + payload.len(),
                hop_limit: 64,
            };
            let mut buf = vec![0u8; ip_repr.buffer_len() + udp_repr.header_len() + payload.len()];
            // 写回 TUN 的手工包必须带真实校验和：Linux ip_rcv 强验 IPv4 头校验和，
            // 全零包被内核直接丢弃（真机 tcpdump `bad cksum 0`，dig 经 TUN 超时）。
            // 此处 ignored() 是 netstack caps=Tx 修复的漏网之鱼——该修复只覆盖
            // smoltcp TX 路径，UDP 直通设计绕过 smoltcp 在此手工装包。
            let caps = smoltcp::phy::ChecksumCapabilities::default();
            let mut ip_pkt = Ipv4Packet::new_unchecked(&mut buf);
            ip_repr.emit(&mut ip_pkt, &caps);
            let mut udp_pkt = UdpPacket::new_unchecked(&mut buf[ip_repr.buffer_len()..]);
            udp_repr.emit(
                &mut udp_pkt,
                &IpAddress::Ipv4(s4),
                &IpAddress::Ipv4(d4),
                payload.len(),
                |buf| buf.copy_from_slice(payload),
                &caps,
            );
            buf
        },
        (IpAddress::Ipv6(s6), IpAddress::Ipv6(d6)) => {
            let udp_repr = UdpRepr { src_port, dst_port };
            let ip_repr = Ipv6Repr {
                src_addr: s6,
                dst_addr: d6,
                next_header: IpProtocol::Udp,
                payload_len: udp_repr.header_len() + payload.len(),
                hop_limit: 64,
            };
            let mut buf = vec![0u8; ip_repr.buffer_len() + udp_repr.header_len() + payload.len()];
            let mut ip_pkt = Ipv6Packet::new_unchecked(&mut buf);
            ip_repr.emit(&mut ip_pkt);
            // IPv6 UDP checksum 强制（RFC 2460，全零非法），内核必丢零和包
            let mut udp_pkt = UdpPacket::new_unchecked(&mut buf[ip_repr.buffer_len()..]);
            udp_repr.emit(
                &mut udp_pkt,
                &IpAddress::Ipv6(s6),
                &IpAddress::Ipv6(d6),
                payload.len(),
                |buf| buf.copy_from_slice(payload),
                &smoltcp::phy::ChecksumCapabilities::default(),
            );
            buf
        },
        // 上面已按家族排除，此处不可达。
        _ => unreachable!(),
    };
    if packet.len() <= mtu {
        return Ok(vec![packet]);
    }
    fragment_udp_packet(packet, mtu)
}

/// 把已装好的 UDP IP 包按 Go `writeFragments`（proxy/tun/packet.go:238）切成
/// 每片 ≤ `mtu` 的 IP 分片。
///
/// - UDP 头只出现在首片（首片 = IP 头 + UDP 头 + 载荷前段）
/// - 除末片外每片数据字节数按 8 字节对齐（IP 分片偏移单位）
/// - IPv4：DF=0、置 MF/offset、重算头校验和、写新 identification
/// - IPv6：基础头 next_header=44，后接 8 字节 Fragment 头（ident/offset/M）
fn fragment_udp_packet(packet: Vec<u8>, mtu: usize) -> Result<Vec<Vec<u8>>, UdpReplyError> {
    let v4 = packet[0] >> 4 == 4;
    let ip_hdr_len = if v4 { usize::from(packet[0] & 0x0f) * 4 } else { 40 };
    // IPv4 分片信息在基础头内；IPv6 每片都要带 8 字节 Fragment 头。
    let per_frag_hdr = ip_hdr_len + if v4 { 0 } else { 8 };
    let room = mtu.saturating_sub(per_frag_hdr) & !7;
    if room < 8 {
        return Err(UdpReplyError::MtuTooSmall);
    }
    let body = &packet[ip_hdr_len..]; // UDP 头 + payload
    let ident = IP_FRAG_IDENT.fetch_add(1, Ordering::Relaxed);
    let mut frags = Vec::new();
    let mut offset = 0;
    while offset < body.len() {
        let part = room.min(body.len() - offset);
        let last = offset + part == body.len();
        let mut frag = Vec::with_capacity(per_frag_hdr + part);
        frag.extend_from_slice(&packet[..ip_hdr_len]);
        if v4 {
            let mut ip = Ipv4Packet::new_unchecked(&mut frag);
            ip.set_total_len((ip_hdr_len + part) as u16);
            ip.set_ident(ident as u16);
            ip.set_more_frags(!last);
            ip.set_frag_offset(u16::try_from(offset).unwrap_or(u16::MAX));
            ip.fill_checksum();
        } else {
            let mut ip = Ipv6Packet::new_unchecked(&mut frag);
            ip.set_next_header(IpProtocol::Ipv6Frag);
            ip.set_payload_len((8 + part) as u16);
        }
        if !v4 {
            // Fragment 头：next header 原为 UDP；offset 字段 = (offset/8)<<3，
            // 低位 M 标志表示还有后续分片。
            frag.extend_from_slice(&[0u8; 8]);
            frag[ip_hdr_len] = u8::from(IpProtocol::Udp);
            let field = ((offset / 8) as u16) << 3 | u16::from(!last);
            frag[ip_hdr_len + 2..ip_hdr_len + 4].copy_from_slice(&field.to_be_bytes());
            frag[ip_hdr_len + 4..ip_hdr_len + 8].copy_from_slice(&ident.to_be_bytes());
        }
        frag.extend_from_slice(&body[offset..offset + part]);
        frags.push(frag);
        offset += part;
    }
    Ok(frags)
}

/// ICMP 校验和计算（RFC 792，与 IP 校验和算法相同）。
fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// GH #149：IP 层直回 ICMP Echo（IPv4 type 8→0 / IPv6 type 128→129）。
///
/// 对应 Go `proxy/tun/stack.go::handleICMP`：echo request 不进 smoltcp ICMP
/// socket（其 `Endpoint::Ident(0)` 绑定只收 ident=0 的 request，普通 ping 的
/// 随机 identifier 在 socket 层就被丢——issue #149 评论）。driver loop 在包
/// 进 smoltcp 前调用本函数，Some(回包) 直接写回 TUN；None（非 echo / 代码
/// 非 0 / 带扩展头或分片的 ICMPv6 / 短包）交给既有路径。
///
/// IPv6 校验和按 RFC 4443 伪首部（源/目的 128-bit + 上层长度 + NH=58）计算；
/// IPv4 同时重算 IP 头校验和（源/目的互换后头校验和必变）。hop limit / TTL
/// 照抄请求包——回包走同一条虚拟链路，无逐跳递减语义。
#[must_use]
pub fn build_icmp_echo_reply(pkt: &[u8]) -> Option<Vec<u8>> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            let packet = Ipv4Packet::new_checked(pkt).ok()?;
            let repr =
                Ipv4Repr::parse(&packet, &smoltcp::phy::ChecksumCapabilities::ignored()).ok()?;
            if repr.next_header != IpProtocol::Icmp {
                return None;
            }
            let hlen = packet.header_len() as usize;
            let total = packet.total_len() as usize;
            if total > pkt.len() || pkt.len() - hlen < 8 {
                return None;
            }
            let icmp = &pkt[hlen..total];
            // Echo Request：type 8 / code 0（Go handleICMP 同款门槛）
            if icmp[0] != 8 || icmp[1] != 0 {
                return None;
            }
            let mut reply = pkt[..total].to_vec();
            // 源/目的互换
            reply[12..16].copy_from_slice(&pkt[16..20]);
            reply[16..20].copy_from_slice(&pkt[12..16]);
            // 重算 IP 头校验和（先清零）
            reply[10..12].copy_from_slice(&[0, 0]);
            let ip_cksum = icmp_checksum(&reply[..hlen]);
            reply[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
            // type 0 = Echo Reply，重算 ICMP 校验和（必须对改完 type 的回包算，
            // 不能用请求段——type 差 8×256 会让校验和整体错位）
            reply[hlen] = 0;
            reply[hlen + 2..hlen + 4].copy_from_slice(&[0, 0]);
            let cksum = icmp_checksum(&reply[hlen..total]);
            reply[hlen + 2..hlen + 4].copy_from_slice(&cksum.to_be_bytes());
            Some(reply)
        },
        6 => {
            let packet = Ipv6Packet::new_checked(pkt).ok()?;
            let repr = Ipv6Repr::parse(&packet).ok()?;
            let (proto, hlen) = walk_ipv6_next_header(pkt, packet.header_len(), repr.next_header)?;
            if proto != IpProtocol::Icmpv6 {
                return None;
            }
            if pkt.len() - hlen < 8 {
                return None;
            }
            let icmp = &pkt[hlen..];
            // Echo Request：type 128 / code 0
            if icmp[0] != 128 || icmp[1] != 0 {
                return None;
            }
            let mut reply = pkt.to_vec();
            // 源/目的互换（IPv6 头 8..24 = src，24..40 = dst）
            reply[8..24].copy_from_slice(&pkt[24..40]);
            reply[24..40].copy_from_slice(&pkt[8..24]);
            // type 129 = Echo Reply
            reply[hlen] = 129;
            // 伪首部：回包源/目的 + 上层长度 + NH=58（RFC 4443 §2.3）。
            // 同 v4：必须对改完 type 的回包段算（不能用请求段）。
            reply[hlen + 2..hlen + 4].copy_from_slice(&[0, 0]);
            let mut pseudo = Vec::with_capacity(40 + icmp.len());
            pseudo.extend_from_slice(&reply[8..24]);
            pseudo.extend_from_slice(&reply[24..40]);
            pseudo.extend_from_slice(&(icmp.len() as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 58]);
            pseudo.extend_from_slice(&reply[hlen..]);
            let cksum = icmp_checksum(&pseudo);
            reply[hlen + 2..hlen + 4].copy_from_slice(&cksum.to_be_bytes());
            Some(reply)
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_stack() -> TunNetStack {
        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 24);
        TunNetStack::new(&[local], 1500)
    }

    #[test]
    fn construct_stack() {
        let _stack = make_stack();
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
    fn drain_tx_empty_initially() {
        let mut stack = make_stack();
        let drained = stack.drain_tx();
        assert!(drained.is_empty());
    }

    /// fc9sa：tx 入队即唤醒——driver 出线不再只靠 100ms 定时器。
    #[tokio::test]
    async fn tx_enqueue_wakes_immediately() {
        use std::time::Duration;

        let mut stack = make_stack();
        let wake = stack.tx_wake();

        // 空栈：没有待发送包 ⇒ 无唤醒。
        assert!(
            tokio::time::timeout(Duration::from_millis(20), wake.notified()).await.is_err(),
            "空栈不应产生 tx 唤醒"
        );

        // SYN 到达 ⇒ poll 产生 SYN-ACK 入 tx_queue ⇒ 唤醒必须就绪
        // （旧形态要等 driver 的 100ms 定时器才 drain_tx）。
        let dst = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(93, 184, 216, 34)), 443);
        stack.ensure_tcp_listen(dst).expect("listen socket");
        stack.ingest_rx(make_tcp_packet(
            ([10, 0, 0, 2], 5555),
            ([93, 184, 216, 34], 443),
            TCP_SYN,
            1000,
            0,
        ));
        stack.poll(Instant::now());
        assert_eq!(stack.drain_tx().len(), 1, "SYN-ACK 已入 tx_queue");

        tokio::time::timeout(Duration::from_secs(1), wake.notified())
            .await
            .expect("tx 入队后必须唤醒 driver（不等 100ms 定时器）");
    }

    /// 票 ijn7①：目的组播/广播判定——组播/广播为真，单播为假。
    ///
    /// 覆盖实测中出现的两个真实目的（SSDP `239.255.255.250`、mDNS `ff02::1:3`）
    /// 与受限广播 `255.255.255.255`，以及不应被误伤的单播地址。
    #[test]
    fn multicast_or_broadcast_dst_detection() {
        let v4 = |o: [u8; 4]| IpAddress::Ipv4(Ipv4Address::from(o));
        let v6 = |o: [u8; 16]| IpAddress::Ipv6(Ipv6Address::from(o));

        // 组播（IPv4 224.0.0.0/4 全段 + IPv6 ff00::/8 全段）
        assert!(is_multicast_or_broadcast_dst(&v4([239, 255, 255, 250])), "SSDP 组播");
        assert!(is_multicast_or_broadcast_dst(&v4([224, 0, 0, 0])), "组播下界");
        assert!(is_multicast_or_broadcast_dst(&v4([239, 255, 255, 255])), "组播上界");
        assert!(
            is_multicast_or_broadcast_dst(&v6([
                0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
            ])),
            "mDNS 组播"
        );
        assert!(
            is_multicast_or_broadcast_dst(&v6([0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])),
            "IPv6 组播下界"
        );

        // 受限广播
        assert!(is_multicast_or_broadcast_dst(&v4([255, 255, 255, 255])), "受限广播");

        // 单播不得被误伤（含 223.255.255.255 组播上界之下 / 240.0.0.0 之上）
        assert!(!is_multicast_or_broadcast_dst(&v4([8, 8, 8, 8])), "单播 DNS");
        assert!(!is_multicast_or_broadcast_dst(&v4([223, 255, 255, 255])), "组播下界之下");
        assert!(!is_multicast_or_broadcast_dst(&v4([240, 0, 0, 0])), "组播上界之上");
        assert!(
            !is_multicast_or_broadcast_dst(&v6([
                0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
            ])),
            "链路本地单播"
        );
        assert!(
            !is_multicast_or_broadcast_dst(&v6([
                0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
            ])),
            "全局单播"
        );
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

    fn make_icmp_echo_request() -> Vec<u8> {
        make_icmp_echo_request_of_len(28)
    }

    /// IPv4 + ICMP echo request，`total` 为整包长度（载荷 = total - 28）。
    fn make_icmp_echo_request_of_len(total: usize) -> Vec<u8> {
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45; // version=4, IHL=5
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes()); // total length
        pkt[8] = 64; // TTL
        pkt[9] = 1; // protocol = ICMP
        pkt[12..16].copy_from_slice(&[10, 0, 0, 2]); // src = 外部主机
        pkt[16..20].copy_from_slice(&[10, 0, 0, 1]); // dst = 本地接口地址
        pkt[20] = 8; // ICMP type = Echo Request
        pkt
    }

    /// 票 152：一批（>16 条）echo request 必须全部得到回复——修复前 TX/RX
    /// metadata 只有 16 槽，第 17 条起 `send_slice` 静默失败。
    #[test]
    fn icmp_echo_burst_beyond_sixteen_all_replied() {
        let mut stack = make_stack();
        let burst = 40;
        for _ in 0..burst {
            stack.ingest_rx(make_icmp_echo_request());
        }
        stack.poll(Instant::now());
        stack.process_icmp_echo();
        let replies =
            stack.drain_tx().iter().filter(|p| p.len() >= 28 && p[9] == 1 && p[20] == 0).count();
        assert_eq!(replies, burst, "每个 echo request 都必须有 echo reply（不得静默丢）");
    }

    /// 票 181：ICMP 收发缓冲按 MTU 定容。修复前固定 16 KiB，MTU 20 KiB 的满
    /// 载荷 echo request 会 `recv_slice` 判 Truncated 丢弃。
    #[test]
    fn icmp_echo_buffer_sized_by_mtu() {
        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 24);
        let mtu = 20_000;
        let mut stack = TunNetStack::new(&[local], mtu);
        stack.ingest_rx(make_icmp_echo_request_of_len(mtu));
        stack.poll(Instant::now());
        stack.process_icmp_echo();
        let tx = stack.drain_tx();
        assert_eq!(tx.len(), 1, "满 MTU 的 echo request 必须被回复");
        assert_eq!(tx[0].len(), mtu, "回复与请求同长（整个载荷回显）");
        assert_eq!(tx[0][20], 0, "回复类型必须是 Echo Reply");
    }

    #[test]
    fn icmp_socket_auto_created_and_bound() {
        // new() 自动创建 ICMP socket 并绑定到 ident 0
        let mut stack = make_stack();
        // add_icmp_socket 返回 handle，绑定成功
        let handle = stack.add_icmp_socket(1500);
        // 再次绑定应失败（已绑定）
        let result = stack.icmp_bind(handle);
        assert!(result.is_err(), "re-bind should fail");
    }

    #[test]
    fn ensure_tcp_listen_creates_then_reuses() {
        let mut stack = make_stack();
        let dst = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(93, 184, 216, 34)), 443);
        stack.ensure_tcp_listen(dst).expect("first ensure creates listen");
        assert_eq!(stack.tcp_listens.len(), 1, "one cached listen");
        let first = stack.tcp_listens[&dst].handle;
        stack.ensure_tcp_listen(dst).expect("second ensure reuses");
        assert_eq!(stack.tcp_listens.len(), 1, "still one cached listen");
        assert_eq!(stack.tcp_listens[&dst].handle, first, "same handle reused");
    }
    /// GH #133：SYN 重传（socket 已进入 SYN-RECEIVED）必须复用同一 listen socket，
    /// 重建会打断半握手；老化时刻不因重传刷新，握手仍可完成。
    #[test]
    fn ensure_tcp_listen_reuses_syn_received_socket() {
        let mut stack = make_stack();
        let src = ([10, 0, 0, 2], 5555u16);
        let dst_addr = [93, 184, 216, 34];
        let dst = IpEndpoint::new(
            IpAddress::Ipv4(Ipv4Address::new(dst_addr[0], dst_addr[1], dst_addr[2], dst_addr[3])),
            443,
        );
        stack.ensure_tcp_listen(dst).expect("listen");
        let first = stack.tcp_listens[&dst].handle;
        let created = stack.tcp_listens[&dst].created_nanos;
        stack.ingest_rx(make_tcp_packet(src, (dst_addr, 443), TCP_SYN, 1000, 0));
        stack.poll(Instant::now());
        assert_eq!(
            stack.sockets.get::<tcp::Socket<'static>>(first).state(),
            tcp::State::SynReceived,
            "首包 SYN 后 socket 必须处于半开态（否则本测试空转）"
        );
        let syn_ack_seq =
            stack.drain_tx().iter().find_map(|p| tcp_seq(p)).expect("SYN-ACK with seq");
        let sockets = stack.socket_count();

        // 重传 SYN（与 driver loop 同序：ensure → ingest → poll）。
        stack.ensure_tcp_listen(dst).expect("retransmitted SYN must reuse");
        assert_eq!(stack.tcp_listens[&dst].handle, first, "SYN-RCVD 不得重建 socket");
        assert_eq!(stack.tcp_listens[&dst].created_nanos, created, "重传不刷新老化时刻");
        assert_eq!(stack.socket_count(), sockets, "socket 数不变");
        stack.ingest_rx(make_tcp_packet(src, (dst_addr, 443), TCP_SYN, 1000, 0));
        stack.poll(Instant::now());

        // 半握手未被重建 ⇒ 原 SYN-ACK 的 ACK 仍能完成握手并交付 accept。
        stack.ingest_rx(make_tcp_packet(src, (dst_addr, 443), TCP_ACK, 1001, syn_ack_seq + 1));
        stack.poll(Instant::now());
        assert_eq!(stack.check_tcp_accepts().len(), 1, "同一 socket 完成握手并交付");
    }

    #[test]
    fn ensure_tcp_listen_rejects_port_zero() {
        // smoltcp listen(0) == Err(Unaddressable)，无通配端口监听（票 ipb5）
        let mut stack = make_stack();
        let dst = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(1, 2, 3, 4)), 0);
        let result = stack.ensure_tcp_listen(dst);
        assert!(result.is_err(), "port 0 must be rejected");
        assert!(stack.tcp_listens.is_empty(), "failed ensure must not cache");
    }

    /// 构造 IPv4 + TCP 定长头包（无 payload）；校验和留 0——RX 不校验。
    fn make_tcp_packet(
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

    /// 从 IPv4+TCP 响应（IHL=5）里取 seq——SYN-ACK 的 ISN。
    fn tcp_seq(pkt: &[u8]) -> Option<u32> {
        (pkt.len() >= 40 && pkt[9] == 6)
            .then(|| u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]))
    }

    const TCP_SYN: u8 = 0x02;
    const TCP_ACK: u8 = 0x10;

    /// 触碰进程级 [`TCP_LISTEN_REJECTED_TOTAL`] 的用例串行：该计数是全进程静态，
    /// 并行用例互相递增会打穿「before + N」断言。
    static LISTEN_REJECT_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// 票 2e47r 契约：硬顶触顶即拒（fail-visible + 计数），不再无界增长。
    #[test]
    fn ensure_tcp_listen_rejects_when_cache_full() {
        let _serial =
            LISTEN_REJECT_SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stack = make_stack();
        let before = TCP_LISTEN_REJECTED_TOTAL.load(Ordering::Relaxed);
        for port in 1..=MAX_TCP_LISTENS as u16 {
            let dst = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(1, 2, 3, 4)), port);
            stack.ensure_tcp_listen(dst).expect("within cap");
        }
        assert_eq!(stack.tcp_listens.len(), MAX_TCP_LISTENS);

        let overflow = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(5, 6, 7, 8)), 443);
        let err = stack
            .ensure_tcp_listen(overflow)
            .expect_err("full cache must reject, not silently drop");
        assert!(err.to_string().contains("cache full"), "须显式表明触顶：{err}");
        assert_eq!(stack.tcp_listens.len(), MAX_TCP_LISTENS, "触顶后不得再增长");
        assert!(!stack.tcp_listens.contains_key(&overflow));
        assert_eq!(TCP_LISTEN_REJECTED_TOTAL.load(Ordering::Relaxed), before + 1, "丢弃计数须递增");
    }

    /// 票 #178 验收：SYN 洪水下**半开总体**有界——超过 [`MAX_TCP_LISTENS`] 的目标不再
    /// 建监听槽（与 driver loop 同序：逐包 ensure_listen → ingest → 批尾 poll），且半开槽
    /// 不占已建立连接的准入。
    #[test]
    fn half_open_population_stays_bounded_under_syn_flood() {
        let _serial =
            LISTEN_REJECT_SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stack = make_stack();
        let before = TCP_LISTEN_REJECTED_TOTAL.load(Ordering::Relaxed);
        const OVERFLOW: usize = 88;
        let flood = MAX_TCP_LISTENS + OVERFLOW;
        for i in 0..flood {
            let pkt = make_tcp_packet(
                ([10, 0, 0, 2], 40000),
                ([93, 184, 216, 34], 2000 + i as u16),
                TCP_SYN,
                1000,
                0,
            );
            if let Some(dst) = parse_tcp_syn_dst(&pkt) {
                // 触顶即 Err：与生产一样不中断批处理，只是该 SYN 没有 listener 受理。
                let _ = stack.ensure_tcp_listen(dst);
            }
            stack.ingest_rx(pkt);
        }
        // 排空 RX：每次 poll 至多消化 POLL_RX_BUDGET 包，已受理的 SYN 全部落到 SynReceived。
        for _ in 0..(flood / POLL_RX_BUDGET + 2) {
            stack.poll(Instant::now());
        }
        assert_eq!(stack.tcp_listens.len(), MAX_TCP_LISTENS, "半开监听槽不越过硬顶");
        assert!(
            stack.socket_count() <= MAX_TCP_LISTENS + 1,
            "socket 总数 = 监听槽上限 + 1 只 ICMP，实际 {}",
            stack.socket_count()
        );
        assert!(
            stack.tcp_listens.values().all(|e| {
                stack.sockets.get::<tcp::Socket<'static>>(e.handle).state()
                    != tcp::State::Established
            }),
            "洪水只留半开槽，无一条进入 Established"
        );
        assert_eq!(
            TCP_LISTEN_REJECTED_TOTAL.load(Ordering::Relaxed),
            before + OVERFLOW as u64,
            "越顶的 SYN 逐个计入拒绝"
        );
        assert!(stack.check_tcp_accepts().is_empty(), "半开不产生 accept");
        assert_eq!(stack.established_tcp_gate().active(), 0, "半开槽不占已建立连接准入");
    }

    /// 票 2e47r：未完成握手的条目按建立时刻老化回收（socket 一并释放）。
    #[test]
    fn sweep_tcp_listens_reclaims_idle_entries() {
        let mut stack = make_stack();
        for port in [443u16, 8443, 2053] {
            let dst = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(1, 2, 3, 4)), port);
            stack.ensure_tcp_listen(dst).expect("listen");
        }
        // 未到期：不淘汰。
        assert_eq!(stack.sweep_tcp_listens(crate::inbound::now_nanos()), 0);
        assert_eq!(stack.tcp_listens.len(), 3);
        // 全部过期：清空（含 socket）。
        let future = crate::inbound::now_nanos() + TCP_LISTEN_IDLE_NANOS + 1;
        assert_eq!(stack.sweep_tcp_listens(future), 3);
        assert!(stack.tcp_listens.is_empty());
    }

    /// 票 2e47r：已完成握手的条目不得被老化回收（否则丢真实连接）——它与
    /// `check_tcp_accepts` 在同一个 100ms 定时臂里相邻执行。
    #[test]
    fn sweep_tcp_listens_skips_established_entries() {
        let mut stack = make_stack();
        let src = ([10, 0, 0, 2], 5555u16);
        let dst_addr = [93, 184, 216, 34];
        let dst = IpEndpoint::new(
            IpAddress::Ipv4(Ipv4Address::new(dst_addr[0], dst_addr[1], dst_addr[2], dst_addr[3])),
            443,
        );
        stack.ensure_tcp_listen(dst).expect("listen");
        stack.ingest_rx(make_tcp_packet(src, (dst_addr, 443), TCP_SYN, 1000, 0));
        stack.poll(Instant::now());
        let syn_ack_seq =
            stack.drain_tx().iter().find_map(|p| tcp_seq(p)).expect("SYN-ACK with seq");
        stack.ingest_rx(make_tcp_packet(src, (dst_addr, 443), TCP_ACK, 1001, syn_ack_seq + 1));
        stack.poll(Instant::now());

        // 强制过期：Established 条目仍在表内（等 check_tcp_accepts 收走）。
        let future = crate::inbound::now_nanos() + TCP_LISTEN_IDLE_NANOS + 1;
        assert_eq!(stack.sweep_tcp_listens(future), 0, "Established 不得被老化回收");
        assert_eq!(stack.tcp_listens.len(), 1);
        assert_eq!(stack.check_tcp_accepts().len(), 1, "连接必须照常交付 accept");
        assert!(stack.tcp_listens.is_empty(), "accept 后条目摘除");
    }

    /// bd ndn15：重建分支必须连旧 listen socket 一起摘除。
    ///
    /// 触发面：同 dst 的 socket 已 Established（`check_tcp_accepts` 尚未收走）或
    /// 已失效时再来一个 SYN → 旧实现只摘 `tcp_listens` 条目，socket 留在
    /// `SocketSet` 里永久占住收发缓冲。断言 socket 总数不随重建增长。
    #[test]
    fn ensure_tcp_listen_rebuild_drops_old_socket() {
        let mut stack = make_stack();
        let src = ([10, 0, 0, 2], 5555u16);
        let dst_addr = [93, 184, 216, 34];
        let dst = IpEndpoint::new(
            IpAddress::Ipv4(Ipv4Address::new(dst_addr[0], dst_addr[1], dst_addr[2], dst_addr[3])),
            443,
        );
        stack.ensure_tcp_listen(dst).expect("listen");
        // 握手到 Established（= 重建分支的触发态）。
        stack.ingest_rx(make_tcp_packet(src, (dst_addr, 443), TCP_SYN, 1000, 0));
        stack.poll(Instant::now());
        let syn_ack_seq =
            stack.drain_tx().iter().find_map(|p| tcp_seq(p)).expect("SYN-ACK with seq");
        stack.ingest_rx(make_tcp_packet(src, (dst_addr, 443), TCP_ACK, 1001, syn_ack_seq + 1));
        stack.poll(Instant::now());
        let before = stack.sockets.iter().count();

        stack.ensure_tcp_listen(dst).expect("rebuild");
        assert_eq!(stack.sockets.iter().count(), before, "重建后不得残留旧 listen socket");
        assert_eq!(stack.tcp_listens.len(), 1, "新 listen 入缓存");
        let handle = stack.tcp_listens[&dst].handle;
        assert_eq!(
            stack.sockets.get_mut::<tcp::Socket<'static>>(handle).state(),
            tcp::State::Listen,
            "重建出的 socket 须在 Listen"
        );
    }

    #[test]
    fn check_tcp_accepts_empty_when_listening() {
        // Listen 状态（无连接）下 check_tcp_accepts 应返回空
        let mut stack = make_stack();
        let dst = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(1, 2, 3, 4)), 443);
        stack.ensure_tcp_listen(dst).expect("listen");
        stack.poll(Instant::now());
        assert!(stack.check_tcp_accepts().is_empty());
    }

    /// 完整三次握手：ensure listen → SYN → SYN-ACK → ACK，socket 进入 Established。
    fn complete_handshake(
        stack: &mut TunNetStack,
        src: ([u8; 4], u16),
        dst: ([u8; 4], u16),
        listen_port: u16,
    ) {
        let dst_ep = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::from_octets(dst.0)), listen_port);
        stack.ensure_tcp_listen(dst_ep).expect("listen");
        // 清掉上一轮残留（如被拒连接的 RST），只认本轮 SYN-ACK。
        let _ = stack.drain_tx();
        stack.ingest_rx(make_tcp_packet(src, (dst.0, listen_port), TCP_SYN, 1000, 0));
        stack.poll(Instant::now());
        let syn_ack_seq = stack
            .drain_tx()
            .iter()
            .find(|p| p.len() >= 40 && p[9] == 6 && (p[33] & 0x12) == 0x12)
            .map(|p| tcp_seq(p).expect("len checked above"))
            .expect("SYN-ACK with seq");
        stack.ingest_rx(make_tcp_packet(src, (dst.0, listen_port), TCP_ACK, 1001, syn_ack_seq + 1));
        stack.poll(Instant::now());
    }

    /// 票 #178：已建立连接有独立的硬上限，与半开监听表互不挤占。
    ///
    /// 触顶的已建立连接被 RST 回收（不交付、socket 不残留），配额随 permit Drop
    /// 归还后恢复准入——覆盖 relay 结束/取消路径的释放语义。
    #[test]
    fn established_tcp_cap_is_separate_from_listen_cap() {
        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 24);
        let mut stack = TunNetStack::with_established_limit(&[local], 1500, 1);
        let a_dst = [93, 184, 216, 34];
        let b_dst = [93, 184, 216, 35];

        // 连接 A 握手成功并占用唯一配额。
        complete_handshake(&mut stack, ([10, 0, 0, 2], 50001), (a_dst, 443), 443);
        let accepted = stack.check_tcp_accepts();
        assert_eq!(accepted.len(), 1);
        let handle_a = accepted[0].handle;
        let gate = stack.established_tcp_gate();
        assert_eq!((gate.active(), gate.rejected()), (1, 0));
        assert!(stack.tcp_listens.is_empty(), "accept 后监听槽位摘除，与 established 配额独立");

        // 连接 B 握手成功，但 established 已满 ⇒ 拒绝交付。
        complete_handshake(&mut stack, ([10, 0, 0, 2], 50002), (b_dst, 443), 443);
        let before_sockets = stack.socket_count();
        assert!(stack.check_tcp_accepts().is_empty(), "触顶的连接不得交付");
        let gate = stack.established_tcp_gate();
        assert_eq!((gate.active(), gate.rejected()), (1, 1), "在账不变、拒绝计数 +1");
        assert_eq!(stack.socket_count(), before_sockets - 1, "被拒连接的 socket 已摘除");
        assert!(stack.tcp_listens.is_empty(), "监听表上限只数未握手槽位");
        // 被拒连接在线上收到 RST（对端见 connection reset，不是静默黑洞）。
        assert!(
            stack.drain_tx().iter().any(|p| {
                p.len() >= 40
                    && p[9] == 6
                    && (p[33] & 0x04) != 0
                    && u16::from_be_bytes([p[22], p[23]]) == 50002
            }),
            "触顶连接必须被回 RST"
        );
        // 已有连接不受影响：socket 仍在表中且保持 Established。
        assert_eq!(
            stack.with_tcp_socket(handle_a, |s| s.state()),
            tcp::State::Established,
            "触顶只拒新连接，不动已有连接"
        );

        // permit Drop（relay 结束/任务取消）归还配额 ⇒ 恢复准入。
        drop(accepted);
        assert_eq!(stack.established_tcp_gate().active(), 0);
        complete_handshake(&mut stack, ([10, 0, 0, 2], 50003), (b_dst, 443), 443);
        assert_eq!(stack.check_tcp_accepts().len(), 1, "配额归还后恢复准入");
    }

    /// 票 #178 验收：连接洪水下**已建立总体**有界——上限 4 的栈连做 40 次完整握手，
    /// 至多 4 条在账、其余被拒且 socket 不残留；已交付连接全程保持 Established。
    #[test]
    fn established_population_stays_bounded_under_connection_flood() {
        const LIMIT: usize = 4;
        const FLOOD: u32 = 40;
        let local = IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 24);
        let mut stack = TunNetStack::with_established_limit(&[local], 1500, LIMIT);
        let dst = [93, 184, 216, 34];

        let mut held = Vec::new();
        for i in 0..FLOOD {
            complete_handshake(&mut stack, ([10, 0, 0, 2], 51000 + i as u16), (dst, 443), 443);
            held.extend(stack.check_tcp_accepts());
        }
        assert_eq!(held.len(), LIMIT, "上限 {LIMIT}：只有前 {LIMIT} 条被交付");
        let gate = stack.established_tcp_gate();
        assert_eq!((gate.active(), gate.rejected()), (LIMIT, (FLOOD as usize - LIMIT) as u64));
        // 1 只 ICMP socket + LIMIT 条已建立；被拒的连接 socket 全部摘除（不残留缓冲）。
        assert_eq!(stack.socket_count(), 1 + LIMIT, "被拒连接不得残留 socket");
        assert!(
            held.iter().all(|e| {
                stack.with_tcp_socket(e.handle, |s| s.state()) == tcp::State::Established
            }),
            "洪水与拒绝都不动已交付的连接"
        );

        // 全部许可归还（relay 结束）后在账归零、准入恢复。
        drop(held);
        assert_eq!(stack.established_tcp_gate().active(), 0);
        complete_handshake(&mut stack, ([10, 0, 0, 2], 59999), (dst, 443), 443);
        assert_eq!(stack.check_tcp_accepts().len(), 1, "许可归还后恢复准入");
    }

    #[test]
    fn udp_bind_succeeds_on_closed_socket() {
        let mut stack = make_stack();
        let handle = stack.add_udp_socket();
        let result = stack.udp_bind(handle, 53);
        assert!(result.is_ok(), "udp_bind failed: {:?}", result.err());
    }

    #[test]
    fn udp_recv_returns_none_when_empty() {
        let mut stack = make_stack();
        let handle = stack.add_udp_socket();
        stack.udp_bind(handle, 53).expect("bind");
        stack.poll(Instant::now());
        let event = stack.udp_recv(handle);
        assert!(event.is_none());
    }

    #[test]
    fn icmp_echo_request_delivered_to_socket() {
        // ICMP echo request 应被 smoltcp 协议栈接收并放入 ICMP socket 的 rx 缓冲
        // （smoltcp 不自动回复 echo request，仅传递到 bound ICMP socket）
        let mut stack = make_stack();
        let pkt = make_icmp_echo_request();
        stack.ingest_rx(pkt);
        stack.poll(Instant::now());
        // poll 后 TX 可能为空（无自动回复），也可能有非 ICMP 包
        let _tx = stack.drain_tx();
    }

    #[test]
    fn icmp_echo_reply_generated() {
        // ICMP echo request → process_icmp_echo → TX 应含 echo reply
        let mut stack = make_stack();
        let pkt = make_icmp_echo_request();
        stack.ingest_rx(pkt);
        stack.poll(Instant::now());
        stack.process_icmp_echo();
        let tx = stack.drain_tx();
        // 至少有一个 TX 包（echo reply IP 包）
        assert!(!tx.is_empty(), "no echo reply generated");
        // 检查第一个 TX 包是 IPv4 ICMP echo reply
        let reply = &tx[0];
        assert!(reply.len() >= 28, "reply too short: {}", reply.len());
        assert_eq!(reply[0] >> 4, 4, "not IPv4");
        assert_eq!(reply[9], 1, "protocol not ICMP");
        assert_eq!(reply[20], 0, "ICMP type not Echo Reply (0)");
    }

    // ===== parse_udp_packet / build_udp_response（bd 9wc） =====

    fn make_ipv4_udp_packet(
        src_ip: [u8; 4],
        src_port: u16,
        dst_ip: [u8; 4],
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        // IPv4 header (20) + UDP header (8) + payload
        let total = 20 + 8 + payload.len();
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45; // version=4, IHL=5
        pkt[1] = 0;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[4..6].copy_from_slice(&0u16.to_be_bytes()); // ident
        pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // flags=DF, frag_off=0
        pkt[8] = 64; // TTL
        pkt[9] = 17; // protocol = UDP
        pkt[10..12].copy_from_slice(&0u16.to_be_bytes()); // checksum (ignored by parser)
        pkt[12..16].copy_from_slice(&src_ip);
        pkt[16..20].copy_from_slice(&dst_ip);
        // UDP header
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        pkt[26..28].copy_from_slice(&0u16.to_be_bytes()); // UDP checksum (0 = disabled)
        // payload
        pkt[28..].copy_from_slice(payload);
        pkt
    }

    #[test]
    fn parse_udp_packet_ipv4_extracts_4tuple_and_payload() {
        let pkt = make_ipv4_udp_packet([10, 0, 0, 2], 12345, [8, 8, 8, 8], 53, b"hello");
        let (meta, payload) = parse_udp_packet(&pkt).expect("parse udp ipv4");
        assert_eq!(meta.src.addr, IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 2)));
        assert_eq!(meta.src.port, 12345);
        assert_eq!(meta.dst.addr, IpAddress::Ipv4(Ipv4Address::new(8, 8, 8, 8)));
        assert_eq!(meta.dst.port, 53);
        assert_eq!(payload, b"hello");
    }

    #[test]
    fn parse_udp_packet_returns_none_for_tcp() {
        // 同样的 IPv4 header 但 protocol=TCP (6)
        let mut pkt = make_ipv4_udp_packet([10, 0, 0, 2], 12345, [8, 8, 8, 8], 53, b"hello");
        pkt[9] = 6; // TCP
        assert!(parse_udp_packet(&pkt).is_none());
    }

    #[test]
    fn parse_udp_packet_returns_none_for_truncated() {
        // 截断：total length 报 50 但 buffer 只 20
        let mut pkt = make_ipv4_udp_packet([10, 0, 0, 2], 12345, [8, 8, 8, 8], 53, b"hello");
        pkt[2..4].copy_from_slice(&50u16.to_be_bytes());
        assert!(parse_udp_packet(&pkt).is_none());
    }

    #[test]
    fn parse_udp_packet_returns_none_for_empty() {
        assert!(parse_udp_packet(&[]).is_none());
    }

    // ===== 入站地址过滤（GH #148 / bd 11xg0） =====

    fn v4_addr(o: [u8; 4]) -> IpAddress {
        IpAddress::Ipv4(Ipv4Address::new(o[0], o[1], o[2], o[3]))
    }

    fn v6_addr(o: [u8; 16]) -> IpAddress {
        IpAddress::Ipv6(Ipv6Address::from(u128::from_be_bytes(o)))
    }

    /// Go `stack.input` 的四条入站规则（4-in-6 → 回环 → 未指定目的 → 组播源）。
    #[test]
    fn ingress_addr_filter_rejects_prohibited_addresses() {
        let unicast4 = v4_addr([8, 8, 8, 8]);
        let unicast6 = v6_addr([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        // 组播源
        assert_eq!(
            ingress_addr_reject_reason(v4_addr([239, 255, 255, 250]), unicast4),
            Some(IngressReject::MulticastSrc)
        );
        assert_eq!(
            ingress_addr_reject_reason(
                v6_addr([0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                unicast6
            ),
            Some(IngressReject::MulticastSrc)
        );
        // 回环源 / 回环目的
        assert_eq!(
            ingress_addr_reject_reason(v4_addr([127, 0, 0, 1]), unicast4),
            Some(IngressReject::Loopback)
        );
        assert_eq!(
            ingress_addr_reject_reason(unicast4, v4_addr([127, 1, 2, 3])),
            Some(IngressReject::Loopback)
        );
        let loopback6 = v6_addr([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(ingress_addr_reject_reason(loopback6, unicast6), Some(IngressReject::Loopback));
        assert_eq!(ingress_addr_reject_reason(unicast6, loopback6), Some(IngressReject::Loopback));
        // 未指定目的
        assert_eq!(
            ingress_addr_reject_reason(unicast4, v4_addr([0, 0, 0, 0])),
            Some(IngressReject::UnspecifiedDst)
        );
        assert_eq!(
            ingress_addr_reject_reason(unicast6, v6_addr([0; 16])),
            Some(IngressReject::UnspecifiedDst)
        );
        // IPv4-mapped IPv6：源/目的都拒（不按归一后的 v4 放行）
        let mapped = v6_addr([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 8, 8, 8, 8]);
        assert_eq!(
            ingress_addr_reject_reason(mapped, unicast6),
            Some(IngressReject::Ipv4MappedIpv6)
        );
        assert_eq!(
            ingress_addr_reject_reason(unicast6, mapped),
            Some(IngressReject::Ipv4MappedIpv6)
        );
    }

    /// 正常单播照常接受；目的组播/广播不在此过滤（SSDP/mDNS 目的地归 relay gate）。
    #[test]
    fn ingress_addr_filter_accepts_ordinary_unicast() {
        let v4_src = v4_addr([10, 0, 0, 2]);
        assert_eq!(ingress_addr_reject_reason(v4_src, v4_addr([8, 8, 8, 8])), None);
        let v6_src = v6_addr([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let v6_dst = v6_addr([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(ingress_addr_reject_reason(v6_src, v6_dst), None);
        assert_eq!(ingress_addr_reject_reason(v4_src, v4_addr([239, 255, 255, 250])), None);
        assert_eq!(ingress_addr_reject_reason(v4_src, v4_addr([255, 255, 255, 255])), None);
        assert_eq!(
            ingress_addr_reject_reason(
                v6_src,
                v6_addr([0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3])
            ),
            None
        );
    }

    /// 原始 IP 头读取（driver loop 的逐包入口）：只认固定偏移，畸形包不拒。
    #[test]
    fn raw_packet_ingress_filter_reads_fixed_offsets() {
        let multicast_src = make_ipv4_udp_packet([224, 0, 0, 1], 5000, [8, 8, 8, 8], 53, b"x");
        assert_eq!(packet_ingress_reject_reason(&multicast_src), Some(IngressReject::MulticastSrc));
        let loopback_dst6 = make_ipv6_tcp_packet(
            Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
            40000,
            Ipv6Address::new(0, 0, 0, 0, 0, 0, 0, 1),
            443,
            0x02,
        );
        assert_eq!(packet_ingress_reject_reason(&loopback_dst6), Some(IngressReject::Loopback));
        assert_eq!(packet_ingress_reject_reason(&[0x45; 10]), None, "过短包不拒（交后续解析）");
        assert_eq!(packet_ingress_reject_reason(&[]), None);
    }

    /// UDP 解析入口自带过滤：被拒地址返回 None，正常单播照常解析。
    #[test]
    fn parse_udp_packet_applies_ingress_filter() {
        let ok = make_ipv4_udp_packet([192, 168, 1, 10], 5000, [8, 8, 8, 8], 53, b"x");
        assert!(parse_udp_packet(&ok).is_some(), "正常单播不得误伤");
        for (src, dst) in [
            ([224, 0, 0, 1], [8, 8, 8, 8]),      // 组播源
            ([127, 0, 0, 1], [8, 8, 8, 8]),      // 回环源
            ([192, 168, 1, 10], [127, 0, 0, 1]), // 回环目的
            ([192, 168, 1, 10], [0, 0, 0, 0]),   // 未指定目的
        ] {
            let pkt = make_ipv4_udp_packet(src, 5000, dst, 53, b"x");
            assert!(parse_udp_packet(&pkt).is_none(), "src={src:?} dst={dst:?} 必须被拒");
        }
    }

    /// TCP SYN 预解析入口自带过滤：被拒地址不分配惰性 listen。
    #[test]
    fn parse_tcp_syn_dst_applies_ingress_filter() {
        let ok = make_ipv4_tcp_packet([10, 0, 0, 2], 40000, [93, 184, 216, 34], 443, 1000, 0, 0x02);
        assert!(parse_tcp_syn_dst(&ok).is_some(), "正常单播 SYN 不得误伤");
        let loopback_src =
            make_ipv4_tcp_packet([127, 0, 0, 1], 40000, [93, 184, 216, 34], 443, 1000, 0, 0x02);
        assert!(parse_tcp_syn_dst(&loopback_src).is_none(), "回环源 SYN 必须被拒");
        let loopback_dst =
            make_ipv4_tcp_packet([10, 0, 0, 2], 40000, [127, 0, 0, 1], 443, 1000, 0, 0x02);
        assert!(parse_tcp_syn_dst(&loopback_dst).is_none(), "回环目的 SYN 必须被拒");
        let mapped_src = Ipv6Address::from(u128::from_be_bytes([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 2,
        ]));
        let dst6 = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let mapped = make_ipv6_tcp_packet(mapped_src, 40000, dst6, 443, 0x02);
        assert!(parse_tcp_syn_dst(&mapped).is_none(), "4-in-6 源 SYN 必须被拒");
    }

    /// ICMP echo 入口自带过滤：回环/组播源的 echo request 不回 reply。
    #[test]
    fn icmp_echo_applies_ingress_filter() {
        for src in [[127, 0, 0, 1], [224, 0, 0, 1]] {
            let mut stack = make_stack();
            let mut pkt = make_icmp_echo_request();
            pkt[12..16].copy_from_slice(&src);
            stack.ingest_rx(pkt);
            stack.poll(Instant::now());
            stack.process_icmp_echo();
            let replies = stack
                .drain_tx()
                .iter()
                .filter(|p| p.len() >= 28 && p[9] == 1 && p[20] == 0)
                .count();
            assert_eq!(replies, 0, "src={src:?} 的 echo request 必须被拒（不回 reply）");
        }
    }

    #[test]
    fn build_udp_response_ipv4_roundtrip() {
        // 构造包 → 解析 → 用 build_udp_response 构造响应 → 再解析响应验证 src/dst 交换
        let req = make_ipv4_udp_packet([10, 0, 0, 2], 12345, [8, 8, 8, 8], 53, b"dns-query");
        let (req_meta, req_payload) = parse_udp_packet(&req).expect("parse req");
        assert_eq!(req_payload, b"dns-query");

        let replies = build_udp_response(
            req_meta.dst.addr,
            req_meta.dst.port,
            req_meta.src.addr,
            req_meta.src.port,
            req_payload,
            1500,
        )
        .expect("same-family build");
        assert_eq!(replies.len(), 1, "≤MTU 的包不分片");
        let reply = &replies[0];
        let (resp_meta, resp_payload) = parse_udp_packet(reply).expect("parse resp");
        // 响应的 src 应是请求的 dst；响应的 dst 应是请求的 src
        assert_eq!(resp_meta.src.addr, req_meta.dst.addr);
        assert_eq!(resp_meta.src.port, req_meta.dst.port);
        assert_eq!(resp_meta.dst.addr, req_meta.src.addr);
        assert_eq!(resp_meta.dst.port, req_meta.src.port);
        assert_eq!(resp_payload, b"dns-query");
        // AI10：IP 头校验和必须真实有效——Linux ip_rcv 强验，全零/坏和包直接丢弃
        // （真机实证：ignored() 装包 → tcpdump `bad cksum 0` → dig 经 TUN 永远超时）
        let resp_ip = Ipv4Packet::new_checked(&reply[..]).expect("re-parse resp IPv4");
        assert!(
            resp_ip.verify_checksum(),
            "IPv4 header checksum must verify (zero cksum is dropped by kernel ip_rcv)"
        );
    }

    #[test]
    fn build_udp_response_ipv6() {
        // 构造 IPv6 + UDP 包（简化版：只用 Ipv6Repr emit 路径）
        let s6 = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
        let d6 = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let replies = build_udp_response(
            IpAddress::Ipv6(s6),
            53,
            IpAddress::Ipv6(d6),
            33333,
            b"v6-payload",
            1500,
        )
        .expect("same-family build");
        assert_eq!(replies.len(), 1, "≤MTU 的包不分片");
        let reply = &replies[0];
        assert!(reply[0] >> 4 == 6, "not IPv6");
        let (meta, payload) = parse_udp_packet(reply).expect("parse v6 reply");
        assert_eq!(meta.src.addr, IpAddress::Ipv6(s6));
        assert_eq!(meta.dst.addr, IpAddress::Ipv6(d6));
        assert_eq!(meta.src.port, 53);
        assert_eq!(meta.dst.port, 33333);
        assert_eq!(payload, b"v6-payload");
        // AI10：IPv6 UDP checksum 强制（RFC 2460），全零非法、内核必丢
        let udp_pkt = UdpPacket::new_checked(&reply[40..]).expect("re-parse resp UDP");
        assert_ne!(
            udp_pkt.checksum(),
            0,
            "IPv6 UDP checksum is mandatory, zero is invalid and dropped"
        );
    }

    /// 票 x1fz：src/dst 家族不匹配必须降级为错误（调用方丢包），不得 panic。
    /// Go 同位：proxy/tun/stack.go:347-351 sendUDP `srcIP.Is4() != dstIP.Is4()`
    /// → 返回 error 丢包。
    #[test]
    fn build_udp_response_family_mismatch_returns_none() {
        let v4 = IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 2));
        let v6 = IpAddress::Ipv6(Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        // v4 客户端会话收到 v6 上游响应 / 反向，两个方向都必须拒绝
        assert_eq!(
            build_udp_response(v4, 12345, v6, 443, b"x", 1500),
            Err(UdpReplyError::FamilyMismatch)
        );
        assert_eq!(
            build_udp_response(v6, 443, v4, 12345, b"x", 1500),
            Err(UdpReplyError::FamilyMismatch)
        );
    }

    /// 票 182：超 MTU 的 IPv4 UDP 回复按 Go `writeFragments` 语义分片——每片
    /// ≤MTU、偏移连续、仅末片 MF=0、每片头校验和有效；重组体 = UDP 头 + payload，
    /// UDP 校验和覆盖整段。
    #[test]
    fn build_udp_response_ipv4_fragments_above_mtu() {
        let src = Ipv4Address::new(8, 8, 8, 8);
        let dst = Ipv4Address::new(10, 0, 0, 2);
        let payload = vec![0xABu8; 4000];
        let frags = build_udp_response(
            IpAddress::Ipv4(src),
            53,
            IpAddress::Ipv4(dst),
            33333,
            &payload,
            1500,
        )
        .expect("same-family build");
        assert!(frags.len() > 1, "4000 字节 payload 必须分片");
        let mut body = Vec::new();
        let mut next_offset = 0u16;
        for (i, frag) in frags.iter().enumerate() {
            assert!(frag.len() <= 1500, "分片 {} 超过 MTU：{}", i, frag.len());
            let ip = Ipv4Packet::new_checked(&frag[..]).expect("parse fragment");
            assert!(ip.verify_checksum(), "分片 {i} IPv4 头校验和必须有效");
            assert_eq!(usize::from(ip.total_len()), frag.len());
            // smoltcp 的 frag_offset 单位是字节（不是 8 字节偏移单位）
            assert_eq!(ip.frag_offset(), next_offset, "分片 {i} 偏移必须连续");
            assert_eq!(ip.frag_offset() % 8, 0, "分片 {i} 偏移按 8 字节对齐");
            assert_eq!(ip.more_frags(), i + 1 < frags.len(), "仅末片 MF=0");
            next_offset += u16::try_from(ip.payload().len()).expect("offset fits");
            body.extend_from_slice(ip.payload());
        }
        assert_eq!(body.len(), 8 + payload.len(), "重组体 = UDP 头 + payload");
        let udp = UdpPacket::new_checked(&body[..]).expect("reassembled UDP");
        assert_eq!(udp.src_port(), 53);
        assert_eq!(udp.dst_port(), 33333);
        assert_eq!(usize::from(udp.len()), 8 + payload.len(), "UDP 长度字段是整段长");
        assert!(
            udp.verify_checksum(&IpAddress::Ipv4(src), &IpAddress::Ipv4(dst)),
            "UDP 校验和必须覆盖整段（分片后仍可验）"
        );
        assert_eq!(&body[8..], &payload[..]);
    }

    /// 票 182：IPv6 超 MTU 回复用 Fragment 头分片，基础头 next_header=44。
    #[test]
    fn build_udp_response_ipv6_fragments_above_mtu() {
        let src = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
        let dst = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let payload = vec![0x5Au8; 4000];
        let frags = build_udp_response(
            IpAddress::Ipv6(src),
            53,
            IpAddress::Ipv6(dst),
            33333,
            &payload,
            1280,
        )
        .expect("same-family build");
        assert!(frags.len() > 1, "4000 字节 payload 必须分片");
        let ident = u32::from_be_bytes([frags[0][44], frags[0][45], frags[0][46], frags[0][47]]);
        let mut body = Vec::new();
        let mut next_offset = 0u16;
        for (i, frag) in frags.iter().enumerate() {
            assert!(frag.len() <= 1280, "分片 {} 超过 MTU：{}", i, frag.len());
            let ip = Ipv6Packet::new_checked(&frag[..]).expect("parse fragment");
            assert_eq!(ip.next_header(), IpProtocol::Ipv6Frag);
            assert_eq!(usize::from(ip.payload_len()), frag.len() - 40);
            assert_eq!(frag[40], u8::from(IpProtocol::Udp), "Fragment 头指向 UDP");
            let field = u16::from_be_bytes([frag[42], frag[43]]);
            assert_eq!((field >> 3) * 8, next_offset, "分片 {i} 偏移必须连续（字节）");
            assert_eq!(field & 1 == 1, i + 1 < frags.len(), "仅末片 M=0");
            assert_eq!(
                u32::from_be_bytes([frag[44], frag[45], frag[46], frag[47]]),
                ident,
                "同一包的分片 ident 一致"
            );
            next_offset += u16::try_from(frag.len() - 48).expect("offset fits");
            body.extend_from_slice(&frag[48..]);
        }
        assert_eq!(body.len(), 8 + payload.len(), "重组体 = UDP 头 + payload");
        let udp = UdpPacket::new_checked(&body[..]).expect("reassembled UDP");
        assert_eq!(usize::from(udp.len()), 8 + payload.len());
        assert!(
            udp.verify_checksum(&IpAddress::Ipv6(src), &IpAddress::Ipv6(dst)),
            "IPv6 UDP 校验和必须覆盖整段"
        );
        assert_eq!(&body[8..], &payload[..]);
    }

    /// 票 182：payload 超出 IP 长度上界 / MTU 容不下分片头时显式拒绝。
    #[test]
    fn build_udp_response_rejects_oversize_and_tiny_mtu() {
        let v4 = IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 2));
        let big = vec![0u8; 65_535];
        assert_eq!(
            build_udp_response(v4, 1, v4, 2, &big, 1500),
            Err(UdpReplyError::PayloadTooLarge)
        );
        assert_eq!(
            build_udp_response(v4, 1, v4, 2, &[0u8; 32], 27),
            Err(UdpReplyError::MtuTooSmall)
        );
    }

    // ===== parse_tcp_syn_dst（bd ipb5） =====

    /// 构造测试用 IPv4+TCP 包（无校验和——VirtualDevice caps 全 ignored）。
    fn make_ipv4_tcp_packet(
        src_ip: [u8; 4],
        src_port: u16,
        dst_ip: [u8; 4],
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
    ) -> Vec<u8> {
        let total = 20 + 20;
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&src_ip);
        pkt[16..20].copy_from_slice(&dst_ip);
        let tcp = &mut pkt[20..];
        tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[12] = 5 << 4; // data offset = 5（20 字节头）
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&0xFFFFu16.to_be_bytes()); // window
        pkt
    }

    /// 构造测试用 IPv6+TCP 包（无扩展头）。
    fn make_ipv6_tcp_packet(
        src: Ipv6Address,
        src_port: u16,
        dst: Ipv6Address,
        dst_port: u16,
        flags: u8,
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; 40 + 20];
        pkt[0] = 0x60; // version 6
        pkt[4..6].copy_from_slice(&20u16.to_be_bytes()); // payload len
        pkt[6] = 6; // next header = TCP
        pkt[7] = 64; // hop limit
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        let tcp = &mut pkt[40..];
        tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = flags;
        pkt
    }

    #[test]
    fn parse_tcp_syn_dst_ipv4_extracts_dst() {
        let pkt = make_ipv4_tcp_packet(
            [10, 0, 0, 2],
            40000,
            [93, 184, 216, 34],
            443,
            1000,
            0,
            0x02, // SYN
        );
        let dst = parse_tcp_syn_dst(&pkt).expect("parse SYN");
        assert_eq!(dst.addr, IpAddress::Ipv4(Ipv4Address::new(93, 184, 216, 34)));
        assert_eq!(dst.port, 443);
    }

    #[test]
    fn parse_tcp_syn_dst_ipv6_extracts_dst() {
        let s6 = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
        let d6 = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let pkt = make_ipv6_tcp_packet(s6, 40000, d6, 8080, 0x02);
        let dst = parse_tcp_syn_dst(&pkt).expect("parse SYN v6");
        assert_eq!(dst.addr, IpAddress::Ipv6(d6));
        assert_eq!(dst.port, 8080);
    }

    #[test]
    fn parse_tcp_syn_dst_returns_none_for_ack_and_synack() {
        // 纯 ACK（0x10）与 SYN-ACK（0x12）都不触发注册
        let ack = make_ipv4_tcp_packet([10, 0, 0, 2], 40000, [1, 2, 3, 4], 443, 1001, 2000, 0x10);
        assert!(parse_tcp_syn_dst(&ack).is_none());
        let synack =
            make_ipv4_tcp_packet([10, 0, 0, 2], 40000, [1, 2, 3, 4], 443, 1000, 2000, 0x12);
        assert!(parse_tcp_syn_dst(&synack).is_none());
    }

    #[test]
    fn parse_tcp_syn_dst_returns_none_for_udp() {
        let pkt = make_ipv4_udp_packet([10, 0, 0, 2], 12345, [8, 8, 8, 8], 53, b"hello");
        assert!(parse_tcp_syn_dst(&pkt).is_none());
    }

    #[test]
    fn parse_tcp_syn_dst_returns_none_for_truncated() {
        // TCP 头被截断到 < 20 字节
        let mut pkt = make_ipv4_tcp_packet([10, 0, 0, 2], 40000, [1, 2, 3, 4], 443, 1000, 0, 0x02);
        pkt.truncate(30); // IP 头 20 + TCP 头 10
        assert!(parse_tcp_syn_dst(&pkt).is_none());
    }

    // ===== GH #146：SYN 候选校验（只认纯 SYN）=====

    #[test]
    fn syn_dst_rejects_syn_rst_and_syn_fin() {
        // SYN+RST / SYN+FIN 洪泛不得占满惰性 listen 表
        let rst = make_ipv4_tcp_packet([10, 0, 0, 2], 40000, [1, 2, 3, 4], 443, 1000, 0, 0x06);
        assert!(parse_tcp_syn_dst(&rst).is_none(), "SYN+RST");
        let fin = make_ipv4_tcp_packet([10, 0, 0, 2], 40000, [1, 2, 3, 4], 443, 1000, 0, 0x03);
        assert!(parse_tcp_syn_dst(&fin).is_none(), "SYN+FIN");
        // data offset < 5（malformed）与超段长同样拒，且不得占监听表。
        let mut bad_offset =
            make_ipv4_tcp_packet([10, 0, 0, 2], 40000, [1, 2, 3, 4], 443, 1000, 0, 0x02);
        bad_offset[20 + 12] = 4 << 4;
        assert!(parse_tcp_syn_dst(&bad_offset).is_none(), "data offset < 5");
        let mut past_end =
            make_ipv4_tcp_packet([10, 0, 0, 2], 40000, [1, 2, 3, 4], 443, 1000, 0, 0x02);
        past_end[20 + 12] = 6 << 4;
        assert!(parse_tcp_syn_dst(&past_end).is_none(), "data offset past segment");
        // 纯 SYN（含合法 options，data offset 6 且段长足够）仍放行
        let syn = make_ipv4_tcp_packet([10, 0, 0, 2], 40000, [1, 2, 3, 4], 443, 1000, 0, 0x02);
        assert!(parse_tcp_syn_dst(&syn).is_some());
        let mut with_opts =
            make_ipv4_tcp_packet([10, 0, 0, 2], 40000, [1, 2, 3, 4], 443, 1000, 0, 0x02);
        with_opts[2..4].copy_from_slice(&44u16.to_be_bytes());
        with_opts.resize(44, 0);
        with_opts[20 + 12] = 6 << 4;
        assert!(parse_tcp_syn_dst(&with_opts).is_some(), "valid SYN options");
        // 畸形 SYN 不增长 listen 缓存/socket 计数。
        let mut stack = make_stack();
        let before = stack.socket_count();
        assert!(
            stack
                .ensure_tcp_listen(IpEndpoint::new(
                    IpAddress::Ipv4(Ipv4Address::new(1, 2, 3, 4)),
                    0
                ))
                .is_err()
        );
        assert_eq!(stack.socket_count(), before, "rejected setup must roll back");
    }

    // ===== GH #135：listen 失败摘除刚分配的 socket =====

    #[test]
    fn failed_listen_removes_newly_allocated_socket() {
        let mut stack = make_stack();
        let before = stack.socket_count();
        // port 0：smoltcp listen 拒绝（Unaddressable）；重复失败必须有界（不得每次泄漏）
        for _ in 0..16 {
            let err = stack.ensure_tcp_listen(IpEndpoint::new(
                IpAddress::Ipv4(Ipv4Address::new(1, 2, 3, 4)),
                0,
            ));
            assert!(err.is_err(), "port 0 listen 必须被拒");
            assert_eq!(stack.socket_count(), before, "失败分配的 socket 必须被摘除");
            assert!(stack.tcp_listens.is_empty(), "失败条目不得进缓存");
        }
    }

    // ===== GH #144：IPv6 扩展头遍历 =====

    /// IPv6 + Hop-by-Hop 扩展头（8 字节，NH=TCP）+ TCP SYN。
    fn make_ipv6_syn_hopbyhop(src: Ipv6Address, dst: Ipv6Address, dst_port: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 40 + 8 + 20];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(8 + 20u16).to_be_bytes());
        pkt[6] = 0; // next header = Hop-by-Hop
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        // Hop-by-Hop 头：NH=TCP(6)，HdrExtLen=0（总长 8），其余补 0（PadN 语义无关紧要）
        pkt[40] = 6;
        pkt[41] = 0;
        let tcp = &mut pkt[48..];
        tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = 0x02; // SYN
        pkt
    }

    #[test]
    fn syn_dst_walks_ipv6_hopbyhop_before_tcp() {
        let s6 = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
        let d6 = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let pkt = make_ipv6_syn_hopbyhop(s6, d6, 8080);
        let dst = parse_tcp_syn_dst(&pkt).expect("带扩展头的 SYN 必须注册惰性 listen");
        assert_eq!(dst.addr, IpAddress::Ipv6(d6));
        assert_eq!(dst.port, 8080);

        // Destination Options(60) + TCP SYN 同走遍历。
        let mut dst_opts = make_ipv6_syn_hopbyhop(s6, d6, 8081);
        dst_opts[6] = 60;
        let dst = parse_tcp_syn_dst(&dst_opts).expect("Destination Options + SYN");
        assert_eq!(dst.port, 8081);

        // Fragment(44) 不穿透：SYN 带分片头不得当 TCP 注册，也不得 panic。
        let mut frag = make_ipv6_syn_hopbyhop(s6, d6, 8082);
        frag[6] = 44;
        assert!(parse_tcp_syn_dst(&frag).is_none(), "fragment 头不得当 TCP 解析");
    }

    // ===== GH #151：目的端口 0 数据报保留 =====

    fn make_ipv6_udp_packet(
        src: Ipv6Address,
        dst: Ipv6Address,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; 40 + 8 + payload.len()];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        pkt[6] = 17; // UDP
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40..42].copy_from_slice(&12345u16.to_be_bytes());
        pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
        pkt[44..46].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        // UDP checksum 0 = 不校验（parse_udp_packet 的 ignored 口径）
        pkt[48..].copy_from_slice(payload);
        pkt
    }

    #[test]
    fn parse_udp_keeps_dst_port_zero() {
        let src4 = [203, 0, 113, 2];
        let dst4 = [10, 0, 0, 1];
        // IPv4 目的端口 0（Go handleUDP 不拒，改前被 smoltcp 政策丢弃）
        let v4pkt = make_ipv4_udp_packet(src4, 1, dst4, 0, b"ping");
        let (meta, payload) = parse_udp_packet(&v4pkt).expect("v4 port 0");
        assert_eq!(meta.dst.port, 0);
        assert_eq!(meta.src.port, 1);
        assert_eq!(payload, b"ping");
        // IPv6 目的端口 0
        let s6 = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
        let d6 = Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let (meta6, _) =
            parse_udp_packet(&make_ipv6_udp_packet(s6, d6, 0, b"hi")).expect("v6 port 0");
        assert_eq!(meta6.dst.port, 0);
        // 结构校验保留：UDP 长度字段 < 8 仍拒
        let mut bad = make_ipv4_udp_packet(src4, 1, dst4, 0, b"ping");
        bad[24..26].copy_from_slice(&4u16.to_be_bytes());
        assert!(parse_udp_packet(&bad).is_none(), "长度字段 < 8 必须拒");
        // 源端口 0 仍接受
        let (meta_src0, _) =
            parse_udp_packet(&make_ipv4_udp_packet(src4, 0, dst4, 53, b"x")).expect("src port 0");
        assert_eq!(meta_src0.src.port, 0);
    }

    // ===== GH #149：ICMP echo 双栈直回 =====

    /// IPv6 + ICMPv6 echo request（type 128，随机 identifier）。
    fn make_ipv6_echo_request(ident: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 40 + 8];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&8u16.to_be_bytes());
        pkt[6] = 58; // ICMPv6
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).octets());
        pkt[24..40].copy_from_slice(&Ipv6Address::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
        pkt[40] = 128; // Echo Request
        pkt[41] = 0; // code 0
        pkt[44..46].copy_from_slice(&ident.to_be_bytes());
        pkt
    }

    #[test]
    fn icmp_echo_reply_v4_semantics() {
        let mut req = make_icmp_echo_request();
        req[24..26].copy_from_slice(&0x1234u16.to_be_bytes()); // 随机 identifier
        let reply = build_icmp_echo_reply(&req).expect("echo request 必须直回");
        assert_eq!(reply[20], 0, "v4 reply type = Echo Reply");
        assert_eq!(&reply[12..16], &[10, 0, 0, 1], "源/目的互换");
        assert_eq!(&reply[16..20], &[10, 0, 0, 2], "源/目的互换");
        assert_eq!(&reply[24..26], &0x1234u16.to_be_bytes(), "identifier 原样回显");
        // IP 头与 ICMP 校验和自洽（含校验和字段的再求和 = 0）
        assert_eq!(icmp_checksum(&reply[..20]), 0, "IP 头校验和");
        assert_eq!(icmp_checksum(&reply[20..]), 0, "ICMP 校验和");
    }

    #[test]
    fn icmp_echo_reply_v6_semantics() {
        let req = make_ipv6_echo_request(0xbeef);
        let reply = build_icmp_echo_reply(&req).expect("v6 echo request 必须直回");
        assert_eq!(reply[40], 129, "v6 reply type = Echo Reply (129)");
        assert_eq!(&reply[8..24], &req[24..40], "源/目的互换");
        assert_eq!(&reply[24..40], &req[8..24], "源/目的互换");
        // RFC 4443 伪首部校验和自洽
        let mut pseudo = Vec::with_capacity(40 + 8);
        pseudo.extend_from_slice(&reply[8..24]);
        pseudo.extend_from_slice(&reply[24..40]);
        pseudo.extend_from_slice(&8u32.to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 58]);
        pseudo.extend_from_slice(&reply[40..]);
        assert_eq!(icmp_checksum(&pseudo), 0, "ICMPv6 伪首部校验和");
        assert_eq!(&reply[44..46], &0xbeefu16.to_be_bytes(), "identifier 原样回显");
    }

    // ===== GH #150：ICMP 错误传播（PMTU / unreachable）=====

    /// 在栈上完成一条 IPv4 TCP 三次握手并 accept，返回 (handle, local, remote, server_isn)。
    fn establish_v4_flow(
        stack: &mut TunNetStack,
        src_ip: [u8; 4],
        src_port: u16,
        dst_ip: [u8; 4],
        dst_port: u16,
        cli_isn: u32,
    ) -> (SocketHandle, IpEndpoint, IpEndpoint, u32) {
        let syn = make_ipv4_tcp_packet(src_ip, src_port, dst_ip, dst_port, cli_isn, 0, 0x02);
        let dst = IpEndpoint::new(
            IpAddress::Ipv4(Ipv4Address::new(dst_ip[0], dst_ip[1], dst_ip[2], dst_ip[3])),
            dst_port,
        );
        stack.ensure_tcp_listen(dst).expect("listen");
        stack.ingest_rx(syn);
        stack.poll(Instant::now());
        let srv_isn = stack
            .drain_tx()
            .iter()
            .find_map(|p| {
                let v4 = Ipv4Packet::new_checked(p).ok()?;
                let tcp = smoltcp::wire::TcpPacket::new_checked(v4.payload()).ok()?;
                (tcp.syn() && tcp.ack()).then(|| tcp.seq_number().0 as u32)
            })
            .expect("SYN-ACK seq");
        let ack = make_ipv4_tcp_packet(
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            cli_isn + 1,
            srv_isn + 1,
            0x10,
        );
        stack.ingest_rx(ack);
        stack.poll(Instant::now());
        let events = stack.check_tcp_accepts();
        assert_eq!(events.len(), 1, "flow accepted");
        let event = events.into_iter().next().expect("event");
        let local = event.local.expect("local endpoint");
        let remote = event.remote;
        let handle = event.handle;
        // permit 只在 relay 生命周期持有；测试里直接丢弃（只关心状态，不再建新连接）。
        (handle, local, remote, srv_isn)
    }

    /// 在栈上完成一条 IPv6 TCP 三次握手并 accept。
    fn establish_v6_flow(
        stack: &mut TunNetStack,
        src: Ipv6Address,
        src_port: u16,
        dst: Ipv6Address,
        dst_port: u16,
        cli_isn: u32,
    ) -> (SocketHandle, IpEndpoint, IpEndpoint, u32) {
        let mut syn = make_ipv6_tcp_packet(src, src_port, dst, dst_port, 0x02);
        syn[40 + 4..40 + 8].copy_from_slice(&cli_isn.to_be_bytes());
        let dst_ep = IpEndpoint::new(IpAddress::Ipv6(dst), dst_port);
        stack.ensure_tcp_listen(dst_ep).expect("listen v6");
        stack.ingest_rx(syn);
        stack.poll(Instant::now());
        let srv_isn = stack
            .drain_tx()
            .iter()
            .find_map(|p| {
                let v6 = Ipv6Packet::new_checked(p).ok()?;
                let tcp = smoltcp::wire::TcpPacket::new_checked(v6.payload()).ok()?;
                (tcp.syn() && tcp.ack()).then(|| tcp.seq_number().0 as u32)
            })
            .expect("SYN-ACK seq v6");
        let mut ack = make_ipv6_tcp_packet(src, src_port, dst, dst_port, 0x10);
        ack[40 + 4..40 + 8].copy_from_slice(&(cli_isn + 1).to_be_bytes());
        ack[40 + 8..40 + 12].copy_from_slice(&(srv_isn + 1).to_be_bytes());
        stack.ingest_rx(ack);
        stack.poll(Instant::now());
        let events = stack.check_tcp_accepts();
        assert_eq!(events.len(), 1, "v6 flow accepted");
        let event = events.into_iter().next().expect("event");
        let local = event.local.expect("local endpoint");
        let remote = event.remote;
        let handle = event.handle;
        (handle, local, remote, srv_isn)
    }

    fn make_icmpv4_error(typ: u8, code: u8, mtu: Option<u16>, quoted: &[u8]) -> Vec<u8> {
        let mut icmp = vec![typ, code, 0, 0, 0, 0, 0, 0];
        if let Some(m) = mtu {
            icmp[6..8].copy_from_slice(&m.to_be_bytes());
        }
        icmp.extend_from_slice(quoted);
        let mut pkt = vec![0u8; 20 + icmp.len()];
        pkt[0] = 0x45;
        let total = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&total.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 1; // ICMP
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        pkt[20..].copy_from_slice(&icmp);
        pkt
    }

    fn make_icmpv6_error(typ: u8, code: u8, mtu: Option<u32>, quoted: &[u8]) -> Vec<u8> {
        let mut icmp = vec![typ, code, 0, 0, 0, 0, 0, 0];
        if let Some(m) = mtu {
            icmp[4..8].copy_from_slice(&m.to_be_bytes());
        }
        icmp.extend_from_slice(quoted);
        let mut pkt = vec![0u8; 40 + icmp.len()];
        pkt[0] = 0x60;
        let plen = icmp.len() as u16;
        pkt[4..6].copy_from_slice(&plen.to_be_bytes());
        pkt[6] = 58; // ICMPv6
        pkt[7] = 64;
        let src = Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
        let dst = Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40..].copy_from_slice(&icmp);
        let mut pseudo = Vec::with_capacity(40 + icmp.len());
        pseudo.extend_from_slice(&src.octets());
        pseudo.extend_from_slice(&dst.octets());
        pseudo.extend_from_slice(&(icmp.len() as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 58]);
        pseudo.extend_from_slice(&pkt[40..]);
        let ck = icmp_checksum(&pseudo);
        pkt[42..44].copy_from_slice(&ck.to_be_bytes());
        pkt
    }

    #[test]
    fn icmpv4_frag_needed_shrinks_only_matching_flow() {
        let mut stack = make_stack();
        let (h_a, _, _, isn_a) =
            establish_v4_flow(&mut stack, [10, 0, 0, 2], 40000, [1, 1, 1, 1], 443, 1000);
        let (h_b, _, _, _) =
            establish_v4_flow(&mut stack, [10, 0, 0, 3], 40001, [2, 2, 2, 2], 80, 2000);
        // 引用 flow A 的已发段（src = local 1.1.1.1:443 → dst 10.0.0.2:40000，seq=ISN+1）
        let quoted =
            make_ipv4_tcp_packet([1, 1, 1, 1], 443, [10, 0, 0, 2], 40000, isn_a + 1, 1, 0x18);
        let err = make_icmpv4_error(3, 4, Some(1300), &quoted[..28]);
        assert!(stack.apply_icmp_error(&err), "recognized ICMP error is consumed");
        assert_eq!(stack.tcp_flow_mss(h_a), Some(1300 - 40), "A: mss = PMTU - 20 - 20");
        assert_eq!(stack.tcp_flow_mss(h_b), None, "B untouched");

        // 更小 MTU 继续收缩；更大 MTU 不回涨（只降不升）。
        let err_small = make_icmpv4_error(3, 4, Some(1000), &quoted);
        assert!(stack.apply_icmp_error(&err_small));
        assert_eq!(stack.tcp_flow_mss(h_a), Some(1000 - 40));
        let err_large = make_icmpv4_error(3, 4, Some(1400), &quoted);
        assert!(stack.apply_icmp_error(&err_large));
        assert_eq!(stack.tcp_flow_mss(h_a), Some(1000 - 40), "不回涨");

        // 低于 IPv4 最小 MTU 576 ⇒ 夹逼到 576。
        let err_tiny = make_icmpv4_error(3, 4, Some(100), &quoted);
        assert!(stack.apply_icmp_error(&err_tiny));
        assert_eq!(stack.tcp_flow_mss(h_a), Some(IPV4_SMALLEST_MTU - 40));
    }

    #[test]
    fn icmpv4_unreachable_aborts_only_matching_flow_and_wakes() {
        use std::task::Wake;

        let mut stack = make_stack();
        let (h_a, _, _, isn_a) =
            establish_v4_flow(&mut stack, [10, 0, 0, 2], 40000, [1, 1, 1, 1], 443, 1000);
        let (h_b, _, _, _) =
            establish_v4_flow(&mut stack, [10, 0, 0, 3], 40001, [2, 2, 2, 2], 80, 2000);
        struct CountWake(AtomicU32);
        impl Wake for CountWake {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let wakes = Arc::new(CountWake(AtomicU32::new(0)));
        let waker = std::task::Waker::from(Arc::clone(&wakes));
        stack.with_tcp_socket(h_a, |s| s.register_recv_waker(&waker));

        let quoted =
            make_ipv4_tcp_packet([1, 1, 1, 1], 443, [10, 0, 0, 2], 40000, isn_a + 1, 1, 0x18);
        let err = make_icmpv4_error(3, 1, None, &quoted);
        assert!(stack.apply_icmp_error(&err));
        assert_eq!(stack.with_tcp_socket(h_a, |s| s.state()), tcp::State::Closed, "A aborted");
        assert!(wakes.0.load(Ordering::SeqCst) > 0, "relay waker woken via state change");
        assert_eq!(
            stack.with_tcp_socket(h_b, |s| s.state()),
            tcp::State::Established,
            "B unaffected"
        );
    }

    #[test]
    fn icmpv6_packet_too_big_and_unreachable() {
        let local6 = Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
        let cidr = IpCidr::new(IpAddress::Ipv6(local6), 64);
        let mut stack = TunNetStack::new(&[cidr], 1500);
        let peer6 = Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
        let (h, _, _, isn) = establish_v6_flow(&mut stack, peer6, 40000, local6, 443, 3000);
        let mut quoted = make_ipv6_tcp_packet(local6, 443, peer6, 40000, 0x18);
        quoted[40 + 4..40 + 8].copy_from_slice(&(isn + 1).to_be_bytes());
        let pb = make_icmpv6_error(2, 0, Some(1400), &quoted[..48]);
        assert!(stack.apply_icmp_error(&pb));
        assert_eq!(stack.tcp_flow_mss(h), Some(1400 - 60), "v6 mss = PMTU - 40 - 20");
        // 低于 IPv6 最小 MTU 1280 ⇒ 夹逼 1280。
        let tiny = make_icmpv6_error(2, 0, Some(1000), &quoted[..48]);
        assert!(stack.apply_icmp_error(&tiny));
        assert_eq!(stack.tcp_flow_mss(h), Some(IPV6_SMALLEST_MTU - 60));
        // unreachable 终止流。
        let un = make_icmpv6_error(1, 4, None, &quoted[..48]);
        assert!(stack.apply_icmp_error(&un));
        assert_eq!(stack.with_tcp_socket(h, |s| s.state()), tcp::State::Closed);
    }

    #[test]
    fn icmp_error_rejects_unmatched_malformed_and_bad_checksum() {
        let mut stack = make_stack();
        let (h, _, _, isn) =
            establish_v4_flow(&mut stack, [10, 0, 0, 2], 40000, [1, 1, 1, 1], 443, 1000);
        let quoted =
            make_ipv4_tcp_packet([1, 1, 1, 1], 443, [10, 0, 0, 2], 40000, isn + 1, 1, 0x18);

        // 未匹配 tuple：消费但不影响任何流。
        let other = make_ipv4_tcp_packet([9, 9, 9, 9], 1, [10, 0, 0, 2], 1234, 77, 1, 0x18);
        let unmatched = make_icmpv4_error(3, 4, Some(1000), &other);
        assert!(stack.apply_icmp_error(&unmatched));
        assert_eq!(stack.tcp_flow_mss(h), None);

        // 截断引用（IP 头不足）：解析失败 → 不消费、不影响流。
        let truncated = make_icmpv4_error(3, 4, Some(1000), &quoted[..12]);
        assert!(!stack.apply_icmp_error(&truncated));
        assert_eq!(stack.tcp_flow_mss(h), None);

        // 无关 ICMP 类型（time exceeded）：不消费。
        let expired = make_icmpv4_error(11, 0, None, &quoted);
        assert!(!stack.apply_icmp_error(&expired));
        assert_eq!(stack.with_tcp_socket(h, |s| s.state()), tcp::State::Established);

        // ICMPv6 错误校验和：坏校验和必须拒。
        let local6 = Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
        let peer6 = Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
        let mut q6 = make_ipv6_tcp_packet(local6, 443, peer6, 40000, 0x18);
        q6[40 + 4..40 + 8].copy_from_slice(&11u32.to_be_bytes());
        let mut bad = make_icmpv6_error(2, 0, Some(1300), &q6[..48]);
        bad[42] ^= 0xFF;
        assert!(!stack.apply_icmp_error(&bad), "bad ICMPv6 checksum rejected");
        assert_eq!(stack.tcp_flow_mss(h), None);
    }

    #[test]
    fn icmp_error_for_stale_flow_is_ignored_without_panic() {
        let mut stack = make_stack();
        let (h_old, _, _, isn_old) =
            establish_v4_flow(&mut stack, [10, 0, 0, 2], 40000, [1, 1, 1, 1], 443, 1000);
        let (h_new, _, _, _) =
            establish_v4_flow(&mut stack, [10, 0, 0, 3], 40001, [2, 2, 2, 2], 80, 2000);
        let quoted_old =
            make_ipv4_tcp_packet([1, 1, 1, 1], 443, [10, 0, 0, 2], 40000, isn_old + 1, 1, 0x18);
        // 旧流关闭/摘除后，迟到的 ICMP 错误不得命中新流也不得 panic。
        stack.remove_socket(h_old);
        let err = make_icmpv4_error(3, 4, Some(1200), &quoted_old);
        assert!(stack.apply_icmp_error(&err));
        assert_eq!(stack.tcp_flow_mss(h_new), None);
        assert_eq!(stack.with_tcp_socket(h_new, |s| s.state()), tcp::State::Established);
    }

    // ===== GH #130：IPv6 扩展头 UDP 解析 =====

    #[test]
    fn parse_udp_packet_walks_ipv6_hopbyhop_and_ah() {
        let src = Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
        let dst = Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
        // Hop-by-Hop(8) + UDP
        let mut pkt = vec![0u8; 40 + 8 + 8 + 5];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&((8 + 8 + 5) as u16).to_be_bytes());
        pkt[6] = 0; // Hop-by-Hop
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40] = 17; // next = UDP
        pkt[41] = 0; // len 8
        let udp = 48;
        pkt[udp..udp + 2].copy_from_slice(&12345u16.to_be_bytes());
        pkt[udp + 2..udp + 4].copy_from_slice(&53u16.to_be_bytes());
        pkt[udp + 4..udp + 6].copy_from_slice(&((8 + 5) as u16).to_be_bytes());
        pkt[udp + 8..].copy_from_slice(b"hello");
        let (meta, payload) = parse_udp_packet(&pkt).expect("hop-by-hop UDP must parse");
        assert_eq!(meta.dst.port, 53);
        assert_eq!(payload, b"hello");

        // AH(12 字节：NH=UDP, PayloadLen=1 ⇒ (1+2)*4=12) + UDP
        let mut pkt = vec![0u8; 40 + 12 + 8 + 3];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&((12 + 8 + 3) as u16).to_be_bytes());
        pkt[6] = 51; // AH
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40] = 17; // next = UDP
        pkt[41] = 1; // (1+2)*4 = 12
        let udp = 52;
        pkt[udp..udp + 2].copy_from_slice(&12345u16.to_be_bytes());
        pkt[udp + 2..udp + 4].copy_from_slice(&5353u16.to_be_bytes());
        pkt[udp + 4..udp + 6].copy_from_slice(&((8 + 3) as u16).to_be_bytes());
        pkt[udp + 8..].copy_from_slice(b"dns");
        let (meta, payload) = parse_udp_packet(&pkt).expect("AH UDP must parse");
        assert_eq!(meta.dst.port, 5353);
        assert_eq!(payload, b"dns");
    }

    #[test]
    fn parse_udp_packet_ipv6_fragment_header_returns_none_until_reassembled() {
        let src = Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
        let dst = Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
        let mut pkt = vec![0u8; 40 + 8 + 8 + 4];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&((8 + 8 + 4) as u16).to_be_bytes());
        pkt[6] = 44; // Fragment
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40] = 17; // next = UDP
        pkt[48..50].copy_from_slice(&12345u16.to_be_bytes());
        pkt[50..52].copy_from_slice(&53u16.to_be_bytes());
        pkt[52..54].copy_from_slice(&12u16.to_be_bytes());
        pkt[56..].copy_from_slice(b"abcd");
        assert!(parse_udp_packet(&pkt).is_none(), "fragment 头独立包不得当 UDP 解析");
    }

    #[test]
    fn icmp_echo_reply_rejects_non_echo_and_bad_code() {
        // 非 echo（type 1 Destination Unreachable）不回
        let mut not_echo = make_ipv6_echo_request(1);
        not_echo[40] = 1;
        assert!(build_icmp_echo_reply(&not_echo).is_none());
        // code ≠ 0 不回（Go handleICMP 同款门槛）
        let mut bad_code = make_ipv6_echo_request(1);
        bad_code[41] = 3;
        assert!(build_icmp_echo_reply(&bad_code).is_none());
        // 非 ICMPv6（UDP）不回
        let mut udp = make_ipv6_echo_request(1);
        udp[6] = 17;
        assert!(build_icmp_echo_reply(&udp).is_none());
        // ICMP 段短于 8 字节安全拒
        let mut short = make_icmp_echo_request();
        short.truncate(26); // ICMP 段只剩 6 字节
        assert!(build_icmp_echo_reply(&short).is_none());
    }
}
