//! MASQUE 服务端（Go `proxy/masque/server.go` 直译形态，规划 B4.3）。
//!
//! 管线（Go `Process` 对应）：hub 闸门（[`MasqueServer::gate`]：Basic 认证常数
//! 时间比较 + 地址池分配）→ [`TunnelAcceptor`]（process_tunnel）→ accept 隧道
//! → `assign_addresses` + `advertise_route`（全路由）→ 包路由：
//! - 隧道间转发：目的地址命中其他隧道 → 该隧道 512 有界队列（Go `server.go:37
//!   tunnelQueueSize`），满丢弃 + 计数；
//! - 池内未分配地址：丢弃；发往服务器自身地址：进本机栈；
//! - 本机栈（[`xray_frame::ipstack::PacketStack`]）：TCP accept → duplex 中继 →
//!   `DispatchHandler`；UDP → per-源 [`UdpDispatchSession`]（Go `HandleConnection` / udp forwarder
//!   对应面）。
//!
//! 栈桥与 wireguard `inbound.rs` 同构（其件头已预告第三消费方）；公共提炼归
//! `xray-app-dispatcher` 需引入 smoltcp 依赖——依赖方向归 PM 裁决，本批自持
//! （见 crate 文档）。

use std::{
    collections::HashMap,
    io,
    net::IpAddr,
    sync::{Arc, atomic::AtomicUsize},
    time::Duration,
};

use tokio::sync::{Notify, mpsc};
use xray_app_dispatcher::{AccessContext, DispatchHandler, UdpDispatchSession};
use xray_buf::io::{new_reader, new_writer};
use xray_common::net::{address::Address, destination::Destination, network::Network, port::Port};
use xray_frame::{
    budget::{QueueByteBudget, QueueByteLease},
    ipstack::PacketStack,
    scope::ComponentScope,
};
use xray_transport::{
    dialer::StreamSettings,
    finalmask::{self, TcpmaskManager},
    listener_registry::TransportListener,
    sockopt::SocketOptions,
};
use xray_transport_masque::{
    capsule::{AddressRequestEntry, AssignedAddress, IpPrefix, IpRoute},
    connect::{MIN_PACKET_SIZE, SessionWriter},
    hub::{self, GateDeny, GateGrant, RequestMeta, ServerConn, TunnelAcceptor, TunnelGate},
    pool::AddressPool,
};

use crate::{LOG, MASQUE_PROTOCOL};

/// 隧道间转发有界队列（Go `server.go:37 tunnelQueueSize = 512`）。
const TUNNEL_QUEUE_SIZE: usize = 512;

/// 隧道间转发队列的**服务端聚合字节上限**（票 #252）。
///
/// 512 的包计数上限不封顶字节：单包可到内层 MTU（≤65535），一条慢隧道即可滞留
/// ~32 MiB，隧道数相乘无上界。聚合上限给整个进程一个实际内存预算；每隧道另有
/// `TUNNEL_QUEUE_SIZE × mtu` 的字节上限（见 [`TunnelQueue`]）。
const TUNNEL_TOTAL_QUEUE_BYTES: usize = 64 * 1024 * 1024;

/// 栈内 UDP/TCP 监听槽位空闲清扫间隔（清扫阈值 = 30s；不必每包执行）。
const SWEEP_INTERVAL_MS: u64 = 1_000;

/// 栈内 UDP 会话队列（wireguard WG_UDP_QUEUE_CAP 同值 64）。
const UDP_QUEUE_CAP: usize = 64;

/// 源 UDP 会话表条目上限（票 #244）：1024 条 ≈ 8MiB 常驻读缓冲。每源一条 owner
/// task（一条 `UdpDispatchSession` = 8KiB 常驻读缓冲 + 本表队列 + 双向 duplex），
/// 无上限时 30 秒空闲窗内的源地址数只受对端包量约束。
const UDP_MAX_SESSIONS: usize = 1024;

/// 源 UDP 会话队列的**服务端聚合字节上限**（票 #244）：`UDP_QUEUE_CAP × mtu` 只封
/// 单源（缺省 MTU 下 ~96KiB），源数相乘即无界。聚合上限给整个进程一个实际预算；
/// 与隧道间转发队列 [`TUNNEL_TOTAL_QUEUE_BYTES`] 同口径但更小（单包小、会话多）：
/// 缺省 MTU 下 ≥85 个满队源可同时在队。下游 `UdpDispatchSession` 的全局会话上限
/// 只记它自己的常驻读缓冲与惰性 duplex，**不**计这里的命令队列。
const UDP_TOTAL_QUEUE_BYTES: usize = 8 * 1024 * 1024;

/// 栈内 UDP 会话空闲超时（秒；wireguard WG_UDP_SESSION_IDLE_SECS 同值 30）。
const UDP_SESSION_IDLE_SECS: u64 = 30;

/// duplex 缓冲（wireguard DUPLEX_BUF 同值）。
const DUPLEX_BUF: usize = 64 * 1024;

// ===== 配置解析（Go `infra/conf/masque.go MasqueServerConfig.Build` 同规） =====

/// 服务端用户（Go `MasqueUserConfig`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasqueUser {
    /// 用户 email（validator 键，小写归一；日志面只记本字段）。
    pub email: String,
    /// Basic 密码（SecretMasking：禁进日志）。
    pub password: String,
    /// 认证用户策略层级（Go `level`）。
    pub level: u32,
}

/// 服务端 settings（`parse_server_settings` 产物）。
#[derive(Debug, Clone)]
pub struct MasqueServerSettings {
    /// 认证用户表。
    pub users: Vec<MasqueUser>,
    /// 地址前缀（每族最多一；`ip/prefix_len` 形态）。
    pub addresses: Vec<IpPrefix>,
    /// 隧道 MTU（缺省 [`MIN_PACKET_SIZE`]）。
    pub mtu: usize,
}

/// settings JSON → [`MasqueServerSettings`]（Go `MasqueServerConfig.Build` 同规；
/// `clients` 是 `users` 的 Go 别名键）。
///
/// 与 Go 的差异（任务书验收 1 明文）：`users` 为空数组/缺失 → `Err`（Go 只查
/// address，空 users 表 = 认证恒败的静默形态——本仓 fail-visible）。
pub fn parse_server_settings(v: &serde_json::Value) -> Result<MasqueServerSettings, String> {
    // clients 别名（Go :56-58 `if c.Clients != nil { c.Users = c.Clients }`；
    // users 存在时优先）。
    let users_json = v.get("users").or_else(|| v.get("clients"));
    let Some(list) = users_json.and_then(|u| u.as_array()) else {
        return Err("\"users\" is not set (MASQUE server requires at least one user)".into());
    };
    if list.is_empty() {
        return Err("\"users\" is empty (MASQUE server requires at least one user)".into());
    }
    let mut users = Vec::with_capacity(list.len());
    for u in list {
        let password = u.get("pass").and_then(|p| p.as_str()).unwrap_or_default().to_owned();
        if password.is_empty() {
            return Err("empty password for user".into());
        }
        users.push(MasqueUser {
            email: u.get("email").and_then(|e| e.as_str()).unwrap_or_default().to_owned(),
            password,
            level: u.get("level").and_then(|l| l.as_u64()).unwrap_or(0).min(u32::MAX as u64) as u32,
        });
    }

    // address[]（Go :66-86）：非空 + 解析 + 每族最多一前缀。
    let Some(addrs) = v.get("address").and_then(|a| a.as_array()) else {
        return Err("\"address\" is not set".into());
    };
    if addrs.is_empty() {
        return Err("\"address\" is empty".into());
    }
    let mut addresses = Vec::new();
    let mut has_v4 = false;
    let mut has_v6 = false;
    for s in addrs {
        let text = s.as_str().ok_or("address entries must be strings")?;
        let (ip_text, len_text) = text
            .split_once('/')
            .ok_or_else(|| format!("invalid address {text:?}: expected \"ip/prefix_len\""))?;
        let addr: IpAddr = ip_text.parse().map_err(|e| format!("invalid address {text:?}: {e}"))?;
        let prefix_len: u8 =
            len_text.parse().map_err(|_| format!("invalid address {text:?}: bad prefix length"))?;
        let is_v4 = addr.is_ipv4();
        if (is_v4 && has_v4) || (!is_v4 && has_v6) {
            return Err("only one address per IP family is supported".into());
        }
        if is_v4 {
            has_v4 = true;
        } else {
            has_v6 = true;
        }
        let prefix = IpPrefix { addr, prefix_len };
        // 池边界校验（网络/广播/无可分配；R10 三条）。
        AddressPool::new(prefix.clone()).map_err(|e| e.to_string())?;
        addresses.push(prefix);
    }

    // mtu（Go :92-94）：0 = 缺省；否则 [1280, 65535]。
    let mtu_raw = v.get("mtu").and_then(|m| m.as_u64()).unwrap_or(0);
    let mtu = if mtu_raw == 0 {
        MIN_PACKET_SIZE
    } else {
        usize::try_from(mtu_raw).map_err(|_| "\"mtu\" overflow".to_string())?;
        let mtu_raw_usize = mtu_raw as usize;
        if !(MIN_PACKET_SIZE..=65_535).contains(&mtu_raw_usize) {
            return Err("\"mtu\" must be between 1280 and 65535".into());
        }
        mtu_raw as usize
    };

    Ok(MasqueServerSettings { users, addresses, mtu })
}

// ===== Validator（Go `proxy/masque/account.go` 直译） =====

/// 用户表（email 小写键；`get` 常数时间比较密码——Go `subtle.ConstantTimeCompare`）。
#[derive(Debug, Default)]
struct Validator {
    users: HashMap<String, MasqueUser>,
}

impl Validator {
    fn new(users: Vec<MasqueUser>) -> Self {
        let mut map = HashMap::with_capacity(users.len());
        for u in users {
            map.insert(u.email.to_lowercase(), u);
        }
        Self { users: map }
    }

    /// 认证（Go `validator.get`）：密码比较常数时间（长度无关路径——逐字节
    /// 累积 diff，避免提前返回；email 命中后仍全量比较以抹平时序）。
    fn get(&self, email: &str, password: &str) -> Option<&MasqueUser> {
        let user = self.users.get(&email.to_lowercase())?;
        let expected = user.password.as_bytes();
        let provided = password.as_bytes();
        // 常数时间比较（subtle.ConstantTimeCompare 语义）：长度先比（Go 同形——
        // 长度差返回 0 不进比较循环），逐字节 XOR 累积。
        let mut diff = (expected.len() ^ provided.len()) as u8;
        let n = expected.len().max(provided.len());
        for i in 0..n {
            let a = expected.get(i).copied().unwrap_or(0);
            let b = provided.get(i).copied().unwrap_or(0);
            diff |= a ^ b;
        }
        if diff == 0 { Some(user) } else { None }
    }
}

// ===== 隧道句柄与服务器 =====

/// 在队隧道包 + 字节租约：出队消费、channel 关闭、写泵取消任一形态 Drop 即归还。
#[derive(Debug)]
struct TunnelPacket {
    payload: Vec<u8>,
    _lease: QueueByteLease,
}

/// 单隧道的转发队列 + 字节账本（票 #252）；字节账本 = 公共
/// `xray_frame::budget::QueueByteBudget`（bd es91v 起与 IPStack 同源）。
#[derive(Debug)]
struct TunnelQueue {
    tx: mpsc::Sender<TunnelPacket>,
    /// 本隧道在队字节（per-tunnel 账本；写泵只共享这一份 Arc，**不**持有 sender，
    /// 否则表内句柄全 drop 后 channel 仍开、写泵永不退出）。
    queued: Arc<AtomicUsize>,
    /// 单隧道字节上限 = `TUNNEL_QUEUE_SIZE × mtu`（512 个 MTU 满包）。
    per_tunnel_cap: usize,
    budget: Arc<QueueByteBudget>,
}

impl TunnelQueue {
    fn new(
        tx: mpsc::Sender<TunnelPacket>,
        per_tunnel_cap: usize,
        budget: Arc<QueueByteBudget>,
    ) -> Arc<Self> {
        Arc::new(Self { tx, queued: Arc::new(AtomicUsize::new(0)), per_tunnel_cap, budget })
    }

    /// 非阻塞投递（Go `serverTunnel.send`：满/关 = false）；字节账本同步预扣。
    fn send(&self, pkt: Vec<u8>) -> bool {
        let Some(lease) = self.budget.reserve_lease(&self.queued, self.per_tunnel_cap, pkt.len())
        else {
            return false;
        };
        match self.tx.try_send(TunnelPacket { payload: pkt, _lease: lease }) {
            Ok(()) => true,
            Err(_) => {
                // channel 满/关闭：包随 Err 载荷 Drop，租约自动归还；记一次丢弃。
                self.budget.record_drop();
                false
            },
        }
    }
}

/// 隧道转发队列的观测快照（票 #252）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelQueueStats {
    /// 当前全部隧道队列在队字节。
    pub queued_bytes: usize,
    /// 历史峰值（聚合）。
    pub high_water_bytes: usize,
    /// 因单隧道/聚合上限或 channel 满被丢弃的包数。
    pub dropped_packets: u64,
}

/// 源 UDP 会话表与命令队列的观测快照（票 #244）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpSessionStats {
    /// 当前存活源会话数（上限 `UDP_MAX_SESSIONS`）。
    pub sessions: usize,
    /// 当前全部源队列在队字节。
    pub queued_bytes: usize,
    /// 历史峰值（聚合）。
    pub high_water_bytes: usize,
    /// 因单源/聚合字节上限、channel 满或会话表满载被丢弃的包数。
    pub dropped_packets: u64,
}

/// 活跃隧道句柄（Go `serverTunnel` 的路由面；写泵独占消费 queue）。
struct TunnelHandle {
    /// 隧道间转发队列（512 包 + 字节双上限；满 = 丢弃，Go `t.send` 同语义）。
    queue: Arc<TunnelQueue>,
    /// 隧道归属用户 email（AccessContext.email；Go `t.user.Email`）。
    user_email: String,
    /// 归属用户层级（AccessContext.level）。
    user_level: u32,
}

impl TunnelHandle {
    /// 非阻塞投递（Go `serverTunnel.send`：满/关 = false）。
    fn send(&self, pkt: Vec<u8>) -> bool {
        self.queue.send(pkt)
    }
}

/// gate 分配结果（经 [`GateGrant::extra`] opaque 传递给 acceptor）。
///
/// **租约**（Go `defer s.release`）：Drop 即摘隧道表 + 归还地址池。隧道任务持有它
/// 到任务结束，因此 accept/writer/assign/advertise/注册关闭/写泵建失败任一早退
/// 路径都归还；连「hub 拿到 conn 但没送到 acceptor」也不泄漏（bd ioeeb）。
struct TunnelAllocation {
    addrs: Vec<IpAddr>,
    /// 归还口（弱引用：server 已销毁时无需归还）。
    server: std::sync::Weak<MasqueServer>,
}

impl Drop for TunnelAllocation {
    fn drop(&mut self) {
        let Some(server) = self.server.upgrade() else { return };
        // 先摘表（表句柄持有写泵队列 sender，drop 即让写泵收尾），再归还地址。
        {
            let mut map = server.tunnels.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            for addr in &self.addrs {
                map.remove(addr);
            }
        }
        for addr in &self.addrs {
            for pool in &server.pools {
                let mut p = pool.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                if p.prefix_contains(*addr) {
                    p.release(addr);
                }
            }
        }
    }
}

/// MASQUE 服务端（Go `Server` 对应面）。
pub struct MasqueServer {
    tag: String,
    validator: Validator,
    /// 地址池（每族一；`std::sync::Mutex` 短临界区——gate 快路）。
    pools: Vec<std::sync::Mutex<AddressPool>>,
    /// 各池服务器自身地址（Go `s.local`；发往这些地址的包进本机栈）。
    local: Vec<IpAddr>,
    /// 活跃隧道表（分配地址 → 隧道；std Mutex 短临界区）。
    tunnels: std::sync::Mutex<HashMap<IpAddr, Arc<TunnelHandle>>>,
    /// 本机栈（Go `s.dev` = wireguard.CreateNetTUN 产物对应面）。
    stack: Arc<tokio::sync::Mutex<PacketStack>>,
    /// 隧道转发队列的聚合字节账本（票 #252，全部隧道共享）。
    queue_budget: Arc<QueueByteBudget>,
    /// 单隧道转发队列字节上限 = `TUNNEL_QUEUE_SIZE × mtu`（票 #252）。
    tunnel_queue_bytes_per_tunnel: usize,
    /// 栈内源 UDP 会话表（票 #244）：会话数 + 在队字节双上限，30s 空闲清扫。
    udp_sessions: std::sync::Mutex<HashMap<smoltcp::wire::IpEndpoint, UdpSessionEntry>>,
    /// 源 UDP 会话队列的聚合字节账本（票 #244，全部源共享）。
    udp_budget: Arc<QueueByteBudget>,
    /// 单源会话队列字节上限 = `UDP_QUEUE_CAP × mtu`（票 #244）。
    udp_queue_bytes_per_session: usize,
    dispatch: Arc<dyn DispatchHandler>,
    /// §3.5.6 ①类托管：server 任务账本（driver loop + 隧道泵 + 栈桥）。
    scope: ComponentScope,
    closed: std::sync::atomic::AtomicBool,
    /// 栈 driver 唤醒信号：任一生产者 ingest_rx/poll 后通知 driver 处理
    /// drain_tx / drain_accepted / drain_udp；close 也用它收掉 driver。
    driver_wake: Arc<Notify>,
    /// 所属 Instance 认证登记表的世代注销凭据（GH #730）：`close`/Drop 按世代
    /// 撤销，绝不误删后来登记的新 server。
    auth_binding:
        std::sync::Mutex<Option<(Arc<hub::MasqueAuthRegistry>, hub::MasqueAuthRegistration)>>,
}

impl MasqueServer {
    /// 构造服务端（Go `NewServer`）：建栈 + spawn driver loop。
    ///
    /// `scope` 由装配面持有（listener close 时经 [`Self::close`] 收口）。
    pub fn new(
        tag: impl Into<String>,
        settings: MasqueServerSettings,
        dispatch: Arc<dyn DispatchHandler>,
        scope: ComponentScope,
    ) -> io::Result<Arc<Self>> {
        let tag = tag.into();
        let mut pools = Vec::with_capacity(settings.addresses.len());
        let mut local = Vec::with_capacity(settings.addresses.len());
        for prefix in &settings.addresses {
            let pool = AddressPool::new(prefix.clone())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            local.push(pool.server_addr());
            pools.push(std::sync::Mutex::new(pool));
        }
        // 本机栈地址 = 各池服务器自身地址（Go CreateNetTUN(local, nil, mtu, s)）。
        // B5 回归锚（b5_e2e）：前缀长度必须取地址族位长（32/128）——曾误传 u8::MAX，
        // smoltcp `IpCidr::new` 对 v4/v6 上限断言（wire/ipv4.rs:114）即 panic，
        // 任何真装配路径（serve/任意 v4 池入站）必炸。
        let cidrs: Vec<smoltcp::wire::IpCidr> =
            local.iter().map(|a| ip_to_cidr(*a, ip_bit_len(*a))).collect();
        let stack = Arc::new(tokio::sync::Mutex::new(PacketStack::new(&cidrs, settings.mtu)));
        let server = Arc::new(Self {
            tag,
            validator: Validator::new(settings.users),
            pools,
            local,
            tunnels: std::sync::Mutex::new(HashMap::new()),
            stack,
            queue_budget: Arc::new(QueueByteBudget::new(TUNNEL_TOTAL_QUEUE_BYTES)),
            tunnel_queue_bytes_per_tunnel: TUNNEL_QUEUE_SIZE.saturating_mul(settings.mtu),
            udp_sessions: std::sync::Mutex::new(HashMap::new()),
            udp_budget: Arc::new(QueueByteBudget::new(UDP_TOTAL_QUEUE_BYTES)),
            udp_queue_bytes_per_session: UDP_QUEUE_CAP.saturating_mul(settings.mtu),
            dispatch,
            scope,
            closed: std::sync::atomic::AtomicBool::new(false),
            driver_wake: Arc::new(Notify::new()),
            auth_binding: std::sync::Mutex::new(None),
        });
        server.spawn_driver_loop();
        Ok(server)
    }

    /// 绑定所属 Instance 的认证登记表收据（GH #730；`serve` 装配成功后调用）。
    pub fn bind_auth(
        &self,
        registry: Arc<hub::MasqueAuthRegistry>,
        receipt: hub::MasqueAuthRegistration,
    ) {
        *self.auth_binding.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((registry, receipt));
    }

    /// 按世代撤销本 server 的认证登记（幂等；重复调用无效果）。
    fn revoke_auth(&self) {
        let binding =
            self.auth_binding.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        if let Some((registry, receipt)) = binding {
            registry.revoke(receipt);
        }
    }

    /// 闸门（Basic 认证 + 地址分配；Go `Process` 前置段）。
    ///
    /// 认证失败 = 401 + `WWW-Authenticate`；无地址可分 = 503；分配结果经
    /// [`GateGrant::extra`] 传给 acceptor。日志只记 email（R8 SecretMasking）。
    #[must_use]
    pub fn gate(self: &Arc<Self>) -> TunnelGate {
        let server = Arc::clone(self);
        Arc::new(move |meta: &RequestMeta| {
            let (Some(user), Some(pass)) = (&meta.auth_user, &meta.auth_pass) else {
                LOG.warn(format!("masque: missing credentials from {}", meta.peer));
                return Err(GateDeny::Auth);
            };
            let Some(account) = server.validator.get(user, pass) else {
                // 401 面（Go :271-282：Reject + access rejected；只记 email 不记密码）。
                LOG.warn(format!("masque: authentication failed for {user} from {}", meta.peer));
                return Err(GateDeny::Auth);
            };
            let email = account.email.clone();
            let level = account.level;
            // 每池分配一址（Go :287-292）；无地址 = 503（Go :289-293）。
            let mut addrs = Vec::with_capacity(server.pools.len());
            for pool in &server.pools {
                let mut p = pool.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(addr) = p.allocate() {
                    addrs.push(addr);
                }
            }
            if addrs.is_empty() {
                LOG.warn(format!("masque: no address left to assign for {email}"));
                return Err(GateDeny::Unavailable);
            }
            LOG.info(format!(
                "masque: tunnel from {} assigned {addrs:?} (user {email})",
                meta.peer
            ));
            Ok(GateGrant {
                email,
                level,
                extra: Some(Arc::new(TunnelAllocation { addrs, server: Arc::downgrade(&server) })
                    as Arc<dyn std::any::Any + Send + Sync>),
            })
        })
    }

    /// 隧道接受器（Go `addConn` → worker Process 对应面）。
    #[must_use]
    pub fn acceptor(self: &Arc<Self>) -> Arc<dyn TunnelAcceptor> {
        Arc::new(ServerAcceptor(Arc::clone(self)))
    }

    /// 关闭服务端（Go `Server.Close`）：关闸 + 关全部活跃隧道。
    pub fn close(&self) {
        self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
        self.driver_wake.notify_one();
        // GH #730：只撤销本 server 自己的世代登记（不误删后来登记的新 server）。
        self.revoke_auth();
        self.scope.close_gate();
        let tunnels: Vec<Arc<TunnelHandle>> = self
            .tunnels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        // drop 隧道句柄 = queue 关闭 = 写泵退出；读泵随 scope cancel/EOF 收敛。
        let mut map = self.tunnels.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        map.clear();
        drop(tunnels);
        // 源 UDP 会话表一并摘除（票 #244）：sender 全 drop ⇒ owner task 收尾，
        // 在队命令随 Drop 归还字节（账本回到基线）。
        self.udp_sessions.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
    }

    fn spawn_driver_loop(self: &Arc<Self>) {
        let server = Arc::clone(self);
        let driver_wake = Arc::clone(&self.driver_wake);
        let _ = self.scope.spawn(async move {
            // 事件驱动（替代旧 50ms 固定节拍）：smoltcp 出站包（tx_wake）、握手完成
            // （accept_waker）、任一生产者 ingest_rx/poll 后（driver_wake）都即时唤醒；
            // 仅协议定时器（poll_delay）与 30s 空闲清扫需要定时唤醒。
            let (accept_wake, accept_waker) = crate::relay::notify_waker();
            let tx_wake = {
                let mut stack = server.stack.lock().await;
                stack.set_accept_waker(accept_waker);
                stack.tx_wake()
            };
            let sweep_interval = Duration::from_millis(SWEEP_INTERVAL_MS);
            let mut next_sweep = tokio::time::Instant::now() + sweep_interval;
            loop {
                // bd xukwf：closed 后协作退出（本任务持强 Arc，闸关不杀在途；
                // serve 装配 Err 路径靠 close() 的这一标志收掉泄漏）。
                if server.closed.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                let now = nanos_now();
                let do_sweep = tokio::time::Instant::now() >= next_sweep;
                if do_sweep {
                    next_sweep = tokio::time::Instant::now() + sweep_interval;
                }
                let deadline = {
                    let mut stack = server.stack.lock().await;
                    stack.poll(smoltcp::time::Instant::now());
                    // 栈出站包 → 按目的路由到隧道（Go readFromStack；无隧道 = 丢）。
                    for pkt in stack.drain_tx() {
                        let Some(dst) = packet_destination(&pkt) else { continue };
                        let tunnel = server.lookup(&dst);
                        if let Some(t) = tunnel {
                            t.send(pkt);
                        }
                    }
                    // TCP accept → duplex 中继 + dispatch（Go HandleConnection 对应面）。
                    for event in stack.drain_accepted() {
                        server.bridge_tcp_accept(&mut stack, event);
                    }
                    // UDP → per-源会话（Go udp forwarder 对应面）。
                    for (dst, src, payload) in stack.drain_udp(now) {
                        forward_udp_datagram(&server, &server.udp_sessions, dst, src, payload, now);
                    }
                    // 老化清扫（wireguard 同款：UDP 会话 + TCP 监听槽）。
                    if do_sweep {
                        let idle = (UDP_SESSION_IDLE_SECS as i64) * 1_000_000_000;
                        stack.sweep_udp(now, idle);
                        stack.sweep_listens(now, idle);
                    }
                    crate::relay::next_protocol_deadline(&mut stack)
                };
                if do_sweep {
                    // UDP 会话表摘除（锁外判定过期）。
                    sweep_udp_sessions(&server.udp_sessions, now);
                }
                if server.closed.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                let wake_at = deadline.map_or(next_sweep, |dl| dl.min(next_sweep));
                tokio::select! {
                    _ = driver_wake.notified() => {},
                    _ = tx_wake.notified() => {},
                    _ = accept_wake.notified() => {},
                    _ = tokio::time::sleep_until(wake_at) => {},
                }
            }
        });
    }

    /// 通知 driver 处理刚 ingest/poll 进栈的包（UDP 接收与 accept 事件无专用
    /// socket waker，由生产者显式唤醒）。
    fn wake_driver(&self) {
        self.driver_wake.notify_one();
    }

    /// 活跃隧道查表（Go `s.lookup`）。
    fn lookup(&self, addr: &IpAddr) -> Option<Arc<TunnelHandle>> {
        self.tunnels.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(addr).cloned()
    }

    /// 隧道转发队列的字节账本快照（票 #252；O(1)，供运维观测）。
    #[must_use]
    pub fn tunnel_queue_stats(&self) -> TunnelQueueStats {
        TunnelQueueStats {
            queued_bytes: self.queue_budget.used(),
            high_water_bytes: self.queue_budget.high_water(),
            dropped_packets: self.queue_budget.dropped(),
        }
    }

    /// 源 UDP 会话表与命令队列快照（票 #244；O(会话数) 仅取表长，供运维观测）。
    #[must_use]
    pub fn udp_session_stats(&self) -> UdpSessionStats {
        UdpSessionStats {
            sessions: self
                .udp_sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len(),
            queued_bytes: self.udp_budget.used(),
            high_water_bytes: self.udp_budget.high_water(),
            dropped_packets: self.udp_budget.dropped(),
        }
    }

    /// 目的地址是否落在任一池前缀内（Go `s.inPool`）。
    fn in_pool(&self, addr: &IpAddr) -> bool {
        self.pools.iter().any(|p| {
            p.lock()
                .map(|p| p.prefix_contains(*addr))
                .unwrap_or_else(|e| e.into_inner().prefix_contains(*addr))
        })
    }

    /// TCP accept 桥（Go `HandleConnection` 对应面；锁内调用——同步 spawn 面）。
    fn bridge_tcp_accept(
        &self,
        stack: &mut PacketStack,
        event: xray_frame::ipstack::TcpAcceptEvent,
    ) {
        let Some(dest) = ip_endpoint_to_destination(event.local.as_ref()) else {
            LOG.warn(format!(
                "masque tcp accept: no local endpoint, dropping remote={}",
                event.remote
            ));
            stack.remove_socket(event.handle);
            return;
        };
        let (client_to_relay, relay_from_client) = tokio::io::duplex(DUPLEX_BUF);
        let (relay_to_client, client_from_relay) = tokio::io::duplex(DUPLEX_BUF);
        let link = xray_transport::link::Link::new(
            new_reader(client_from_relay),
            new_writer(client_to_relay),
        );
        let relay = crate::relay::StackTcpRelay {
            from_client: relay_from_client,
            to_client: relay_to_client,
            stack: Arc::clone(&self.stack),
            handle: event.handle,
        };
        // 票 #247：准入配额随 relay 任务存活（正常结束 / spawn 失败 / 取消都 Drop 归还）。
        let permit = event.permit;
        let _ = self.scope.spawn(async move {
            let _permit = permit;
            relay.run().await
        });
        // AccessContext（Go :448-470 ContextWithAccessMessage 面；email/level 由
        // 隧道归属用户填充——注册表键 = 分配地址）。
        let src_ip = endpoint_to_ip(&event.remote.addr);
        let (email, level) = src_ip
            .and_then(|ip| self.lookup(&ip))
            .map(|t| (t.user_email.clone(), t.user_level))
            .unwrap_or_default();
        let access = AccessContext {
            from: event.remote.to_string(),
            email,
            level,
            inbound_tag: self.tag.clone(),
            inbound_name: MASQUE_PROTOCOL.to_owned(),
            ..Default::default()
        };
        let dispatch = Arc::clone(&self.dispatch);
        let _ = self.scope.spawn(async move {
            dispatch.dispatch_with_access(&dest, link, access).await;
        });
    }
}

/// 隧道 acceptor 壳（`MasqueServer` → `Arc<dyn TunnelAcceptor>`）。
struct ServerAcceptor(Arc<MasqueServer>);

impl TunnelAcceptor for ServerAcceptor {
    fn add_tunnel(&self, conn: ServerConn) {
        let server = Arc::clone(&self.0);
        let scope = server.scope.clone();
        // 拒发分流与计数归持有件（闸关 DEBUG / 容量限频 WARN）；站点只消费 Err。
        let _ = scope.spawn(process_tunnel(server, conn));
    }
}

/// 单隧道处理（Go `Process` 后半 + `readFromTunnel` + `serveAddressRequests` +
/// `writeToTunnel` 三泵合一本任务族）。
async fn process_tunnel(server: Arc<MasqueServer>, conn: ServerConn) {
    // gate 产物面（accept 消费 conn 前取出）。
    let email = conn.grant.email.clone();
    let level = conn.grant.level;
    // gate 租约（opaque 下转）：`addrs` 只经租约可取，租约活到任务结束即完成
    // 摘表 + 池归还（Go `defer s.release`；任何早退路径都覆盖，bd ioeeb）。
    let grant_extra = conn.grant.extra.clone();
    let Some(allocation) = grant_extra.as_ref().and_then(|a| a.downcast_ref::<TunnelAllocation>())
    else {
        let _ = conn.reject(GateDeny::Unavailable);
        return;
    };
    if allocation.addrs.is_empty() {
        let _ = conn.reject(GateDeny::Unavailable);
        return;
    }
    let addrs: &[IpAddr] = &allocation.addrs;
    // accept：200 + upgraded IO（Go sconn.Accept()）。
    let stream = match conn.accept().await {
        Ok(s) => s,
        Err(e) => {
            LOG.warn(format!("masque: failed to accept the tunnel: {e}"));
            return;
        },
    };
    let mut session = stream.into_session();
    // 地址分配 + 全路由通告（Go :305-317 AssignAddresses/AdvertiseRoute）。
    let mut writer = match session.writer() {
        Ok(w) => w,
        Err(e) => {
            LOG.warn(format!("masque: tunnel closed before configure: {e}"));
            return;
        },
    };

    let prefixes: Vec<IpPrefix> =
        addrs.iter().map(|a| IpPrefix { addr: *a, prefix_len: ip_bit_len(*a) }).collect();
    if let Err(e) = writer.assign_addresses(&prefixes) {
        LOG.warn(format!("masque: assign_addresses failed: {e}"));
        return;
    }
    if let Err(e) = writer.advertise_route(&full_routes(addrs)) {
        LOG.warn(format!("masque: advertise_route failed: {e}"));
        return;
    }

    // 注册隧道表（Go s.register；server 关闭态 = 拒）。
    {
        let (queue_tx, mut queue_rx) = mpsc::channel(TUNNEL_QUEUE_SIZE);
        let queue = TunnelQueue::new(
            queue_tx,
            server.tunnel_queue_bytes_per_tunnel,
            Arc::clone(&server.queue_budget),
        );
        {
            let mut map = server.tunnels.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if server.closed.load(std::sync::atomic::Ordering::SeqCst) {
                LOG.warn("masque: server closed, tunnel rejected");
                return;
            }
            for addr in addrs {
                map.insert(
                    *addr,
                    Arc::new(TunnelHandle {
                        queue: Arc::clone(&queue),
                        user_email: email.clone(),
                        user_level: level,
                    }),
                );
            }
        }
        // 写泵（Go writeToTunnel）：队列 → send_packet；ICMP 回灌进栈。
        let pump_writer = match session.writer() {
            Ok(w) => w,
            Err(e) => {
                LOG.warn(format!("masque: tunnel closed before configure: {e}"));
                return;
            },
        };
        let stack = Arc::clone(&server.stack);
        let _ = server.scope.spawn(async move {
            let mut writer = pump_writer;
            while let Some(TunnelPacket { payload, _lease: lease }) = queue_rx.recv().await {
                // 票 #252：出队即归还字节（发送失败也不占队列账本）。
                drop(lease);
                match writer.send_packet(&payload).await {
                    Ok(Some(icmp)) => {
                        let mut s = stack.lock().await;
                        s.ingest_rx(icmp);
                        s.poll(smoltcp::time::Instant::now());
                    },
                    Ok(None) => {},
                    Err(_) => break,
                }
            }
            // 写泵早退/取消：queue_rx Drop 时 channel 残留包头随之 Drop，租约归还。
        });
    }

    // 读泵（Go readFromTunnel）：隧道包 → 隧道间转发 / 本机栈。
    // 本隧道句柄（Go other != t 的回环判定锚：注册表命中的是自己的地址 =
    // 目的地址是本隧道分配地址 = 回环，丢弃）。
    let self_handle = addrs.first().and_then(|a| server.lookup(a));
    let mut request_rx = session.take_request_rx();
    loop {
        tokio::select! {
            pkt = session.recv_packet() => match pkt {
                Ok(packet) => {
                    let Some(dst) = packet_destination(&packet) else { continue };
                    if is_link_local_or_multicast(&dst) {
                        continue;
                    }
                    if let Some(other) = server.lookup(&dst) {
                        // 隧道间转发（Go :405-413）：命中其他隧道 → 512 有界
                        // 队列（满丢弃 + debug 留痕）；命中自己 = 回环丢弃。
                        if let Some(handle) = &self_handle {
                            if Arc::ptr_eq(&other, handle) {
                                continue;
                            }
                        }
                        if !other.send(packet) {
                            LOG.debug(format!(
                                "masque: tunnel-to-tunnel queue full, packet to {dst} dropped"
                            ));
                        }
                        continue;
                    }
                    if server.in_pool(&dst) && !server.local.contains(&dst) {
                        continue;
                    }
                    {
                        let mut stack = server.stack.lock().await;
                        stack.ingest_rx(packet);
                        stack.poll(smoltcp::time::Instant::now());
                    }
                    server.wake_driver();
                },
                Err(_) => break,
            },
            req = async {
                match request_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                let Some(entries) = req else { continue };
                serve_address_request(&mut writer, addrs, entries);
            }
        }
    }
}

/// 地址请求回应（Go `serveAddressRequests` 单批）：请求条目按族匹配已分配
/// 地址（首个未用）；其余已分配地址作为 additional（request_id = 0）。
fn serve_address_request(
    writer: &mut SessionWriter,
    addrs: &[IpAddr],
    req: Vec<AddressRequestEntry>,
) {
    let mut used: Vec<bool> = vec![false; addrs.len()];
    let mut assigned: Vec<AssignedAddress> = Vec::with_capacity(req.len());
    for entry in &req {
        let req_v4 = entry.prefix.addr.is_ipv4();
        let mut hit = None;
        for (i, addr) in addrs.iter().enumerate() {
            if addr.is_ipv4() == req_v4 && !used[i] {
                used[i] = true;
                hit = Some(addr);
                break;
            }
        }
        let prefix = hit.map_or_else(
            || reject_prefix_for(&entry.prefix.addr),
            |a| IpPrefix { addr: *a, prefix_len: ip_bit_len(*a) },
        );
        assigned.push(AssignedAddress { request_id: entry.request_id, prefix });
    }
    for (i, addr) in addrs.iter().enumerate() {
        if !used[i] {
            assigned.push(AssignedAddress {
                request_id: 0,
                prefix: IpPrefix { addr: *addr, prefix_len: ip_bit_len(*addr) },
            });
        }
    }
    if let Err(e) = writer.respond_assignments(assigned) {
        // 写面已断 = 客户端拿不到地址分配，隧道不可用（非瞬断）。
        LOG.warn(format!("masque: respond_assignments failed: {e}"));
    }
}

/// 同族拒绝前缀（Go `address.go` Respond 拒绝形态）。
fn reject_prefix_for(addr: &IpAddr) -> IpPrefix {
    match addr {
        IpAddr::V4(_) => {
            IpPrefix { addr: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), prefix_len: 32 }
        },
        IpAddr::V6(_) => {
            IpPrefix { addr: IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), prefix_len: 128 }
        },
    }
}

/// 全路由通告（Go `fullRoutes`）：有 v4 分配 → 0.0.0.0-255.255.255.255；
/// 有 v6 分配 → ::-全 ffff（Go AddrFrom16 全 0xff）。
fn full_routes(addrs: &[IpAddr]) -> Vec<IpRoute> {
    let mut routes = Vec::with_capacity(2);
    if addrs.iter().any(|a| a.is_ipv4()) {
        routes.push(IpRoute {
            start_ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            end_ip: IpAddr::V4(std::net::Ipv4Addr::BROADCAST),
            ip_protocol: 0,
        });
    }
    if addrs.iter().any(|a| a.is_ipv6()) {
        routes.push(IpRoute {
            start_ip: IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            end_ip: IpAddr::V6(std::net::Ipv6Addr::from([0xff_u8; 16])),
            ip_protocol: 0,
        });
    }
    routes
}

/// 包目的提取（Go `packetDestination`）：v4 [16:20] / v6 [24:40]。
fn packet_destination(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => Some(IpAddr::V4(std::net::Ipv4Addr::new(
            packet[16], packet[17], packet[18], packet[19],
        ))),
        6 if packet.len() >= 40 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(&packet[24..40]);
            Some(IpAddr::V6(std::net::Ipv6Addr::from(o)))
        },
        _ => None,
    }
}

/// link-local 单播 / 多播丢弃（Go `IsLinkLocalUnicast/IsMulticast`）。
fn is_link_local_or_multicast(addr: &IpAddr) -> bool {
    match addr {
        IpAddr::V4(v) => v.is_link_local() || v.is_multicast(),
        // fe80::/10（Go IsLinkLocalUnicast）+ ff00::/8（多播）。
        IpAddr::V6(v) => {
            let seg = v.segments();
            (seg[0] & 0xffc0) == 0xfe80 || (seg[0] & 0xff00) == 0xff00
        },
    }
}

fn ip_bit_len(a: IpAddr) -> u8 {
    if a.is_ipv4() { 32 } else { 128 }
}

fn endpoint_to_ip(addr: &smoltcp::wire::IpAddress) -> Option<IpAddr> {
    match addr {
        smoltcp::wire::IpAddress::Ipv4(v4) => {
            Some(IpAddr::V4(std::net::Ipv4Addr::from(v4.octets())))
        },
        smoltcp::wire::IpAddress::Ipv6(v6) => {
            Some(IpAddr::V6(std::net::Ipv6Addr::from(v6.octets())))
        },
    }
}

/// smoltcp IpEndpoint（可空）→ Destination（TCP）。
fn ip_endpoint_to_destination(local: Option<&smoltcp::wire::IpEndpoint>) -> Option<Destination> {
    let ep = local?;
    let address = match ep.addr {
        smoltcp::wire::IpAddress::Ipv4(v4) => Address::IPv4(std::net::Ipv4Addr::from(v4.octets())),
        smoltcp::wire::IpAddress::Ipv6(v6) => Address::IPv6(std::net::Ipv6Addr::from(v6.octets())),
    };
    Some(Destination::new(address, Port::new(ep.port), Network::TCP))
}

/// `ip/len` → smoltcp IpCidr（ipstack 装配面）。
fn ip_to_cidr(addr: IpAddr, len: u8) -> smoltcp::wire::IpCidr {
    let address = match addr {
        IpAddr::V4(v) => smoltcp::wire::IpAddress::Ipv4(
            #[allow(clippy::incompatible_msrv)] // 工作区实际工具链新于 MSRV=1.85，该 API 受控使用
            smoltcp::wire::Ipv4Address::from(v.octets()),
        ),
        IpAddr::V6(v) => smoltcp::wire::IpAddress::Ipv6(
            #[allow(clippy::incompatible_msrv)] // 工作区实际工具链新于 MSRV=1.85，该 API 受控使用
            smoltcp::wire::Ipv6Address::from(v.octets()),
        ),
    };
    smoltcp::wire::IpCidr::new(address, len)
}

/// 墙钟纳秒（wireguard nanos_now 同款：compat clock 端口）。
fn nanos_now() -> i64 {
    xray_frame::ipstack::nanos_now()
}

// ===== UDP 会话桥（wireguard run_wg_udp_session 同构） =====

#[derive(Debug)]
enum UdpCmd {
    /// 一条待发送数据报；`_lease` 持有它在队期间的字节账（Drop 即归还）。
    Send { dest: Destination, payload: Vec<u8>, _lease: QueueByteLease },
}

#[derive(Debug)]
struct UdpSessionEntry {
    cmd_tx: mpsc::Sender<UdpCmd>,
    last_used_nanos: i64,
    /// 本源在队字节（per-源账本，租约 Drop 归还）。
    queued: Arc<AtomicUsize>,
}

type UdpSessions = std::sync::Mutex<HashMap<smoltcp::wire::IpEndpoint, UdpSessionEntry>>;

/// 入队未成功的原因（票 #244：非阻塞 drop-newest，禁无限等待者）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UdpDropReason {
    /// 单源或聚合字节上限触顶（`reserve` 已记一次丢弃）。
    Budget,
    /// channel 满（`UDP_QUEUE_CAP` 包计数上限）。
    QueueFull,
    /// 会话已被 outbound 关闭。
    QueueClosed,
}

/// 单条数据报入队（票 #244）：先预扣 per-源 + 聚合字节，再非阻塞投递。
///
/// 失败时字节账本不滞留（租约随命令 Drop）；预算拒发在 `reserve_lease` 内记丢弃，
/// channel 满/关的选择归调用方记。
fn try_enqueue_datagram(
    budget: &Arc<QueueByteBudget>,
    entry: &UdpSessionEntry,
    per_session_cap: usize,
    dest: Destination,
    payload: Vec<u8>,
) -> Result<(), UdpDropReason> {
    let Some(lease) = budget.reserve_lease(&entry.queued, per_session_cap, payload.len()) else {
        return Err(UdpDropReason::Budget);
    };
    match entry.cmd_tx.try_send(UdpCmd::Send { dest, payload, _lease: lease }) {
        Ok(()) => Ok(()),
        Err(mpsc::error::TrySendError::Full(_)) => Err(UdpDropReason::QueueFull),
        Err(mpsc::error::TrySendError::Closed(_)) => Err(UdpDropReason::QueueClosed),
    }
}

/// 单个 UDP 数据报路由（Go `udpConnectionHandler.HandlePacket` 对应面）：
/// per-源命中即入队；未命中建会话（owner task 独占 UdpDispatchSession）。
///
/// 上限三层（票 #244）：包计数 = [`UDP_QUEUE_CAP`]，单源字节 =
/// `UDP_QUEUE_CAP × mtu`，聚合字节 = [`UDP_TOTAL_QUEUE_BYTES`]，会话数 =
/// [`UDP_MAX_SESSIONS`]。任一层触顶一律 **drop-newest**（丢当前包/拒新建），
/// 既有源不受影响。首个数据报不占队列账（进 owner task 时即被消费，单包 ≤ mtu
/// 且会话数有上限 ⇒ 天然有界）。
#[allow(
    clippy::too_many_arguments,
    reason = "8/7 参：per-报文构造 = 4 次 Arc clone（UDP 快路新增分配），借用结构体无语义收益（wireguard 同款台账）"
)]
fn forward_udp_datagram(
    server: &Arc<MasqueServer>,
    sessions: &UdpSessions,
    dst: smoltcp::wire::IpEndpoint,
    src: smoltcp::wire::IpEndpoint,
    payload: Vec<u8>,
    now: i64,
) {
    let Some(dest_addr) = endpoint_to_ip(&dst.addr) else { return };
    let addr = match dest_addr {
        std::net::IpAddr::V4(v4) => Address::IPv4(v4),
        std::net::IpAddr::V6(v6) => Address::IPv6(v6),
    };
    let dest = Destination::new(addr, Port::new(dst.port), Network::UDP);
    let mut map = sessions.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(entry) = map.get_mut(&src) {
        entry.last_used_nanos = now;
        if let Err(reason) = try_enqueue_datagram(
            &server.udp_budget,
            entry,
            server.udp_queue_bytes_per_session,
            dest,
            payload,
        ) {
            if reason != UdpDropReason::Budget {
                server.udp_budget.record_drop();
            }
            LOG.debug(format!("masque udp: packet dropped src={src} dst={dst} reason={reason:?}"));
            if reason == UdpDropReason::QueueClosed {
                // outbound 已关：摘表，下一包按新源重建会话。
                map.remove(&src);
            }
        }
        return;
    }
    if map.len() >= UDP_MAX_SESSIONS {
        server.udp_budget.record_drop();
        LOG.warn(format!(
            "masque udp: session table full ({UDP_MAX_SESSIONS}), new source rejected src={src}"
        ));
        return;
    }
    let (cmd_tx, cmd_rx) = mpsc::channel(UDP_QUEUE_CAP);
    let stack = Arc::clone(&server.stack);
    let dispatch = Arc::clone(&server.dispatch);
    let tag = server.tag.clone();
    let _ = server.scope.spawn(run_udp_session(dispatch, cmd_rx, stack, src, dest, payload, tag));
    map.insert(
        src,
        UdpSessionEntry { cmd_tx, last_used_nanos: now, queued: Arc::new(AtomicUsize::new(0)) },
    );
}

/// UDP 会话 owner task（per-隧道内源；wireguard `run_wg_udp_session` 同构）。
async fn run_udp_session(
    dispatch: Arc<dyn DispatchHandler>,
    mut cmd_rx: mpsc::Receiver<UdpCmd>,
    stack: Arc<tokio::sync::Mutex<PacketStack>>,
    inner_src: smoltcp::wire::IpEndpoint,
    first_dest: Destination,
    first_payload: Vec<u8>,
    tag: String,
) {
    let mut session = UdpDispatchSession::new(dispatch);
    // 回包源 = 最近一次请求的原目标（会话换目标时跟随）。
    let mut reply_src = destination_to_endpoint(&first_dest);
    if session.send_packet(&first_dest, &first_payload).await.is_err() {
        LOG.warn(format!("masque udp: first send_packet failed src={inner_src}"));
        return;
    }
    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => match cmd {
                Some(UdpCmd::Send { dest, payload, .. }) => {
                    reply_src = destination_to_endpoint(&dest).or(reply_src);
                    if session.send_packet(&dest, &payload).await.is_err() {
                        LOG.warn(format!("masque udp: send_packet failed src={inner_src}"));
                        return;
                    }
                },
                None => return,
            },
            resp = session.recv_packet() => match resp {
                Ok(Some((source, payload))) => {
                    let Some(reply_src) = reply_src.or_else(|| destination_to_endpoint(&source)) else {
                        continue;
                    };
                    let mut s = stack.lock().await;
                    let sent = s.udp_send_reply(reply_src, &payload, inner_src, nanos_now());
                    s.poll(smoltcp::time::Instant::now());
                    if !sent {
                        LOG.warn(format!(
                            "masque udp: reply dropped (socket unavailable) src={inner_src}"
                        ));
                    }
                    drop(s);
                },
                Ok(None) | Err(_) => {
                    let _ = tag;
                    return;
                },
            },
        }
    }
}

/// Destination（仅 IP）→ smoltcp IpEndpoint；Domain 返回 None（回包无 IP 源）。
fn destination_to_endpoint(dest: &Destination) -> Option<smoltcp::wire::IpEndpoint> {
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

fn sweep_udp_sessions(sessions: &UdpSessions, now: i64) {
    let idle = (UDP_SESSION_IDLE_SECS as i64) * 1_000_000_000;
    // 判定与摘除同持一把锁 ⇒ 期间被续用的条目（`last_used_nanos` 已在入队路径刷新）
    // 不会被这条「过期」判据误删，无需世代号。
    let mut map = sessions.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let expired: Vec<smoltcp::wire::IpEndpoint> = map
        .iter()
        .filter(|(_, s)| now.saturating_sub(s.last_used_nanos) > idle)
        .map(|(k, _)| *k)
        .collect();
    for k in expired {
        map.remove(&k);
    }
}

// ===== TCP 栈内中继（wireguard WgTcpRelay 同构；smoltcp socket ↔ duplex） =====
// 实现在 [`crate::relay::StackTcpRelay`]（server/client 共用单份，禁第二副本）。

impl Drop for MasqueServer {
    fn drop(&mut self) {
        // 未经 close 直接 drop 也摘除自己的登记，不留陈旧闸。
        self.revoke_auth();
    }
}

// ===== 监听装配面（arm_builders 消费；finalmask B4.7 在 hub 侧终结） =====

/// MASQUE 服务端监听装配（hub + gate + acceptor 一体；Go `internet.Listen`
/// proxy worker 管线对应面）。
///
/// `settings.security != "tls"` 时 hub 内部硬错（extra 条款 MASQUE-TLS-REQUIRED）。
///
/// `auth`（GH #730）：所属 Instance 的认证登记表——`Some` 时把本 server 的 users
/// 闸登记进去（transport 形态同 Instance listener 委托认证；server close/Drop
/// 按世代撤销）；`None` = 不登记（只服务自身直连 listener）。
#[allow(
    clippy::too_many_arguments,
    reason = "8 参 = 监听装配上下文直译（addr/tag/settings/dispatch/scope/tls/sockopt）+ 所属 Instance 认证登记表（GH #730）"
)]
pub async fn serve(
    addr: std::net::SocketAddr,
    tag: impl Into<String>,
    settings: MasqueServerSettings,
    dispatch: Arc<dyn DispatchHandler>,
    scope: ComponentScope,
    stream_settings: StreamSettings,
    sockopt: SocketOptions,
    auth: Option<Arc<hub::MasqueAuthRegistry>>,
) -> io::Result<(Box<dyn TransportListener>, Arc<MasqueServer>)> {
    let server = MasqueServer::new(tag, settings, dispatch, scope)?;
    let gate = server.gate();
    let acceptor = server.acceptor();
    let listener =
        match hub::listen_masque(addr, &stream_settings, &sockopt, Arc::clone(&gate), acceptor)
            .await
        {
            Ok(l) => l,
            Err(e) => {
                // bd xukwf：bind/TLS 硬错路径显式收掉 driver 任务，不留无限循环残留。
                server.close();
                return Err(e);
            },
        };
    // 登记放在 bind 成功之后：bind 失败不留陈旧闸。登记带世代收据，server 的
    // close/Drop 按收据撤销（旧 server 摘不掉新 server 的记录）。
    if let Some(registry) = auth {
        let receipt = registry.register(gate);
        server.bind_auth(registry, receipt);
    }
    Ok((listener, server))
}

/// finalmask 配置探测（装配面报告用；实际 wrap 在 hub accept 路径）。
#[must_use]
pub fn has_finalmask(settings: &StreamSettings) -> bool {
    settings.finalmask_json.as_ref().is_some_and(|v| !v.is_null())
}

/// tcpmask manager 构造（B4.7：Go `hub.go:168-169 FinalMask.Listen` 对应面——
/// wrap 在 [`hub::listen_masque`] accept 路径内，本函数供装配面预检配置合法性）。
pub fn build_tcpmask(settings: &StreamSettings) -> io::Result<Option<Arc<TcpmaskManager>>> {
    if settings.finalmask_json.as_ref().is_none_or(|v| v.is_null()) {
        return Ok(None);
    }
    finalmask::build_tcpmask_manager_from_json(settings.finalmask_json.as_ref())
        .map(|m| Some(Arc::new(m)))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::*;

    fn user(email: &str, pass: &str) -> MasqueUser {
        MasqueUser { email: email.into(), password: pass.into(), level: 0 }
    }

    #[test]
    fn parse_rejects_missing_users() {
        let v = serde_json::json!({"address": ["10.0.0.1/24"]});
        assert!(parse_server_settings(&v).is_err(), "missing users must reject");
    }

    #[test]
    fn parse_rejects_empty_users() {
        let v = serde_json::json!({"users": [], "address": ["10.0.0.1/24"]});
        assert!(parse_server_settings(&v).is_err(), "empty users must reject");
    }

    #[test]
    fn parse_rejects_missing_address() {
        let v = serde_json::json!({"users": [{"pass": "p"}]});
        assert!(parse_server_settings(&v).is_err(), "missing address must reject");
    }

    #[test]
    fn parse_rejects_duplicate_family() {
        let v = serde_json::json!({
            "users": [{"pass": "p"}],
            "address": ["10.0.0.1/24", "10.0.1.1/24"]
        });
        assert!(parse_server_settings(&v).is_err(), "duplicate v4 family must reject");
    }

    #[test]
    fn parse_rejects_mtu_out_of_range() {
        let v =
            serde_json::json!({"users": [{"pass": "p"}], "address": ["10.0.0.1/24"], "mtu": 100});
        assert!(parse_server_settings(&v).is_err(), "mtu < 1280 must reject");
        let v =
            serde_json::json!({"users": [{"pass": "p"}], "address": ["10.0.0.1/24"], "mtu": 65536});
        assert!(parse_server_settings(&v).is_err(), "mtu > 65535 must reject");
    }

    #[test]
    fn parse_accepts_valid_and_defaults_mtu() {
        let v = serde_json::json!({
            "users": [{"pass": "p", "email": "a@b", "level": 2}],
            "address": ["10.0.0.1/24", "fd00::1/120"]
        });
        let s = parse_server_settings(&v).expect("valid settings");
        assert_eq!(s.users.len(), 1);
        assert_eq!(s.users[0].level, 2);
        assert_eq!(s.addresses.len(), 2);
        assert_eq!(s.mtu, MIN_PACKET_SIZE);
    }

    #[test]
    fn validator_constant_time_get() {
        let v = Validator::new(vec![user("Alice@x", "secret")]);
        assert!(v.get("alice@x", "secret").is_some(), "email lowercase-normalized");
        assert!(v.get("alice@x", "wrong").is_none());
        assert!(v.get("nobody@x", "secret").is_none());
    }

    #[test]
    fn full_routes_per_family() {
        let r = full_routes(&[IpAddr::V4("10.0.0.2".parse().unwrap())]);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].start_ip, IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        assert_eq!(r[0].end_ip, IpAddr::V4(std::net::Ipv4Addr::BROADCAST));
        let r = full_routes(&[
            IpAddr::V4("10.0.0.2".parse().unwrap()),
            IpAddr::V6("fd00::2".parse().unwrap()),
        ]);
        assert_eq!(r.len(), 2);
        assert_eq!(r[1].end_ip, IpAddr::V6(std::net::Ipv6Addr::from([0xff_u8; 16])));
    }

    #[test]
    fn packet_destination_extraction() {
        // v4：dst 在 [16:20]。
        let mut p = vec![0x45u8; 20];
        p[16..20].copy_from_slice(&[8, 8, 8, 8]);
        assert_eq!(packet_destination(&p), Some(IpAddr::V4("8.8.8.8".parse().unwrap())));
        // link-local 丢弃。
        assert!(is_link_local_or_multicast(&IpAddr::V4("169.254.1.1".parse().unwrap())));
        assert!(is_link_local_or_multicast(&IpAddr::V4("224.0.0.1".parse().unwrap())));
        assert!(!is_link_local_or_multicast(&IpAddr::V4("8.8.8.8".parse().unwrap())));
        assert!(is_link_local_or_multicast(&IpAddr::V6("fe80::1".parse().unwrap())));
    }

    /// bd xukwf：装配失败（TLS 硬错/bind 失败）路径必须收掉 driver 任务，
    /// 不留无限循环残留（驱动循环持强 Arc，close 不收 = 活到 runtime 结束）。
    #[tokio::test]
    async fn serve_assembly_failure_reaps_driver_task() {
        #[derive(Debug)]
        struct NullDispatch;
        impl DispatchHandler for NullDispatch {
            fn tag(&self) -> &str {
                "masque-serve-test"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                _link: xray_transport::link::Link,
            ) -> xray_app_dispatcher::default::PinFuture<()> {
                Box::pin(async {})
            }
        }
        let settings = parse_server_settings(&serde_json::json!({
            "users": [{"pass": "p"}],
            "address": ["10.0.0.2/29"]
        }))
        .expect("settings");
        let scope = ComponentScope::new("masque-serve-test");
        let probe = scope.clone();
        let result = serve(
            "127.0.0.1:0".parse().expect("addr"),
            "masque-serve-test",
            settings,
            Arc::new(NullDispatch),
            scope,
            StreamSettings::default(), // security ≠ "tls" ⇒ listen_masque 硬错
            SocketOptions::default(),
            None,
        )
        .await;
        assert!(result.is_err(), "non-tls settings must fail serve");
        // close() 直接唤醒 driver（driver_wake），无需等固定节拍。
        for _ in 0..50 {
            if probe.in_flight() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(probe.in_flight(), 0, "driver task must be reaped after assembly failure");
    }
    /// 单 v4 /29 池的测试服务端（租约单测用；dispatch 不被调用）。
    fn test_server() -> Arc<MasqueServer> {
        #[derive(Debug)]
        struct NullDispatch;
        impl DispatchHandler for NullDispatch {
            fn tag(&self) -> &str {
                "masque-lease-test"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                _link: xray_transport::link::Link,
            ) -> xray_app_dispatcher::default::PinFuture<()> {
                Box::pin(async {})
            }
        }
        let settings = MasqueServerSettings {
            users: vec![user("u@t", "p")],
            addresses: vec![IpPrefix { addr: "10.0.0.2".parse().expect("addr"), prefix_len: 29 }],
            mtu: MIN_PACKET_SIZE,
        };
        MasqueServer::new(
            "masque-lease-test",
            settings,
            Arc::new(NullDispatch),
            ComponentScope::new("masque-lease-test"),
        )
        .expect("server")
    }

    /// 池内可分配地址快照（取尽后全部归还，不改变占用态）。
    fn free_addrs(server: &MasqueServer) -> Vec<IpAddr> {
        let mut p = server.pools[0].lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out = Vec::new();
        while let Some(a) = p.allocate() {
            out.push(a);
        }
        for a in &out {
            p.release(a);
        }
        out
    }

    /// bd ioeeb：租约 Drop 必须摘表 + 归还地址池（Go `defer s.release`）。
    ///
    /// 走真实 gate 分配路径（`server.gate()` 产物即租约）：隧道任务/conn 任一
    /// 结束形态都由 Drop 覆盖，否则池被早退隧道耗尽后全体 503。
    #[tokio::test]
    async fn gate_allocation_releases_pool_on_drop() {
        let server = test_server();
        let gateway = server.gate();
        let meta = RequestMeta {
            method: "CONNECT".parse().expect("method"),
            path: String::new(),
            query: None,
            protocol: "connect-ip".into(),
            authority: String::new(),
            auth_user: Some("u@t".into()),
            auth_pass: Some("p".into()),
            peer: "127.0.0.1:1234".parse().expect("peer"),
        };
        let grant = gateway(&meta).expect("gate grants an address");
        let leased = grant
            .extra
            .as_ref()
            .and_then(|a| a.downcast_ref::<TunnelAllocation>())
            .expect("gate 产物须含租约")
            .addrs
            .clone();
        assert_eq!(leased.len(), 1, "单 v4 池 = 一址");
        // 租约占用期：池内只剩 4 条（/29 五个可分配地址，跳过服务器 10.0.0.2）。
        assert_eq!(free_addrs(&server).len(), 4, "gate 已租走 1 条");
        // 模拟已注册后早退：表条目也必须随租约 Drop 摘除。
        let (queue_tx, _queue_rx) = mpsc::channel(1);
        let queue = TunnelQueue::new(queue_tx, 1024, Arc::new(QueueByteBudget::new(1024)));
        server.tunnels.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(
            leased[0],
            Arc::new(TunnelHandle { queue, user_email: "u@t".into(), user_level: 0 }),
        );

        drop(grant);
        assert!(
            server.tunnels.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_empty(),
            "租约 Drop 后隧道表条目必须摘除"
        );
        let free = free_addrs(&server);
        assert_eq!(free.len(), 5, "租约 Drop 后池须恢复满载：{free:?}");
        assert!(free.contains(&leased[0]), "早退隧道占的地址必须归还：{free:?}");
    }

    /// 票 #252：单隧道字节上限 + 服务端聚合上限；出队归还后聚合预算可再用。
    #[tokio::test]
    async fn tunnel_queue_bounds_bytes_per_tunnel_and_aggregate() {
        let budget = Arc::new(QueueByteBudget::new(100));
        let (tx1, mut rx1) = mpsc::channel(64);
        let q1 = TunnelQueue::new(tx1, 60, Arc::clone(&budget));
        let (tx2, _rx2) = mpsc::channel(64);
        let q2 = TunnelQueue::new(tx2, 60, Arc::clone(&budget));

        assert!(q1.send(vec![0; 40]), "首包应在两重上限内");
        assert!(!q1.send(vec![0; 30]), "单隧道 70 > 60 必须拒");
        assert!(q1.send(vec![0; 20]), "单隧道恰好 60 应放行");
        assert_eq!(budget.used(), 60);
        assert_eq!(budget.dropped(), 1);

        assert!(q2.send(vec![0; 40]), "聚合 100 恰好触顶应放行");
        assert!(!q2.send(vec![0; 1]), "聚合 101 > 100 必须拒");
        assert_eq!(budget.used(), 100);
        assert_eq!(budget.high_water(), 100);
        assert_eq!(budget.dropped(), 2);

        // 出队归还：聚合预算立即回填，其他隧道可继续入队。
        {
            let pkt = rx1.try_recv().expect("首包可出队");
            assert_eq!(pkt.payload.len(), 40);
        }
        assert_eq!(budget.used(), 60);
        assert!(q2.send(vec![0; 20]), "归还后聚合 80 应放行");
        assert_eq!(q1.queued.load(Ordering::Relaxed), 20, "单隧道账本亦归还");
    }

    /// 票 #252：channel 满（包计数上限）时 `try_send` 失败——预扣字节必须归还且记丢弃。
    #[tokio::test]
    async fn tunnel_queue_channel_full_releases_reserved_bytes() {
        let budget = Arc::new(QueueByteBudget::new(1024));
        let (tx, _rx) = mpsc::channel(1);
        let q = TunnelQueue::new(tx, 1024, Arc::clone(&budget));
        assert!(q.send(vec![0; 10]));
        assert!(!q.send(vec![0; 10]), "channel 满 = 丢弃（Go 非阻塞语义）");
        assert_eq!(budget.used(), 10, "失败包不得占账本");
        assert_eq!(q.queued.load(Ordering::Relaxed), 10);
        assert_eq!(budget.dropped(), 1);
    }

    /// 票 #252：写泵侧不得持有 sender——表内句柄全 drop 后 channel 必须关闭，
    /// 否则写泵任务永不退出（曾把 `Arc<TunnelQueue>`（含 tx）传给写泵）。
    #[tokio::test]
    async fn tunnel_queue_ledger_handle_does_not_keep_channel_open() {
        let budget = Arc::new(QueueByteBudget::new(1024));
        let (tx, mut rx) = mpsc::channel(4);
        let q = TunnelQueue::new(tx, 1024, Arc::clone(&budget));
        assert!(q.send(vec![0; 10]));
        drop(q);

        let pkt = rx.recv().await.expect("关闭前残留包仍可取出");
        assert_eq!(pkt.payload.len(), 10);
        drop(pkt);
        assert!(rx.recv().await.is_none(), "表内句柄全 drop 后写泵必须能退出");
        assert_eq!(budget.used(), 0, "残留字节必须归还");
    }

    /// 票 #252 / es91v：receiver drop（写泵取消/channel 关闭）时在队隧道包租约
    /// 必须随 Drop 归还，账本回到基线；之后投递走 channel 关闭分支且不滞留字节。
    #[tokio::test]
    async fn tunnel_queue_receiver_drop_releases_all_reserved_bytes() {
        let budget = Arc::new(QueueByteBudget::new(1024));
        let (tx, rx) = mpsc::channel(4);
        let q = TunnelQueue::new(tx, 1024, Arc::clone(&budget));
        assert!(q.send(vec![0; 12]));
        assert!(q.send(vec![0; 8]));
        assert_eq!(budget.used(), 20);
        drop(rx);
        assert_eq!(budget.used(), 0, "receiver drop 必须回收在队字节");
        assert_eq!(q.queued.load(Ordering::Relaxed), 0);
        assert_eq!(budget.high_water(), 20);

        assert!(!q.send(vec![0; 1]), "channel 已关闭必须拒发");
        assert_eq!(budget.used(), 0, "拒绝包不得占账本");
        assert_eq!(budget.dropped(), 1);
    }

    /// 构造 IPv4+UDP 测试包（RX 不校验 checksum；src 1.2.3.4:50000 → dst 10.0.0.2:53）。
    fn udp_ipv4_packet(payload: &[u8]) -> Vec<u8> {
        let mut pkt = vec![0u8; 28 + payload.len()];
        let total_len = pkt.len() as u16;
        let udp_len = (8 + payload.len()) as u16;
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[1, 2, 3, 4]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        pkt[20..22].copy_from_slice(&50000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&53u16.to_be_bytes());
        pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        pkt
    }

    /// es91v 真实路径 harness：MASQUE 隧道队列（mpsc 泵侧）与 IPStack RX 队列
    /// 注入同一 `Arc<QueueByteBudget>`——两侧入队聚合到同一 `used()` 读数，
    /// 出队（租约 Drop）/栈销毁各自归还，最终归零且峰值保真。
    #[tokio::test]
    async fn masque_tunnel_and_ipstack_share_aggregate_queue_ledger() {
        use xray_frame::ipstack::RxIngestOutcome;

        let budget = Arc::new(QueueByteBudget::new(4096));
        let (tx, mut rx) = mpsc::channel(4);
        let queue = TunnelQueue::new(tx, 1024, Arc::clone(&budget));
        assert!(queue.send(vec![0; 300]));

        let cidr = smoltcp::wire::IpCidr::new(
            smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(10, 0, 0, 2)),
            32,
        );
        let mut stack = PacketStack::with_rx_budget(&[cidr], 1420, Arc::clone(&budget));
        let pkt = udp_ipv4_packet(&[0xAB; 64]);
        let pkt_len = pkt.len();
        assert_eq!(stack.ingest_rx(pkt), RxIngestOutcome::Queued);
        assert_eq!(stack.rx_queue_stats().queued_bytes, pkt_len);
        assert_eq!(
            stack.rx_queue_stats().global_queued_bytes,
            budget.used(),
            "ipstack 观测读数即公共账本聚合值"
        );
        assert_eq!(budget.used(), 300 + pkt_len, "两侧入队必须聚合到同一账本");

        // MASQUE 泵侧出队：接收即租约随包 Drop，释放 300 字节。
        {
            let pkt = rx.try_recv().expect("隧道队列有包");
            assert_eq!(pkt.payload.len(), 300);
        }
        assert_eq!(budget.used(), pkt_len);

        // 栈销毁/关闭：残留 RX 包由 VirtualDevice::drop 归还 → 账本归零。
        drop(stack);
        assert_eq!(budget.used(), 0, "两侧释放后公共账本必须归零");
        assert_eq!(budget.high_water(), 300 + pkt_len, "聚合峰值保真");
    }

    /// bd imc3o：driver 事件驱动回归——生产者 ingest 后经 `driver_wake` 立即排空
    /// UDP 数据报（不得等旧 50ms 节拍或 1s 清扫定时器）。paused 时钟下断言触发完成
    /// 时虚拟时间未推进（若退回定时器驱动，会先推进到 1s 才被 wake）。
    #[tokio::test(start_paused = true)]
    async fn driver_drains_ingested_udp_on_event_without_timer_advance() {
        struct ProbeDispatch(std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>);
        impl std::fmt::Debug for ProbeDispatch {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("ProbeDispatch")
            }
        }
        impl DispatchHandler for ProbeDispatch {
            fn tag(&self) -> &str {
                "masque-driver-wake-test"
            }

            fn dispatch(
                &self,
                _dest: &Destination,
                _link: xray_transport::link::Link,
            ) -> xray_app_dispatcher::default::PinFuture<()> {
                if let Some(tx) =
                    self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take()
                {
                    let _ = tx.send(());
                }
                Box::pin(async {})
            }
        }

        let (tx, rx) = tokio::sync::oneshot::channel();
        let settings = MasqueServerSettings {
            users: vec![user("u@t", "p")],
            addresses: vec![IpPrefix { addr: "10.0.0.2".parse().expect("addr"), prefix_len: 29 }],
            mtu: MIN_PACKET_SIZE,
        };
        let server = MasqueServer::new(
            "masque-driver-wake-test",
            settings,
            Arc::new(ProbeDispatch(std::sync::Mutex::new(Some(tx)))),
            ComponentScope::new("masque-driver-wake-test"),
        )
        .expect("server");
        let started = tokio::time::Instant::now();
        {
            let mut stack = server.stack.lock().await;
            assert_eq!(
                stack.ingest_rx(udp_ipv4_packet(b"ping")),
                xray_frame::ipstack::RxIngestOutcome::Queued
            );
            stack.poll(smoltcp::time::Instant::now());
        }
        server.wake_driver();
        let delivered = tokio::time::timeout(Duration::from_secs(1), rx).await;
        assert!(matches!(delivered, Ok(Ok(()))), "driver 必须被 wake 并转发 UDP 数据报");
        assert_eq!(
            tokio::time::Instant::now(),
            started,
            "排空必须事件驱动完成（不得推进到 1s 清扫/协议定时器）"
        );
        server.close();
    }

    /// 源 UDP 会话条目夹具（channel 上界 = `UDP_QUEUE_CAP`；receiver 即 owner task 面）。
    fn udp_entry() -> (UdpSessionEntry, mpsc::Receiver<UdpCmd>) {
        let (cmd_tx, cmd_rx) = mpsc::channel(UDP_QUEUE_CAP);
        (
            UdpSessionEntry { cmd_tx, last_used_nanos: 0, queued: Arc::new(AtomicUsize::new(0)) },
            cmd_rx,
        )
    }

    /// 入队用目的地址（只作载荷标签）。
    fn udp_dest() -> Destination {
        Destination::new(
            Address::IPv4("1.1.1.1".parse().expect("addr")),
            Port::new(53),
            Network::UDP,
        )
    }

    /// 票 #244：单源字节上限 + 聚合上限；出队（owner task 消费）即归还。
    #[tokio::test]
    async fn udp_session_queue_bounds_bytes_per_source_and_aggregate() {
        let budget = Arc::new(QueueByteBudget::new(100));
        let (e1, mut rx1) = udp_entry();
        let (e2, _rx2) = udp_entry();

        assert!(try_enqueue_datagram(&budget, &e1, 60, udp_dest(), vec![0; 40]).is_ok());
        assert_eq!(
            try_enqueue_datagram(&budget, &e1, 60, udp_dest(), vec![0; 30]),
            Err(UdpDropReason::Budget),
            "单源 70 > 60 必须拒"
        );
        assert!(try_enqueue_datagram(&budget, &e1, 60, udp_dest(), vec![0; 20]).is_ok());
        assert_eq!(budget.used(), 60);
        assert_eq!(e1.queued.load(Ordering::Relaxed), 60);
        assert_eq!(budget.dropped(), 1);

        assert!(try_enqueue_datagram(&budget, &e2, 60, udp_dest(), vec![0; 40]).is_ok());
        assert_eq!(
            try_enqueue_datagram(&budget, &e2, 60, udp_dest(), vec![0; 1]),
            Err(UdpDropReason::Budget),
            "聚合 101 > 100 必须拒"
        );
        assert_eq!(budget.high_water(), 100);
        assert_eq!(budget.dropped(), 2);

        // 出队即归还（租约随命令 Drop）：聚合与单源账本同步回填。
        let cmd = rx1.try_recv().expect("首包可出队");
        drop(cmd);
        assert_eq!(budget.used(), 60);
        assert_eq!(e1.queued.load(Ordering::Relaxed), 20, "单源账本亦归还");
    }

    /// 票 #244 公平性：吵闹源只能占满自己的配额，聚合余额仍留给别的源。
    #[tokio::test]
    async fn noisy_udp_source_cannot_take_other_sources_quota() {
        let budget = Arc::new(QueueByteBudget::new(200));
        let (noisy, _rn) = udp_entry();
        let (quiet, _rq) = udp_entry();

        assert!(try_enqueue_datagram(&budget, &noisy, 60, udp_dest(), vec![0; 60]).is_ok());
        assert_eq!(
            try_enqueue_datagram(&budget, &noisy, 60, udp_dest(), vec![0; 10]),
            Err(UdpDropReason::Budget),
            "吵闹源越界即丢（聚合还剩 140）"
        );
        assert!(
            try_enqueue_datagram(&budget, &quiet, 60, udp_dest(), vec![0; 60]).is_ok(),
            "安静源不得被吵闹源挤占"
        );
        assert_eq!(budget.used(), 120);
    }

    /// 票 #244 归还口径：会话关停（receiver drop = owner task 退出 / 清扫 / 停机
    /// 后的同一终态）时在队命令随之 drop，账本回到基线。
    #[tokio::test]
    async fn udp_queue_bytes_return_to_baseline_on_session_teardown() {
        let budget = Arc::new(QueueByteBudget::new(1024));
        let (entry, rx) = udp_entry();
        assert!(try_enqueue_datagram(&budget, &entry, 1024, udp_dest(), vec![0; 100]).is_ok());
        assert_eq!(budget.used(), 100);

        drop(rx);
        assert_eq!(budget.used(), 0, "在队命令必须归还字节");
        assert_eq!(entry.queued.load(Ordering::Relaxed), 0);
    }

    /// 票 #244：会话表满载 ⇒ 拒新（drop-newest），既有源不受影响；`close()` 摘表。
    #[tokio::test]
    async fn udp_session_table_cap_rejects_new_sources() {
        let server = test_server();
        let now = nanos_now();
        {
            let mut map =
                server.udp_sessions.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            for i in 0..UDP_MAX_SESSIONS {
                let (cmd_tx, _rx) = mpsc::channel(1);
                let addr = smoltcp::wire::Ipv4Address::new(10, 0, (i >> 8) as u8, i as u8);
                map.insert(
                    smoltcp::wire::IpEndpoint {
                        addr: smoltcp::wire::IpAddress::Ipv4(addr),
                        port: 1000,
                    },
                    UdpSessionEntry {
                        cmd_tx,
                        last_used_nanos: now,
                        queued: Arc::new(AtomicUsize::new(0)),
                    },
                );
            }
        }
        assert_eq!(server.udp_session_stats().sessions, UDP_MAX_SESSIONS);

        let src = smoltcp::wire::IpEndpoint {
            addr: smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(192, 168, 1, 9)),
            port: 40000,
        };
        let dst = smoltcp::wire::IpEndpoint {
            addr: smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(1, 1, 1, 1)),
            port: 53,
        };
        forward_udp_datagram(&server, &server.udp_sessions, dst, src, vec![0; 32], now);

        let stats = server.udp_session_stats();
        assert_eq!(stats.sessions, UDP_MAX_SESSIONS, "满载时不得新建会话");
        assert_eq!(stats.dropped_packets, 1, "拒新必须记丢弃");
        assert_eq!(stats.queued_bytes, 0, "被拒的包不占字节账");

        server.close();
        assert_eq!(server.udp_session_stats().sessions, 0, "close() 必须摘除源会话表");
    }

    /// 票 #244 / es91v：close() 摘隧道表与源会话表后，receiver/task 退出使在队包
    /// 租约全部归还，两本账本（隧道/UDP）都回到基线。
    #[tokio::test]
    async fn server_close_reclaims_queue_ledgers_when_sessions_drop() {
        let server = test_server();
        let (tx, rx) = mpsc::channel(4);
        let queue = TunnelQueue::new(tx, 1024, Arc::clone(&server.queue_budget));
        assert!(queue.send(vec![0; 30]));
        server.tunnels.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(
            server.local[0],
            Arc::new(TunnelHandle { queue, user_email: "u@t".into(), user_level: 0 }),
        );

        let (entry, udp_rx) = udp_entry();
        let src = smoltcp::wire::IpEndpoint {
            addr: smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(192, 168, 1, 9)),
            port: 40000,
        };
        assert!(
            try_enqueue_datagram(&server.udp_budget, &entry, 1024, udp_dest(), vec![0; 40]).is_ok()
        );
        server
            .udp_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(src, entry);
        assert_eq!(server.tunnel_queue_stats().queued_bytes, 30);
        assert_eq!(server.udp_session_stats().queued_bytes, 40);

        server.close();
        assert!(
            server.tunnels.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_empty()
        );
        assert_eq!(server.udp_session_stats().sessions, 0);
        drop(rx);
        drop(udp_rx);
        assert_eq!(server.tunnel_queue_stats().queued_bytes, 0, "隧道账本归零");
        assert_eq!(server.udp_session_stats().queued_bytes, 0, "UDP 账本归零");
    }
}
