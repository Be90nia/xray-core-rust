//! TURN allocation / peer / 事务与刷新循环（对齐 Go `finalmask/turn/client.go`）。
//!
//! 共享模型与 Go `entryOf(cfg)` 一致：同一 [`super::Config`] 的所有 conn 共享一条
//! UDP allocation（首建串行单飞），`refs` 计数归零后经 `idle` 时长再发 Refresh(0)
//! 并关闭；后台 `readLoop` 分发响应/DataIndication/ChannelData，`refreshLoop`
//! 负责定时 Refresh、权限刷新、ChannelBind 续期与空闲 peer 驱逐。

use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{
        Arc, LazyLock, Weak,
        atomic::{AtomicBool, AtomicI32, AtomicI64, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use parking_lot::Mutex;
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
};
use xray_frame::scope::{ComponentScope, ScopeRef};

use super::{
    Server,
    protocol::{
        self, ATTR_CHANNEL_NUMBER, ATTR_DATA, ATTR_LIFETIME, ATTR_REQUESTED_TRANSPORT, AttrRef,
        AuthView, CHANNEL_MAX, CHANNEL_MIN, CODE_STALE_NONCE, CODE_UNAUTHORIZED, Class,
        METHOD_ALLOCATE, METHOD_CHANNEL_BIND, METHOD_CREATE_PERMISSION, METHOD_DATA,
        METHOD_REFRESH, METHOD_SEND, Message, TxId, build_packet, channel_number_value, error_code,
        is_channel_data, is_stun_message, long_term_key, new_txid, parse_channel, parse_lifetime,
        parse_peer, parse_relayed, parse_server, requested_transport_value,
    },
};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_LIFETIME: Duration = Duration::from_secs(600);
const DEFAULT_IDLE: Duration = Duration::from_secs(300);
const MIN_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_TIMEOUT: Duration = Duration::from_secs(30);
const MIN_LIFETIME: Duration = Duration::from_secs(60);
const MAX_LIFETIME: Duration = Duration::from_secs(3600);
const TICK_INTERVAL: Duration = Duration::from_secs(2);
const PERM_LIFETIME: Duration = Duration::from_secs(300);
const PERM_RENEW: Duration = Duration::from_secs(60);
const CHAN_LIFETIME: Duration = Duration::from_secs(300);
const CHAN_RENEW: Duration = Duration::from_secs(60);
const MAX_PERM_BATCH: usize = 8;
const BIND_AFTER: u32 = 4;
/// Go `maxPacketSize = 65507 - 64`（UDP 载荷上限减 TURN 开销）。
const MAX_PACKET_SIZE: usize = 65507 - 64;
const RTO_INITIAL: Duration = Duration::from_millis(400);
const RTO_DOUBLE_LIMIT: Duration = Duration::from_secs(2);
const BIND_RETRY_BACKOFF: Duration = Duration::from_secs(30);

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// 单调时钟取时（唯一源经 `xray_frame::compat::clock()`，禁裸 `Instant::now`）。
fn now_instant() -> Instant {
    xray_frame::compat::clock().now_instant()
}

/// 单调时钟起点：所有 deadline/staleness 用相对起点的纳秒（避免墙钟跳变）。
fn now_ns() -> i64 {
    static START: LazyLock<Instant> = LazyLock::new(now_instant);
    now_instant().saturating_duration_since(*START).as_nanos() as i64
}

fn ns(d: Duration) -> i64 {
    d.as_nanos() as i64
}

fn clamp(d: Duration, lo: Duration, hi: Duration) -> Duration {
    if d < lo {
        lo
    } else if d > hi {
        hi
    } else {
        d
    }
}

pub(crate) fn err_closed() -> io::Error {
    io::Error::other("turn: allocation closed")
}

fn err_timeout() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "turn: request timeout")
}

pub(crate) fn err_short_packet() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "turn: short buffer")
}

fn err_too_big() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "turn: packet too large")
}

fn response_error(op: &str, m: &Message) -> io::Error {
    let (code, reason) = error_code(m);
    io::Error::other(format!("turn: {op} rejected: {code} {reason}"))
}

/// Config 快照（Entry 持有一份；对应 Go `*Config` 的读取面）。
#[derive(Debug, Clone)]
pub(crate) struct Settings {
    pub servers: Vec<Server>,
    pub timeout_ms: i64,
    pub lifetime_secs: i64,
    pub idle_secs: i64,
    pub disable_channel_bind: bool,
}

impl Settings {
    fn dial_timeout(&self) -> Duration {
        if self.timeout_ms <= 0 {
            return DEFAULT_TIMEOUT;
        }
        clamp(Duration::from_millis(self.timeout_ms as u64), MIN_TIMEOUT, MAX_TIMEOUT)
    }

    fn idle_time(&self) -> Duration {
        if self.idle_secs <= 0 {
            return DEFAULT_IDLE;
        }
        clamp(Duration::from_secs(self.idle_secs as u64), Duration::from_secs(1), MAX_LIFETIME)
    }

    fn requested_lifetime(&self) -> Duration {
        if self.lifetime_secs <= 0 {
            return DEFAULT_LIFETIME;
        }
        clamp(Duration::from_secs(self.lifetime_secs as u64), MIN_LIFETIME, MAX_LIFETIME)
    }
}

/// 配置级共享入口（Go `entry` + `entries sync.Map` 按 *Config 缓存）。
pub(crate) struct Entry {
    settings: Settings,
    /// 单飞建 allocation 锁（Go `entry.building` wait 通道语义）。
    build: tokio::sync::Mutex<()>,
    state: Mutex<Option<Arc<Allocation>>>,
}

impl Entry {
    pub(crate) fn new(settings: Settings) -> Arc<Self> {
        Arc::new(Self { settings, build: tokio::sync::Mutex::new(()), state: Mutex::new(None) })
    }

    /// 取得共享 allocation（活跃则 retain 复用；否则串行新建）。
    pub(crate) async fn acquire(self: &Arc<Self>) -> io::Result<Arc<Allocation>> {
        let _build_guard = self.build.lock().await;
        if let Some(a) = self.state.lock().clone() {
            if !a.inner.is_closed() {
                a.inner.retain();
                return Ok(a);
            }
        }
        {
            let mut guard = self.state.lock();
            if guard.as_ref().is_some_and(|a| a.inner.is_closed()) {
                *guard = None;
            }
        }
        let allocation = Allocation::connect(self).await?;
        allocation.inner.retain();
        match allocation.inner.fx.spawn(refresh_loop(Arc::clone(&allocation.inner))) {
            Ok(_spawned) => {},
            Err(e) => {
                allocation.inner.stop();
                return Err(io::Error::other(format!("turn: spawn refresh loop: {e:?}")));
            },
        }
        *self.state.lock() = Some(Arc::clone(&allocation));
        Ok(allocation)
    }

    #[cfg(test)]
    pub(crate) fn current_alloc(&self) -> Option<Arc<Allocation>> {
        self.state.lock().clone()
    }

    fn forget(&self, id: u64) {
        let removed = {
            let mut guard = self.state.lock();
            if guard.as_ref().is_some_and(|a| a.id == id) { guard.take() } else { None }
        };
        drop(removed);
    }
}

struct AuthState {
    realm: Vec<u8>,
    nonce: Vec<u8>,
    key: Option<[u8; 16]>,
}

struct PeerState {
    conns: HashMap<u64, mpsc::Sender<Vec<u8>>>,
    perm_until: i64,
    pending: Option<watch::Receiver<bool>>,
    ch: u16,
    ch_until: i64,
    binding: bool,
    sent: u32,
    bind_next: i64,
    last_used: i64,
}

impl PeerState {
    fn new() -> Self {
        Self {
            conns: HashMap::new(),
            perm_until: 0,
            pending: None,
            ch: 0,
            ch_until: 0,
            binding: false,
            sent: 0,
            bind_next: 0,
            last_used: now_ns(),
        }
    }
}

/// 一个 TURN peer（Go `peer`）：权限有效期、channel 绑定与投递目标集合。
pub(crate) struct Peer {
    pub(crate) addr: SocketAddr,
    state: Mutex<PeerState>,
}

struct Peers {
    map: HashMap<SocketAddr, Arc<Peer>>,
    by_chan: HashMap<u16, SocketAddr>,
    next_chan: u16,
    free_chan: Vec<u16>,
}

/// allocation 内部共享态；任务只持 `Arc<Inner>`（不持 `Allocation` 避免环）。
pub(crate) struct Inner {
    id: u64,
    entry: Weak<Entry>,
    settings: Settings,
    sock: Arc<UdpSocket>,
    server: SocketAddr,
    username: String,
    password: String,
    relayed: Mutex<Option<SocketAddr>>,
    auth: Mutex<AuthState>,
    txs: Mutex<HashMap<TxId, mpsc::Sender<Message>>>,
    peers: Mutex<Peers>,
    refs: AtomicI32,
    idle_at: AtomicI64,
    lifetime: AtomicI64,
    next_refresh: AtomicI64,
    closed: AtomicBool,
    done: watch::Sender<bool>,
    fx: ScopeRef,
}

/// 共享 allocation 句柄；`_fx` 的 ComponentScope 是任务生命周期的唯一强持有者。
pub(crate) struct Allocation {
    pub(crate) id: u64,
    pub(crate) inner: Arc<Inner>,
    _fx: ComponentScope,
}

#[cfg(test)]
impl Allocation {
    pub(crate) fn refs(&self) -> i32 {
        self.inner.refs.load(Ordering::Acquire)
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }
}

impl Allocation {
    async fn connect(entry: &Arc<Entry>) -> io::Result<Arc<Allocation>> {
        let settings = &entry.settings;
        if settings.servers.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "turn: no server configured"));
        }
        let mut last_err: Option<io::Error> = None;
        for srv in &settings.servers {
            let addr = match parse_server(&srv.server) {
                Ok(addr) => addr,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                },
            };
            let server = match resolve_server(&addr).await {
                Ok(server) => server,
                Err(e) => {
                    last_err = Some(io::Error::new(e.kind(), format!("turn: connect {addr}: {e}")));
                    continue;
                },
            };
            let bind = if server.is_ipv4() {
                SocketAddr::from(([0, 0, 0, 0], 0))
            } else {
                SocketAddr::from(([0u16; 8], 0))
            };
            let sock = match crate::udp::bind_udp_no_connreset(bind).await {
                Ok(sock) => sock,
                Err(e) => {
                    last_err = Some(io::Error::new(e.kind(), format!("turn: connect {addr}: {e}")));
                    continue;
                },
            };
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let fx = ComponentScope::new("xray_transport::finalmask::turn");
            let (done, _) = watch::channel(false);
            let inner = Arc::new(Inner {
                id,
                entry: Arc::downgrade(entry),
                settings: settings.clone(),
                sock: Arc::new(sock),
                server,
                username: srv.username.clone(),
                password: srv.password.clone(),
                relayed: Mutex::new(None),
                auth: Mutex::new(AuthState { realm: Vec::new(), nonce: Vec::new(), key: None }),
                txs: Mutex::new(HashMap::new()),
                peers: Mutex::new(Peers {
                    map: HashMap::new(),
                    by_chan: HashMap::new(),
                    next_chan: CHANNEL_MIN,
                    free_chan: Vec::new(),
                }),
                refs: AtomicI32::new(0),
                idle_at: AtomicI64::new(0),
                lifetime: AtomicI64::new(ns(DEFAULT_LIFETIME)),
                next_refresh: AtomicI64::new(0),
                closed: AtomicBool::new(false),
                done,
                fx: fx.downgrade(),
            });
            let allocation = Arc::new(Allocation { id, inner: Arc::clone(&inner), _fx: fx });
            if inner.fx.spawn(read_loop(Arc::clone(&inner))).is_err() {
                last_err = Some(io::Error::other("turn: spawn read loop failed"));
                inner.stop();
                continue;
            }
            match inner.allocate().await {
                Ok(()) => return Ok(allocation),
                Err(e) => {
                    last_err = Some(io::Error::new(e.kind(), format!("turn: {addr}: {e}")));
                    inner.stop();
                    continue;
                },
            }
        }
        Err(last_err.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "turn: no server configured")
        }))
    }
}

async fn resolve_server(addr: &str) -> io::Result<SocketAddr> {
    if let Ok(sock_addr) = addr.parse::<SocketAddr>() {
        return Ok(sock_addr);
    }
    let mut addrs = tokio::net::lookup_host(addr).await?;
    addrs
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("no address for {addr}")))
}

impl Inner {
    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(crate) fn done_receiver(&self) -> watch::Receiver<bool> {
        self.done.subscribe()
    }

    pub(crate) fn relayed_addr(&self) -> Option<SocketAddr> {
        *self.relayed.lock()
    }

    fn retain(&self) {
        self.refs.fetch_add(1, Ordering::AcqRel);
        self.idle_at.store(0, Ordering::Relaxed);
    }

    pub(crate) fn release(&self) {
        let new = self.refs.fetch_sub(1, Ordering::AcqRel) - 1;
        if new <= 0 {
            self.idle_at
                .store(now_ns().saturating_add(ns(self.settings.idle_time())), Ordering::Relaxed);
        }
    }

    fn stop(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.done.send_replace(true);
        if let Some(entry) = self.entry.upgrade() {
            entry.forget(self.id);
        }
    }

    fn life_time(&self) -> Duration {
        let v = self.lifetime.load(Ordering::Relaxed);
        if v <= 0 { DEFAULT_LIFETIME } else { Duration::from_nanos(v as u64) }
    }

    /// 构造带认证的请求（Go `message()`：attrs → 认证四件 → FINGERPRINT）。
    fn build_request(
        &self,
        method: u16,
        class: Class,
        txid: &TxId,
        attrs: &[AttrRef<'_>],
    ) -> io::Result<Vec<u8>> {
        let (key, realm, nonce) = {
            let a = self.auth.lock();
            (a.key, a.realm.clone(), a.nonce.clone())
        };
        let key = key.filter(|_| !realm.is_empty() && !nonce.is_empty());
        let auth = key.as_ref().map(|key| AuthView {
            key,
            username: &self.username,
            realm: &realm,
            nonce: &nonce,
        });
        build_packet(method, class, txid, attrs, auth.as_ref(), true)
    }

    async fn call(
        &self,
        method: u16,
        attrs: &[AttrRef<'_>],
        timeout: Duration,
    ) -> io::Result<Message> {
        let txid = new_txid();
        let raw = self.build_request(method, Class::Request, &txid, attrs)?;
        self.round_trip(&txid, &raw, timeout).await
    }

    async fn call_auth(&self, method: u16, attrs: &[AttrRef<'_>]) -> io::Result<Message> {
        let resp = self.call(method, attrs, self.settings.dial_timeout()).await?;
        if resp.typ.class != Class::Error {
            return Ok(resp);
        }
        if error_code(&resp).0 == CODE_STALE_NONCE {
            self.authorize(&resp)?;
            return self.call(method, attrs, self.settings.dial_timeout()).await;
        }
        Ok(resp)
    }

    fn authorize(&self, m: &Message) -> io::Result<()> {
        let realm = m.get(protocol::ATTR_REALM).map(<[u8]>::to_vec);
        let nonce = m
            .get(protocol::ATTR_NONCE)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "turn: nonce missing"))?
            .to_vec();
        let mut auth = self.auth.lock();
        if let Some(realm) = realm {
            if !realm.is_empty() {
                auth.realm = realm;
            }
        }
        if auth.realm.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "turn: realm missing"));
        }
        let key = long_term_key(&self.username, &auth.realm, &self.password);
        auth.nonce = nonce;
        auth.key = Some(key);
        Ok(())
    }

    async fn round_trip(&self, txid: &TxId, raw: &[u8], timeout: Duration) -> io::Result<Message> {
        if self.is_closed() {
            return Err(err_closed());
        }
        let (tx, mut rx) = mpsc::channel::<Message>(1);
        self.txs.lock().insert(*txid, tx);
        let end = now_instant() + timeout;
        let mut rto = RTO_INITIAL;
        let mut done_rx = self.done_receiver();
        let result = loop {
            if *done_rx.borrow() {
                break Err(err_closed());
            }
            if let Err(e) = self.sock.send_to(raw, self.server).await {
                break Err(e);
            }
            let sleep = tokio::time::sleep(rto);
            tokio::pin!(sleep);
            tokio::select! {
                resp = rx.recv() => {
                    break match resp {
                        Some(m) => Ok(m),
                        None => Err(err_closed()),
                    };
                }
                _ = done_rx.changed() => {
                    if *done_rx.borrow() {
                        break Err(err_closed());
                    }
                }
                _ = &mut sleep => {
                    if now_instant() >= end {
                        break Err(err_timeout());
                    }
                    if rto < RTO_DOUBLE_LIMIT {
                        rto *= 2;
                    }
                }
            }
        };
        self.txs.lock().remove(txid);
        result
    }

    async fn allocate(&self) -> io::Result<()> {
        let deadline = now_instant() + self.settings.dial_timeout();
        for _ in 0..3 {
            let remain =
                deadline.saturating_duration_since(now_instant()).max(Duration::from_millis(200));
            let transport = requested_transport_value();
            let lifetime = (self.settings.requested_lifetime().as_secs() as u32).to_be_bytes();
            let attrs = [
                AttrRef::Raw(ATTR_REQUESTED_TRANSPORT, &transport),
                AttrRef::Raw(ATTR_LIFETIME, &lifetime),
            ];
            let resp = self.call(METHOD_ALLOCATE, &attrs, remain).await?;
            if resp.typ.class == Class::Error {
                let (code, _) = error_code(&resp);
                if code != CODE_UNAUTHORIZED && code != CODE_STALE_NONCE {
                    return Err(response_error("allocate", &resp));
                }
                self.authorize(&resp)?;
                continue;
            }
            let relayed = parse_relayed(&resp)
                .ok_or_else(|| io::Error::other("turn: relayed address missing"))?;
            *self.relayed.lock() = Some(relayed);
            let mut life = DEFAULT_LIFETIME;
            if let Some(secs) = parse_lifetime(&resp) {
                if secs > 0 {
                    life = Duration::from_secs(u64::from(secs));
                }
            }
            let life = clamp(life, MIN_LIFETIME, MAX_LIFETIME);
            self.lifetime.store(ns(life), Ordering::Relaxed);
            self.next_refresh.store(now_ns() + ns(life) * 2 / 3, Ordering::Relaxed);
            return Ok(());
        }
        Err(io::Error::other("turn: authentication failed"))
    }

    async fn refresh(&self) -> io::Result<()> {
        let secs = self.life_time().as_secs() as u32;
        let lifetime = secs.to_be_bytes();
        let attrs = [AttrRef::Raw(ATTR_LIFETIME, &lifetime)];
        let resp = self.call_auth(METHOD_REFRESH, &attrs).await?;
        if resp.typ.class != Class::Success {
            return Err(response_error("refresh", &resp));
        }
        if let Some(secs) = parse_lifetime(&resp) {
            if secs > 0 {
                let life = clamp(Duration::from_secs(u64::from(secs)), MIN_LIFETIME, MAX_LIFETIME);
                self.lifetime.store(ns(life), Ordering::Relaxed);
            }
        }
        let life = self.life_time();
        self.next_refresh.store(now_ns() + ns(life) * 2 / 3, Ordering::Relaxed);
        Ok(())
    }

    async fn deallocate(&self) {
        let txid = new_txid();
        let zero = 0u32.to_be_bytes();
        let attrs = [AttrRef::Raw(ATTR_LIFETIME, &zero)];
        if let Ok(raw) = self.build_request(METHOD_REFRESH, Class::Request, &txid, &attrs) {
            let _ = self.sock.send_to(&raw, self.server).await;
        }
    }

    async fn permission(&self, addrs: &[SocketAddr]) -> io::Result<()> {
        if addrs.is_empty() {
            return Ok(());
        }
        let attrs: Vec<AttrRef<'_>> = addrs.iter().map(|a| AttrRef::Peer(*a)).collect();
        let resp = self.call_auth(METHOD_CREATE_PERMISSION, &attrs).await?;
        if resp.typ.class != Class::Success {
            return Err(response_error("create permission", &resp));
        }
        Ok(())
    }

    async fn refresh_perms(&self, peers: &[Arc<Peer>]) {
        let addrs: Vec<SocketAddr> = peers.iter().map(|p| p.addr).collect();
        if self.permission(&addrs).await.is_ok() {
            let until = now_ns() + ns(PERM_LIFETIME);
            for p in peers {
                p.state.lock().perm_until = until;
            }
            return;
        }
        for p in peers {
            if self.permission(std::slice::from_ref(&p.addr)).await.is_ok() {
                p.state.lock().perm_until = now_ns() + ns(PERM_LIFETIME);
            } else {
                p.state.lock().perm_until = now_ns();
            }
        }
    }

    async fn bind_channel(&self, peer: &Peer, ch: u16) -> io::Result<()> {
        let channel = channel_number_value(ch);
        let attrs = [AttrRef::Raw(ATTR_CHANNEL_NUMBER, &channel), AttrRef::Peer(peer.addr)];
        let resp = self.call_auth(METHOD_CHANNEL_BIND, &attrs).await?;
        if resp.typ.class != Class::Success {
            return Err(response_error("channel bind", &resp));
        }
        Ok(())
    }

    pub(crate) fn peer_for(&self, addr: SocketAddr) -> Arc<Peer> {
        let mut peers = self.peers.lock();
        if let Some(peer) = peers.map.get(&addr) {
            return Arc::clone(peer);
        }
        let peer = Arc::new(Peer { addr, state: Mutex::new(PeerState::new()) });
        peers.map.insert(addr, Arc::clone(&peer));
        peer
    }

    pub(crate) fn peer_attach(&self, peer: &Peer, conn_id: u64, tx: mpsc::Sender<Vec<u8>>) {
        peer.state.lock().conns.insert(conn_id, tx);
    }

    pub(crate) fn peer_detach(&self, peer: &Peer, conn_id: u64) {
        peer.state.lock().conns.remove(&conn_id);
    }

    fn take_channel(&self) -> Option<u16> {
        let mut peers = self.peers.lock();
        if let Some(ch) = peers.free_chan.pop() {
            return Some(ch);
        }
        if peers.next_chan > CHANNEL_MAX {
            return None;
        }
        let ch = peers.next_chan;
        peers.next_chan = peers.next_chan.saturating_add(1);
        Some(ch)
    }

    fn bind_async(self: &Arc<Self>, peer: &Arc<Peer>) {
        if self.settings.disable_channel_bind {
            return;
        }
        {
            let mut ps = peer.state.lock();
            if ps.binding || ps.ch != 0 || now_ns() < ps.bind_next {
                return;
            }
            ps.binding = true;
        }
        let inner = Arc::clone(self);
        let target = Arc::clone(peer);
        if self.fx.spawn(bind_async_task(inner, target)).is_err() {
            peer.state.lock().binding = false;
        }
    }

    pub(crate) async fn send(
        self: &Arc<Self>,
        peer: &Arc<Peer>,
        payload: &[u8],
    ) -> io::Result<usize> {
        if self.is_closed() {
            return Err(err_closed());
        }
        if payload.is_empty() {
            return Ok(0);
        }
        if payload.len() > MAX_PACKET_SIZE {
            return Err(err_too_big());
        }
        let now = now_ns();
        let (sent, ch, ch_until) = {
            let mut ps = peer.state.lock();
            ps.last_used = now;
            ps.sent = ps.sent.saturating_add(1);
            (ps.sent, ps.ch, ps.ch_until)
        };
        if ch != 0 && now < ch_until {
            if self.write_channel(ch, payload).await.is_ok() {
                return Ok(payload.len());
            }
            let mut ps = peer.state.lock();
            if ps.ch == ch {
                ps.ch = 0;
            }
        }
        self.ensure_permission(peer).await?;
        if sent >= BIND_AFTER {
            self.bind_async(peer);
        }
        let txid = new_txid();
        let attrs = [AttrRef::Raw(ATTR_DATA, payload), AttrRef::Peer(peer.addr)];
        let raw = build_packet(METHOD_SEND, Class::Indication, &txid, &attrs, None, true)?;
        self.sock.send_to(&raw, self.server).await?;
        Ok(payload.len())
    }

    async fn write_channel(&self, ch: u16, payload: &[u8]) -> io::Result<()> {
        let frame = protocol::encode_channel(ch, payload);
        self.sock.send_to(&frame, self.server).await.map(|_| ())
    }

    async fn ensure_permission(&self, peer: &Arc<Peer>) -> io::Result<()> {
        enum Role {
            AlreadyOk,
            Waiter(watch::Receiver<bool>),
            Leader(watch::Sender<bool>),
        }
        let now = now_ns();
        let role = {
            let mut ps = peer.state.lock();
            if ps.perm_until != 0 && now + ns(PERM_RENEW) < ps.perm_until {
                Role::AlreadyOk
            } else if let Some(rx) = &ps.pending {
                Role::Waiter(rx.clone())
            } else {
                let (tx, rx) = watch::channel(false);
                ps.pending = Some(rx);
                Role::Leader(tx)
            }
        };
        match role {
            Role::AlreadyOk => Ok(()),
            Role::Waiter(mut rx) => {
                let mut done_rx = self.done_receiver();
                if *done_rx.borrow() {
                    return Err(err_closed());
                }
                let timeout = tokio::time::sleep(self.settings.dial_timeout());
                tokio::pin!(timeout);
                tokio::select! {
                    _ = rx.changed() => {},
                    _ = &mut timeout => return Err(err_timeout()),
                    _ = done_rx.changed() => return Err(err_closed()),
                }
                let ok = {
                    let ps = peer.state.lock();
                    ps.perm_until != 0 && now_ns() < ps.perm_until
                };
                if ok {
                    Ok(())
                } else {
                    Err(io::Error::other(format!("turn: permission denied for {}", peer.addr)))
                }
            },
            Role::Leader(tx) => {
                let result = self.permission(std::slice::from_ref(&peer.addr)).await;
                {
                    let mut ps = peer.state.lock();
                    if result.is_ok() {
                        ps.perm_until = now_ns() + ns(PERM_LIFETIME);
                    }
                    ps.pending = None;
                }
                let _ = tx.send(true);
                result
            },
        }
    }

    fn deliver(&self, addr: SocketAddr, payload: &[u8]) {
        let peer = {
            let peers = self.peers.lock();
            peers.map.get(&addr).cloned()
        };
        let Some(peer) = peer else {
            return;
        };
        let senders: Vec<mpsc::Sender<Vec<u8>>> = {
            let mut ps = peer.state.lock();
            ps.last_used = now_ns();
            ps.conns.values().cloned().collect()
        };
        if senders.is_empty() {
            return;
        }
        for tx in senders {
            let _ = tx.try_send(payload.to_vec());
        }
    }

    fn handle_message(&self, m: Message) {
        match m.typ.class {
            Class::Success | Class::Error => {
                let tx = self.txs.lock().get(&m.txid).cloned();
                if let Some(tx) = tx {
                    let _ = tx.try_send(m);
                }
            },
            Class::Indication if m.typ.method == METHOD_DATA => {
                let Some(peer) = parse_peer(&m) else {
                    return;
                };
                let Some(data) = m.get(ATTR_DATA) else {
                    return;
                };
                self.deliver(peer, data);
            },
            _ => {},
        }
    }

    fn handle_channel(&self, pkt: &[u8]) {
        let Some((ch, payload)) = parse_channel(pkt) else {
            return;
        };
        let addr = {
            let peers = self.peers.lock();
            peers.by_chan.get(&ch).copied()
        };
        let Some(addr) = addr else {
            return;
        };
        self.deliver(addr, payload);
    }

    fn evict(&self, peer: &Peer) {
        let ch = {
            let mut ps = peer.state.lock();
            let ch = ps.ch;
            ps.ch = 0;
            ch
        };
        let mut peers = self.peers.lock();
        peers.map.remove(&peer.addr);
        if ch != 0 {
            peers.by_chan.remove(&ch);
            peers.free_chan.push(ch);
        }
    }

    async fn maintain(&self, now: i64) {
        let idle = ns(self.settings.idle_time());
        let snapshot: Vec<Arc<Peer>> = {
            let peers = self.peers.lock();
            peers.map.values().cloned().collect()
        };
        let mut perm_peers = Vec::new();
        let mut chan_peer: Option<Arc<Peer>> = None;
        let mut evictions = Vec::new();
        for peer in snapshot {
            let (need_perm, rebind, idle_out) = {
                let ps = peer.state.lock();
                let active = !ps.conns.is_empty();
                let need_perm = active
                    && (ps.perm_until == 0 || now + ns(PERM_RENEW) > ps.perm_until)
                    && ps.pending.is_none();
                let rebind = active
                    && ps.ch != 0
                    && now + ns(CHAN_RENEW) > ps.ch_until
                    && chan_peer.is_none();
                let idle_out = !active && now - ps.last_used > idle;
                (need_perm, rebind, idle_out)
            };
            if rebind {
                chan_peer = Some(Arc::clone(&peer));
            }
            if need_perm {
                perm_peers.push(Arc::clone(&peer));
            }
            if idle_out {
                evictions.push(peer);
            }
        }
        for peer in &evictions {
            self.evict(peer);
        }
        if perm_peers.len() > MAX_PERM_BATCH {
            perm_peers.truncate(MAX_PERM_BATCH);
        }
        if !perm_peers.is_empty() {
            self.refresh_perms(&perm_peers).await;
        }
        if let Some(peer) = chan_peer {
            let ch = peer.state.lock().ch;
            if self.bind_channel(&peer, ch).await.is_ok() {
                peer.state.lock().ch_until = now_ns() + ns(CHAN_LIFETIME);
            }
        }
    }
}

async fn bind_async_task(inner: Arc<Inner>, peer: Arc<Peer>) {
    let Some(ch) = inner.take_channel() else {
        peer.state.lock().binding = false;
        return;
    };
    inner.peers.lock().by_chan.insert(ch, peer.addr);
    let result = inner.bind_channel(&peer, ch).await;
    {
        let mut ps = peer.state.lock();
        ps.binding = false;
        if result.is_ok() {
            ps.ch = ch;
            ps.ch_until = now_ns() + ns(CHAN_LIFETIME);
        } else {
            ps.bind_next = now_ns() + ns(BIND_RETRY_BACKOFF);
        }
    }
    if let Err(e) = result {
        crate::LOG.warn(format!(
            "turn channel bind failed: peer={} channel=0x{ch:04x} err={e}",
            peer.addr
        ));
        inner.peers.lock().by_chan.remove(&ch);
    }
}

async fn read_loop(inner: Arc<Inner>) {
    let mut buf = vec![0u8; 65536];
    let mut done_rx = inner.done_receiver();
    loop {
        if *done_rx.borrow() {
            return;
        }
        let res = tokio::select! {
            biased;
            _ = done_rx.changed() => return,
            r = inner.sock.recv_from(&mut buf) => r,
        };
        match res {
            Ok((n, _)) => {
                if n == 0 {
                    continue;
                }
                let pkt = &buf[..n];
                if is_stun_message(pkt) {
                    if let Some(m) = Message::decode(pkt) {
                        inner.handle_message(m);
                    }
                } else if is_channel_data(pkt) {
                    inner.handle_channel(pkt);
                }
            },
            Err(e) => {
                crate::LOG.warn(format!("turn allocation read failed: err={e}"));
                inner.stop();
                return;
            },
        }
    }
}

async fn refresh_loop(inner: Arc<Inner>) {
    // tokio interval 首 tick 立即完成；先消费它，使后续 tick 与 Go
    // `time.NewTicker(2s)` 一致在 TICK_INTERVAL 后首次触发（免裸 tokio Instant::now）。
    let mut ticker = tokio::time::interval(TICK_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;
    let mut fails: u32 = 0;
    let mut done_rx = inner.done_receiver();
    loop {
        if *done_rx.borrow() {
            return;
        }
        tokio::select! {
            biased;
            _ = done_rx.changed() => return,
            _ = ticker.tick() => {},
        }
        if inner.is_closed() {
            return;
        }
        let now = now_ns();
        if now >= inner.next_refresh.load(Ordering::Relaxed) {
            match inner.refresh().await {
                Ok(()) => {
                    fails = 0;
                    continue;
                },
                Err(_) => {
                    fails += 1;
                    if fails >= 3 {
                        inner.stop();
                        return;
                    }
                    inner.next_refresh.store(now + ns(TICK_INTERVAL), Ordering::Relaxed);
                    continue;
                },
            }
        }
        if inner.refs.load(Ordering::Acquire) == 0 {
            let at = inner.idle_at.load(Ordering::Relaxed);
            if at != 0 && now >= at {
                inner.deallocate().await;
                inner.stop();
                return;
            }
        }
        inner.maintain(now).await;
    }
}
