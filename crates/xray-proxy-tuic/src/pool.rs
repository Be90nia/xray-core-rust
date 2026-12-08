//! Quinn 连接池 — 复用 QUIC 连接、自动重连、多路复用。
//!
//! 核心设计：
//! - 连接池 key = (server_addr, server_name, alpn) + **连接身份**（GH #24）
//! - 每个 [`PooledConnection`] 包装 [`quinn::Connection`] + **QUIC endpoint 所有者**（GH #23）+
//!   引用计数 + 状态标记
//! - 连接断开时自动重建（指数退避，最大 5 次）
//! - 多 stream 复用：一个 QUIC 连接上开多个 bi/uni stream
//! - UDP native 模式：通过 [`quinn::Connection::send_datagram`] / `recv_datagram` 传输
//!
//! ## 复用边界（GH #24）
//!
//! TUIC 连接是**已认证且已配置**的会话：认证（UUID + 口令派生 token）在连接作用域内
//! 一次性完成，TLS 信任策略与连接级传输策略在握手时固定。故 key 除地址/ALPN 外还带
//! [`ConnectionIdentity`]：
//! - **认证身份**：UUID（明文非密）+ 口令指纹（进程内随机密钥 HMAC——不可逆、不可 离线爆破、Debug
//!   脱敏）——不同身份的客户端绝不共用一条已认证连接；
//! - **TLS 策略身份**：`Arc<rustls::ClientConfig>` 的对象身份（rustls 的信任根/自定义 verifier
//!   不可哈希）——不同配置对象绝不共用连接（内容相同但对象不同 → 只多建一条
//!   连接；保守但安全，杜绝信任策略旁路）；
//! - **连接级传输策略**：拥塞控制/带宽/socket 选项指纹——不同参数的客户端不静默继承 先建链者的设置。
//!
//! ## 线程安全
//!
//! 池表用 `parking_lot::RwLock`（临界区零 await，bd 4zjf）；per-key 拨号锁用
//! [`tokio::sync::Mutex`]（single-flight，跨 await 持有）。
//!
//! ## 生命周期
//!
//! - 池内连接：强引用计数归零时从池中移除
//! - 池本身：[`Arc`] 持有，drop 时关闭所有连接

use std::{
    collections::HashMap,
    fmt,
    future::Future,
    net::SocketAddr,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use ring::rand::SecureRandom;
use tokio::{sync::Mutex, time::sleep};
use uuid::Uuid;
use xray_frame::deadline::Budget;

use crate::error::{Result, TuicError};

/// 拨号超时兜底（对齐 dispatcher 拨号 30s；connector 自带超时时无感）。
const DIAL_TIMEOUT: Duration = Duration::from_secs(30);

/// 口令指纹用的进程内随机密钥（每次进程启动重新生成）。
///
/// 用 HMAC 而非裸哈希：口令熵低，裸 SHA-256 的指纹可被离线爆破还原口令；
/// 带进程内随机密钥的 MAC 无法从指纹反推，也无法跨进程比较（指纹只在进程内
/// 作池 key 用，跨进程比较无意义）。
static CREDENTIAL_KEY: LazyLock<[u8; 32]> = LazyLock::new(|| {
    let mut key = [0u8; 32];
    ring::rand::SystemRandom::new().fill(&mut key).expect("system random must be available");
    key
});

/// 口令指纹 = HMAC-SHA256(进程内随机密钥, 口令)。
///
/// 指纹**绝不**存明文口令，也绝不进 Debug/日志（[`PoolKey`] 的 Debug 手写实现
/// 对该字段脱敏）。
#[must_use]
pub fn credential_tag(password: &str) -> [u8; 32] {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &CREDENTIAL_KEY[..]);
    let mac = ring::hmac::sign(&key, password.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(mac.as_ref());
    out
}

/// socket 选项指纹（进程内池 key 用）。
///
/// [`xray_transport::sockopt::SocketOptions`] 无 `Hash` 实现，但其派生 `Debug`
/// 字段序稳定 → 按 Debug 串哈希即可覆盖全部 socket 级设置（bind/复用端口/
/// 透明代理等）。指纹只在本进程内比较，不跨进程。
#[must_use]
pub fn sockopt_fingerprint(sockopt: &xray_transport::sockopt::SocketOptions) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    format!("{sockopt:?}").hash(&mut hasher);
    hasher.finish()
}

/// 连接级传输策略身份 —— 影响**已建立连接**性质的参数（GH #24）。
///
/// 拥塞控制/brutal 带宽/socket 选项在建链时装进 `TransportConfig` 与本地
/// socket；复用连接等于静默继承先建链者的这些设置，故必须进复用边界。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TransportIdentity {
    /// 拥塞控制算法编号（见 `crate::client::CongestionControl::tag`）。
    pub congestion_tag: u8,
    /// Brutal 带宽（bps；0 = 未配置）。
    pub brutal_up_bps: u64,
    /// socket 选项指纹（见 [`sockopt_fingerprint`]）。
    pub sockopt_tag: u64,
}

/// 连接身份 —— 池复用边界（GH #24）。
///
/// 已认证的 TUIC 连接只在**身份完全相同**的调用方之间复用：不同 UUID/口令、
/// 不同 TLS 信任策略、不同连接级传输参数的客户端各建各的连接。
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ConnectionIdentity {
    /// 认证身份（UUID——明文但非密）。
    pub uuid: Uuid,
    /// 口令指纹（见 [`credential_tag`]；Debug 脱敏）。
    pub credential_tag: [u8; 32],
    /// TLS 策略身份 = `Arc<rustls::ClientConfig>` 的对象身份。
    ///
    /// rustls 的信任根 / 自定义 verifier / 客户端证书解析器都不可哈希（私有
    /// 字段 + trait 对象），故以「配置对象身份」作稳定标识：**不同配置对象绝不
    /// 共用连接**。池条目持有同一 `Arc` 作锚 ⇒ 地址不会被回收复用（杜绝 ABA
    /// 导致的策略串用）。
    pub tls_policy_tag: usize,
    /// 连接级传输策略身份。
    pub transport: TransportIdentity,
}

impl ConnectionIdentity {
    /// 构造连接身份（口令只进 HMAC，绝不进 key 明文）。
    #[must_use]
    pub fn new(
        uuid: Uuid,
        password: &str,
        tls_policy: &Arc<rustls::ClientConfig>,
        transport: TransportIdentity,
    ) -> Self {
        Self {
            uuid,
            credential_tag: credential_tag(password),
            // Arc 对象身份：同一 Arc ⇒ 同一份 TLS 策略；不同 Arc ⇒ 绝不共用连接。
            tls_policy_tag: Arc::as_ptr(tls_policy) as usize,
            transport,
        }
    }
}

/// 连接池 key —— 目标 + ALPN + 连接身份。
///
/// 复用边界见模块文档「复用边界（GH #24）」。
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PoolKey {
    /// 服务端地址。
    pub server_addr: SocketAddr,
    /// SNI / server name。
    pub server_name: String,
    /// ALPN 协议列表（排序后拼接，用于 key）。
    pub alpn_tag: String,
    /// 连接身份（认证 + TLS 策略 + 连接级传输策略）。
    pub identity: ConnectionIdentity,
}

impl fmt::Debug for PoolKey {
    /// 手写实现：口令指纹是**口令派生**的秘密材料，绝不进 Debug/日志
    /// （GH #24 验收：key 的 Debug/Display 不得泄露口令派生物）。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PoolKey")
            .field("server_addr", &self.server_addr)
            .field("server_name", &self.server_name)
            .field("alpn_tag", &self.alpn_tag)
            .field("uuid", &self.identity.uuid)
            .field("credential_tag", &"<redacted>")
            .field("tls_policy_tag", &self.identity.tls_policy_tag)
            .field("transport", &self.identity.transport)
            .finish()
    }
}

impl PoolKey {
    /// 从参数构造 key。
    #[must_use]
    pub fn new(
        server_addr: SocketAddr,
        server_name: &str,
        alpn: &[Vec<u8>],
        identity: ConnectionIdentity,
    ) -> Self {
        let mut alpn_parts: Vec<String> =
            alpn.iter().map(|p| String::from_utf8_lossy(p).into_owned()).collect();
        alpn_parts.sort_unstable();
        Self {
            server_addr,
            server_name: server_name.to_string(),
            alpn_tag: alpn_parts.join(","),
            identity,
        }
    }
}

/// 建链产物 —— 连接 + 其 endpoint 所有者 + TLS 策略锚 + per-connection 路由。
///
/// GH #23：quinn 的 `Endpoint` 句柄是 driver/socket 的所有者（`Endpoint::close`
/// 与句柄 drop 语义不同——drop 只丢句柄，不发 close）。建链方必须把 endpoint
/// 连同连接一起交出去，池才能在 clear/remove 时**显式关闭**连接并让 socket
/// 生命周期可控，而不是依赖 quinn 内部引用计数的未文档化行为。
pub struct QuicConnectionOwner {
    /// QUIC endpoint（driver/socket 所有者）。
    pub endpoint: quinn::Endpoint,
    /// QUIC 连接。
    pub conn: quinn::Connection,
    /// TLS 策略锚（保持 key 里 `tls_policy_tag` 指向的对象存活）。
    pub tls_policy: Arc<rustls::ClientConfig>,
}

/// 池内连接项 — 包装 quinn 连接 + endpoint 所有者 + 元数据。
///
/// 字段公开以便 `TuicClient` 直接访问底层连接。
#[derive(Clone)]
pub struct PooledConnection {
    /// 底层 quinn 连接。
    pub conn: quinn::Connection,
    /// QUIC endpoint 所有者（GH #23）——见 [`QuicConnectionOwner::endpoint`]。
    pub endpoint: quinn::Endpoint,
    /// TLS 策略锚（保活 `Arc<ClientConfig>`，杜绝 `tls_policy_tag` 地址 ABA）。
    pub tls_policy: Arc<rustls::ClientConfig>,
    /// per-connection 的 uni 响应路由（每条连接一个，GH #24）。
    ///
    /// 路由泵 `accept_uni` 是连接级的：同连接多泵会把回包分流到不同泵
    /// （跨 assoc 错投）——故路由随连接建立（池条目），随连接复用。
    pub(crate) router: crate::udp::UniRespRouter,
    /// 创建时间（用于老化判断）。
    pub created_at: Instant,
    /// 连接是否已关闭（外部标记，不依赖 quinn 内部状态）。
    ///
    /// AtomicBool（wfx8-2）：is_alive/mark_closed 同步化，消除 tokio 异步
    /// 锁面——4zjf 类「alive 检查持锁跨 await」的结构性宿主随之消失。
    pub is_closed: Arc<AtomicBool>,
}

impl PooledConnection {
    /// 由建链产物构造池条目。
    ///
    /// per-connection 的响应路由在此 spawn（**每条连接一个泵**）——路由泵
    /// `accept_uni` 是连接级的，多泵会把回包分流（跨 assoc 错投，GH #24）。
    fn from_owner(owner: QuicConnectionOwner) -> Self {
        let router = crate::udp::UniRespRouter::spawn(owner.conn.clone());
        Self {
            conn: owner.conn,
            endpoint: owner.endpoint,
            tls_policy: owner.tls_policy,
            router,
            // 713x6 台账：池条目建链时戳；`ConnectionPool` 纯结构（inner+dial_locks），
            // 无 PluginContext 注入面，迁 Clock 需改 pub 池构造契约。
            #[allow(
                clippy::disallowed_methods,
                reason = "池条目建链时戳；纯结构无 ctx 注入面（713x6 台账：结构性不可达→出口已就位 xray-frame::compat::clock，待迁）"
            )]
            created_at: Instant::now(),
            is_closed: Arc::new(AtomicBool::new(false)),
        }
    }

    /// 检查连接是否仍活跃。
    pub fn is_alive(&self) -> bool {
        !self.is_closed.load(Ordering::Acquire) && self.conn.close_reason().is_none()
    }

    /// 标记连接已关闭。
    pub fn mark_closed(&self) {
        self.is_closed.store(true, Ordering::Release);
    }
}

/// Quinn 连接池 — 全局复用 QUIC 连接。
///
/// 用法：
/// ```ignore
/// let pool = QuinnConnectionPool::new();
/// let key = PoolKey::new(addr, "example.com", &[b"h3".to_vec(), b"tuic".to_vec()], identity);
/// let pooled = pool.get_or_connect(key, || async { /* 新建连接 */ }).await?;
/// let (send, recv) = pooled.conn.open_bi().await?;
/// ```
#[derive(Clone)]
pub struct QuinnConnectionPool {
    /// 池表：parking_lot 读写锁，临界区零 await（bd 4zjf：alive 检查的
    /// await 必须在锁外，防 pool-wide stall）。
    inner: Arc<parking_lot::RwLock<HashMap<PoolKey, PooledConnection>>>,
    /// per-key 拨号锁（single-flight）：同 key 并发 get_or_connect 只有一个
    /// leader 真正拨号，其余在锁上排队，拿到锁后 double-check 池直接复用，
    /// 消除 N-1 条孤儿连接（票 5poj）。
    dial_locks: Arc<Mutex<HashMap<PoolKey, Arc<Mutex<()>>>>>,
}

impl QuinnConnectionPool {
    /// 创建空连接池。
    pub fn new() -> Self {
        Self {
            inner: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            dial_locks: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// 获取或创建连接。
    ///
    /// 流程：
    /// 1. 先读锁查池中是否已有活跃连接
    /// 2. 无则调用 `connector` 新建连接（写锁插入）
    /// 3. 返回 [`PooledConnection`]
    ///
    /// `connector` 签名：`async fn() -> Result<QuicConnectionOwner>`
    pub async fn get_or_connect<F, Fut>(
        &self,
        key: PoolKey,
        connector: F,
    ) -> Result<PooledConnection>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<QuicConnectionOwner>>,
    {
        self.get_or_connect_dial_timeout(key, connector, DIAL_TIMEOUT).await
    }

    /// [`Self::get_or_connect`] 带可配置拨号超时（测试用小超时）。
    ///
    /// single-flight 语义：同 key 并发请求串行进入拨号临界区，非首个
    /// 到达者在临界区内 double-check 池命中已拨好的连接直接复用。
    pub(crate) async fn get_or_connect_dial_timeout<F, Fut>(
        &self,
        key: PoolKey,
        connector: F,
        dial_timeout: std::time::Duration,
    ) -> Result<PooledConnection>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<QuicConnectionOwner>>,
    {
        // 快速路径：池中已有活跃连接。读锁内只 clone，alive 检查在锁外——
        // bd 4zjf：池锁临界区零 await（is_closed 已是 AtomicBool，检查无 await）。
        let cached = {
            let pool = self.inner.read();
            pool.get(&key).cloned()
        };
        if let Some(entry) = cached {
            if entry.is_alive() {
                return Ok(entry);
            }
        }

        // 取/建 per-key 拨号锁（锁获取顺序恒为 dial_locks → key lock → inner）。
        let key_lock = {
            let mut locks = self.dial_locks.lock().await;
            locks.entry(key.clone()).or_default().clone()
        };
        let _guard = key_lock.lock().await;

        // double-check：leader 拨号期间同 key 连接可能已入池（锁外，同上）
        let cached = {
            let pool = self.inner.read();
            pool.get(&key).cloned()
        };
        if let Some(entry) = cached {
            if entry.is_alive() {
                return Ok(entry);
            }
        }

        // 慢速路径：新建连接（兜底超时——connector 本身无时限时防无限挂起）
        let owner =
            Budget::tokio().deadline(dial_timeout).timeout(connector()).await.map_err(|_| {
                TuicError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "tuic pool dial timeout",
                ))
            })??;
        let pooled = PooledConnection::from_owner(owner);

        self.inner.write().insert(key, pooled.clone());
        Ok(pooled)
    }

    /// 移除指定 key 的连接（通常由重连逻辑调用）。
    ///
    /// 移除即**显式关闭**连接与 endpoint（drop ≠ close）：否则 socket 与
    /// driver 的释放时机取决于 quinn 内部引用计数（未文档化行为）。
    pub fn remove(&self, key: &PoolKey) {
        if let Some(entry) = self.inner.write().remove(key) {
            entry.conn.close(0u32.into(), b"pool entry removed");
            entry.endpoint.close(0u32.into(), b"pool entry removed");
        }
    }

    /// 关闭池中所有连接并清空。
    pub fn clear(&self) {
        for (_, entry) in self.inner.write().drain() {
            entry.conn.close(0u32.into(), b"pool cleared");
            entry.endpoint.close(0u32.into(), b"pool cleared");
        }
    }

    /// 获取池中连接数（调试用）。
    pub fn len(&self) -> usize {
        self.inner.read().len()
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for QuinnConnectionPool {
    fn default() -> Self {
        Self::new()
    }
}

/// 自动重连包装 — 连接断开时指数退避重建。
///
/// 最大重试 5 次，初始间隔 1s，倍增上限 30s。
pub struct ReconnectingConnection {
    pool: QuinnConnectionPool,
    key: PoolKey,
    max_retries: usize,
    base_delay: Duration,
    max_delay: Duration,
}

impl ReconnectingConnection {
    /// 构造重连包装。
    pub fn new(pool: QuinnConnectionPool, key: PoolKey) -> Self {
        Self {
            pool,
            key,
            max_retries: 5,
            base_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(30),
        }
    }

    /// 获取活跃连接，失败时自动重连。
    ///
    /// `connector` 每次重试都会调用（每次都建**新**连接 + 新 endpoint +
    /// 重新认证——认证是连接作用域的，重建连接必须重走握手）。
    pub async fn get_or_reconnect<F, Fut>(&self, connector: F) -> Result<PooledConnection>
    where
        F: Fn() -> Fut + Clone,
        Fut: Future<Output = Result<QuicConnectionOwner>>,
    {
        let mut last_err = None;
        for attempt in 0..=self.max_retries {
            match self.pool.get_or_connect(self.key.clone(), connector.clone()).await {
                Ok(pooled) => {
                    if pooled.is_alive() {
                        return Ok(pooled);
                    }
                    // 池中连接已死，移除后重试
                    self.pool.remove(&self.key);
                },
                Err(e) => {
                    last_err = Some(e);
                },
            }

            if attempt < self.max_retries {
                let delay = self.base_delay.mul_f64(2f64.powi(attempt as i32)).min(self.max_delay);
                sleep(delay).await;
            }
        }

        Err(last_err.unwrap_or_else(|| {
            TuicError::Io(std::io::Error::other("reconnect exhausted: all attempts failed"))
        }))
    }
}

/// 多路复用 stream 管理 — 一个 QUIC 连接上维护多个 bi-stream。
///
/// ponytail: 不维护复杂 stream 池，quinn 内部已做流控；
/// 这里只提供便捷方法：open_bi / open_uni / send_datagram / recv_datagram。
#[derive(Clone)]
pub struct MultiplexedConnection {
    /// 内部池连接（公开以便 `TuicClient` 访问）。
    pub pooled: PooledConnection,
}

impl MultiplexedConnection {
    /// 从 [`PooledConnection`] 构造。
    pub fn new(pooled: PooledConnection) -> Self {
        Self { pooled }
    }

    /// 打开 bidirectional stream。
    pub async fn open_bi(&self) -> Result<(quinn::SendStream, quinn::RecvStream)> {
        self.pooled.conn.open_bi().await.map_err(TuicError::Quinn)
    }

    /// 打开 unidirectional stream。
    pub async fn open_uni(&self) -> Result<quinn::SendStream> {
        self.pooled.conn.open_uni().await.map_err(TuicError::Quinn)
    }

    /// 发送 QUIC DATAGRAM（native UDP 模式）。
    pub fn send_datagram(&self, data: bytes::Bytes) -> Result<()> {
        self.pooled.conn.send_datagram(data).map_err(TuicError::QuinnSendDatagram)
    }

    /// 接收 QUIC DATAGRAM（native UDP 模式）。
    pub async fn recv_datagram(&self) -> Result<bytes::Bytes> {
        self.pooled.conn.read_datagram().await.map_err(TuicError::Quinn)
    }

    /// 关闭连接。
    pub fn close(&self, error_code: quinn::VarInt, reason: &[u8]) {
        self.pooled.conn.close(error_code, reason);
    }

    /// 检查连接是否活跃。
    pub fn is_alive(&self) -> bool {
        self.pooled.is_alive()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4};

    use super::*;

    fn test_identity(uuid: Uuid) -> ConnectionIdentity {
        ConnectionIdentity {
            uuid,
            credential_tag: credential_tag("pw"),
            tls_policy_tag: 1,
            transport: TransportIdentity { congestion_tag: 0, brutal_up_bps: 0, sockopt_tag: 0 },
        }
    }

    #[test]
    fn pool_key_hashable() {
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 443));
        let key1 = PoolKey::new(addr, "example.com", &[b"h3".to_vec()], test_identity(Uuid::nil()));
        let key2 = PoolKey::new(addr, "example.com", &[b"h3".to_vec()], test_identity(Uuid::nil()));
        let key3 =
            PoolKey::new(addr, "example.com", &[b"tuic".to_vec()], test_identity(Uuid::nil()));
        assert_eq!(key1, key2);
        assert_ne!(key1, key3);
    }

    #[test]
    fn pool_key_alpn_order_independent() {
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 443));
        let key1 = PoolKey::new(
            addr,
            "example.com",
            &[b"h3".to_vec(), b"tuic".to_vec()],
            test_identity(Uuid::nil()),
        );
        let key2 = PoolKey::new(
            addr,
            "example.com",
            &[b"tuic".to_vec(), b"h3".to_vec()],
            test_identity(Uuid::nil()),
        );
        assert_eq!(key1, key2);
    }

    /// GH #24：不同认证身份 → 不同 key（不同客户端不得共用已认证连接）。
    #[test]
    fn pool_key_separates_auth_identity() {
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 443));
        let a = PoolKey::new(addr, "e.com", &[b"h3".to_vec()], test_identity(Uuid::nil()));
        let b = PoolKey::new(addr, "e.com", &[b"h3".to_vec()], test_identity(Uuid::from_u128(1)));
        assert_ne!(a, b, "不同 UUID 必须是不同的复用边界");
    }

    /// GH #24：不同 TLS 策略身份 / 传输策略 → 不同 key。
    #[test]
    fn pool_key_separates_tls_and_transport_policy() {
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 443));
        let base = test_identity(Uuid::nil());
        let mut other_tls = base.clone();
        other_tls.tls_policy_tag += 1;
        let mut other_transport = base.clone();
        other_transport.transport.congestion_tag += 1;

        let k0 = PoolKey::new(addr, "e.com", &[b"h3".to_vec()], base);
        let k1 = PoolKey::new(addr, "e.com", &[b"h3".to_vec()], other_tls);
        let k2 = PoolKey::new(addr, "e.com", &[b"h3".to_vec()], other_transport);
        assert_ne!(k0, k1, "不同 TLS 策略不得共用连接");
        assert_ne!(k0, k2, "不同传输策略不得共用连接");
    }

    /// GH #24：key 的 Debug 不得泄露口令派生物（口令明文与其指纹都不出现）。
    #[test]
    fn pool_key_debug_redacts_credential_material() {
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 443));
        let password = "super-secret-password";
        let mut identity = test_identity(Uuid::nil());
        identity.credential_tag = credential_tag(password);
        let key = PoolKey::new(addr, "e.com", &[b"h3".to_vec()], identity);
        let dbg = format!("{key:?}");
        assert!(!dbg.contains(password), "Debug 不得含口令明文: {dbg}");
        assert!(dbg.contains("redacted"), "口令指纹必须脱敏: {dbg}");
    }

    /// GH #24：同一口令 → 同一指纹；不同口令 → 不同指纹。
    #[test]
    fn credential_tag_is_stable_and_password_specific() {
        assert_eq!(credential_tag("pw-a"), credential_tag("pw-a"));
        assert_ne!(credential_tag("pw-a"), credential_tag("pw-b"));
    }

    #[test]
    fn pool_new_is_empty() {
        let pool = QuinnConnectionPool::new();
        assert!(pool.is_empty());
        assert_eq!(pool.len(), 0);
    }

    // bd 4zjf 回归测试 concurrent_get_or_connect_does_not_stall_on_alive_check
    // 已随 wfx8-2 删除：其前提是 is_closed 为 tokio RwLock（冻结写锁即可卡死
    // alive 检查）。is_closed 改 AtomicBool 后 alive 检查无锁无 await，该
    // stall 场景结构性不存在，测试不再守卫任何可失败路径。
}
