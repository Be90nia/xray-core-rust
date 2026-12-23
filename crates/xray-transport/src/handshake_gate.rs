//! 每连接握手闸：accept 循环外的握手纪律（有界并发 + 首字节窗 + 节流计数）。
//!
//! 背景（bd 0wvne）：ws / httpupgrade 的握手曾经在 accept 循环内 `await`，单条
//! 「连了不握手」的探测连接独占循环 4~7s（PROXY 档无界）。握手移出循环后，
//! 每条坏连接都会占一个任务 + 一个 fd 直到超时，故必须两件配套：
//!
//! 1. **有界并发**（[`HandshakeGate`]）：`Semaphore` 满即 **fail-fast 丢弃**—— `MUST NOT`
//!    排队（排队 = 内存与请求数同涨）。
//! 2. **首字节窗**（[`wait_first_byte`]）：TCP 建连后先要求首字节在 [`FIRST_BYTE_TIMEOUT`]
//!    内到达，再进各协议自己的 4s 握手窗。探测连接一个
//!    字节都不发，命中即清；真实客户端（ClientHello/GET/PROXY 头）首字节与 SYN 同批到达，不受影响。
//!
//! 两个窗叠加后单连接最长占用 ≈ 首字节窗 + 4s（协议窗），比 Go 的单一 4s
//! `ReadHeaderTimeout` 清得更快。
//!
//! ## 归属裁决（bd 1z3pl ARCH-09，§3.5.5 三判据）
//!
//! 机制代码零 Xray 类型/零 Go wire 语义（tokio Semaphore + TcpStream + 原子计数），
//! 但**判据①不过闸**：按 §3.5.3 方向件纪律，网络/accept 循环纪律**即使零 xray 类型
//! 也不进 udf-frame**（先例：`accept_policy.rs` 留主仓 xray-transport）——本件正是
//! accept 循环纪律家族（握手移出循环后的准入面），且硬绑两处主仓面：`TcpStream::peek`
//! （网络 IO 方向）与 `crate::LOG`（主仓日志 facade）。
//! **udf 为何不适用**（实查非凭印象）：udf `skeleton_infra::fx::FxScope::with_concurrency`
//! 是 permit-in-future **排队**语义（超限任务在 future 内等 permit，abort 连带回收），
//! 本闸是 **fail-fast 不排队**（满即丢连接，内存不随请求数涨）——语义相反，白拿即错；
//! udf 也无「fail-fast 有界准入闸」等价件（udf reference 全量检索 2026-11-06）。
//! **应落层 = 主仓 xray-transport（§3.5.3 方向件最近消费方）**，非判据③「派生层放不下」
//! 例外，而是方向件纪律的直接适用。
//! udf-promotion-candidate：若将来出现**第二消费栈**需要同款 fail-fast 准入闸，先把
//! 与 IO/日志解耦的「Semaphore fail-fast 计数闸 + 节流计数」提炼 udf（零方向），首字节
//! 窗（TcpStream peek）随网络方向留仓。

use std::{
    fmt::Display,
    future::Future,
    io,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::{
    net::TcpStream,
    sync::{OwnedSemaphorePermit, Semaphore},
};

/// 单监听握手任务并发上限（**显式常量，不从系统内存推导**：换机器不该改代码）。
///
/// 预算口径 = xray 进程可用 **96MB**（整机 256MB − 系统 ~60MB − 陪跑进程 ~40MB −
/// 抖动 24MB）；本轮全部新增池硬顶 **4MB**。**实测**单连接「握手期在途」堆成本
/// ≈ **55KiB**（线性斜率 54975B/conn：裸 socket 双方仅 ~0.9KiB，其余为 ws 握手态
/// /任务 future，属 tungstenite 内部按需分配，本层不预分配）⇒ 64 × 55KiB ≈
/// **3.4MiB = 96MB 的 3.5%，在 4MB 硬顶内**。
/// 取 64（而非更省的 32）的关键理由是**真实 burst**：一个 Chrome 页面 6 条并发
/// 连接，10 用户同时上线 = 60 条并发握手——32 会丢 28 条（用户侧表现为「连不上」）；
/// 生产探测在途仅 ≈1.3（4528 次/60min ÷ 60 × 1s 首字节窗），64 即 ~48× 余量。
/// 超出 64 才 **fail-fast 丢弃**（不排队）。
pub const MAX_INFLIGHT_HANDSHAKES: usize = 64;

tokio::task_local! {
    /// 单 listener 的显式闸上限 `(handshake_limit, established_limit)`（GH #597）。
    /// 由 Instance 在 `accept` 循环外包 `with_listener_limits`；不随 `tokio::spawn`
    /// 子任务传播，也不回写进程全局旋钮，多 Instance 并行互不覆盖。
    static LISTENER_GATE_LIMITS: (usize, usize);
}

/// 在给定 listener 闸上限作用域内执行 future（GH #597 identity-bearing 路径）。
///
/// 归一化口径与旧 setter 一致：握手上限夹 `[1, HANDSHAKE_INFLIGHT_MAX]`，已建立
/// 连接上限夹 `≥1`。
pub async fn with_listener_limits<F: Future>(
    handshake_limit: usize,
    established_limit: usize,
    fut: F,
) -> F::Output {
    let limits = (
        handshake_limit.clamp(1, xray_frame::budget::HANDSHAKE_INFLIGHT_MAX),
        established_limit.max(1),
    );
    LISTENER_GATE_LIMITS.scope(limits, fut).await
}

/// 当前任务作用域内的 listener 闸上限（`None` = 未设置，读取进程全局旋钮）。
/// 供 inbound 装配层把同一组身份化上限继续 scope 到 spawn 后的 serve future。
#[must_use]
pub fn current_listener_limits() -> Option<(usize, usize)> {
    LISTENER_GATE_LIMITS.try_with(|limits| *limits).ok()
}

/// 当前生效的每监听在飞握手上限（装配期由预算门写入，见
/// [`xray_frame::budget::effective_handshake_inflight`]）；优先读取所属 listener
/// 的任务作用域显式值，缺失时回落到进程级写入口径（GH #597）。
///
/// 闸容量必须以本值为准（而非 [`MAX_INFLIGHT_HANDSHAKES`]）：内存账按同一个数
/// 入账，两边对齐才既能启动（小机器多监听）又不超卖（真机 176 实证，bd sfqlu）。
#[must_use]
pub fn effective_inflight_limit() -> usize {
    LISTENER_GATE_LIMITS
        .try_with(|(handshake, _)| *handshake)
        .unwrap_or_else(|_| xray_frame::budget::effective_handshake_inflight())
}

/// 当前生效的每监听**已建立连接**上限：优先读取所属 listener 的任务作用域
/// 显式值，缺失时回落到进程级预算门写入口径。
#[must_use]
pub fn effective_established_limit() -> usize {
    LISTENER_GATE_LIMITS
        .try_with(|(_, established)| *established)
        .unwrap_or_else(|_| xray_frame::budget::effective_established_conns())
}

/// 每监听的**已建立连接**准入闸（与 [`HandshakeGate`] 分离，bd ct2v4 / GH #224）。
///
/// 握手闸覆盖「连了不完成握手」的窗内任务；本闸覆盖**握手完成后仍驻留**的连接
/// 任务（`accept_bi` / H3 auth / UDP 会话 / stream 泵），permit 持有到连接任务退出。
/// 两闸分离 ⇒ 慢握手不占已建立容量、长连接不占握手容量。
///
/// 上限取 [`effective_established_limit`]（预算余量 ÷ 每连接常驻估算
/// `ESTABLISHED_CONN_EST_BYTES`，每监听一份）；满即 **fail-fast**（不排队，
/// 调用方关新连接）。
pub struct ConnectionGate {
    semaphore: Arc<Semaphore>,
    limit: usize,
    rejected: AtomicU64,
}

impl ConnectionGate {
    /// 建上限为 `limit` 的闸（夹到 ≥1：0 = 全拒会让服务不可用）。
    #[must_use]
    pub fn new(limit: usize) -> Arc<Self> {
        let limit = limit.max(1);
        Arc::new(Self {
            semaphore: Arc::new(Semaphore::new(limit)),
            limit,
            rejected: AtomicU64::new(0),
        })
    }

    /// 取已建立连接许可：满即 `None`（fail-fast）。许可须持有到连接任务退出。
    #[must_use]
    pub fn try_admit(&self) -> Option<OwnedSemaphorePermit> {
        self.semaphore.clone().try_acquire_owned().ok()
    }

    /// 当前已建立连接数（诊断/测试观察面）。
    #[must_use]
    pub fn active(&self) -> usize {
        self.limit - self.semaphore.available_permits()
    }

    /// 本闸构造时的上限（诊断/测试观察面）。
    #[must_use]
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// 因饱和被拒绝的累计连接数。
    #[must_use]
    pub fn rejected(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }

    /// 记录一次因饱和被丢弃的新连接（调用方随即关连接 = 对端见 close/RST）。
    ///
    /// 首条与随后每 `LOG_EVERY` 条打 warn：留可见证据，不随探测流量刷屏。
    pub fn record_reject(&self, tag: &str) {
        let n = self.rejected.fetch_add(1, Ordering::Relaxed) + 1;
        if n % LOG_EVERY == 1 {
            crate::LOG.warn(format!(
                "tag={tag} error=established connection limit reached: 已建立连接达上限 {}，已 fail-fast 关闭 {n} 条新连接（不排队）",
                self.limit
            ));
        }
    }
}

/// 首字节窗：TCP 建连后首字节必须在此时间内到达。
///
/// 取 1s：探测连接一个字节都不发，1s 内清掉（在途数因此极低，这是"最小内存"
/// 的前提）；真实客户端的 PROXY 头 / TLS ClientHello / HTTP GET 与 SYN 同批到达
/// （CDN/argo 在自己的边缘完成 TCP 后立即回源转发首包），正常路径零感知。
pub const FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(1);

/// 计数日志节流间隔：逐条 debug 之外，每 N 条打一条 warn 汇总（生产 75 次/分钟
/// 探测流量不能刷屏，但**必须有可见**的失败/丢弃证据）。
const LOG_EVERY: u64 = 256;

/// 每监听的握手闸（`Arc` 供 accept 循环与各握手任务共享）。
pub struct HandshakeGate {
    semaphore: Arc<Semaphore>,
    limit: usize,
    rejected: AtomicU64,
    failed: AtomicU64,
}

impl HandshakeGate {
    /// 建上限为 `limit` 的闸。
    #[must_use]
    pub fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            semaphore: Arc::new(Semaphore::new(limit)),
            limit,
            rejected: AtomicU64::new(0),
            failed: AtomicU64::new(0),
        })
    }

    /// 取握手许可：满即 `None`（**fail-fast**，不进队列）。许可随任务结束释放。
    #[must_use]
    pub fn try_admit(&self) -> Option<OwnedSemaphorePermit> {
        self.semaphore.clone().try_acquire_owned().ok()
    }

    /// 当前在飞握手数（诊断/测试观察面，口径同 [`ConnectionGate::active`]）。
    #[must_use]
    pub fn active(&self) -> usize {
        self.limit.saturating_sub(self.semaphore.available_permits())
    }

    /// 本闸构造时的上限（诊断/测试观察面）。
    #[must_use]
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// 因饱和被拒绝的累计握手连接数。
    #[must_use]
    pub fn rejected(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }

    /// 记录一次因饱和被丢弃的连接（调用方随即 drop 连接 = 对端见 RST/FIN）。
    ///
    /// 首条与随后每 `LOG_EVERY` 条打 warn：既留可见证据，又不随探测流量刷屏。
    pub fn record_reject(&self, tag: &str) {
        let n = self.rejected.fetch_add(1, Ordering::Relaxed) + 1;
        if n % LOG_EVERY == 1 {
            crate::LOG.warn(format!(
                "tag={tag} error=handshake concurrency limit reached handshake_gate: 并发握手达上限 {}，已 fail-fast 丢弃 {n} 条连接（不进队列）",
                self.limit
            ));
        }
    }

    /// 记录一次握手失败/超时（逐条 debug 由调用方打，这里只做节流汇总 warn）。
    pub fn record_failure(&self, tag: &str, err: &dyn Display) {
        let n = self.failed.fetch_add(1, Ordering::Relaxed) + 1;
        if n % LOG_EVERY == 0 {
            crate::LOG
                .warn(format!("tag={tag} handshake_gate: 累计握手失败 {n} 次（最近一次：{err}）"));
        }
    }
}

/// 首字节窗：`peek` 读首字节但**不消费**（后续 PROXY 头 / TLS ClientHello / HTTP
/// GET 仍从第 1 字节读起）。
///
/// 返回 `Err(TimedOut)` = 连了不发数据（探测/半开）；`Err(UnexpectedEof)` = 建连即断。
pub async fn wait_first_byte(stream: &mut TcpStream, within: Duration) -> io::Result<()> {
    let mut byte = [0u8; 1];
    match tokio::time::timeout(within, stream.peek(&mut byte)).await {
        Ok(Ok(0)) => {
            Err(io::Error::new(io::ErrorKind::UnexpectedEof, "peer closed before first byte"))
        },
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "first byte timeout")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// bd ct2v4：已建立连接闸满即拒，关一条恰好归还一个 permit。
    #[tokio::test]
    async fn connection_gate_bounds_and_returns_exactly_one_permit() {
        let gate = ConnectionGate::new(2);
        assert_eq!(gate.active(), 0);
        let a = gate.try_admit().expect("1st permit");
        let b = gate.try_admit().expect("2nd permit");
        assert_eq!(gate.active(), 2);
        assert!(gate.try_admit().is_none(), "满额必须立即 None（不排队）");
        drop(a);
        assert_eq!(gate.active(), 1, "关一条必须恰好归还 1 个 permit");
        assert!(gate.try_admit().is_some(), "释放后立即复用");
        drop(b);
        assert_eq!(gate.active(), 0, "全关后 active 归零");
        assert_eq!(gate.rejected(), 0);
    }

    #[tokio::test]
    async fn try_admit_is_fail_fast_at_limit() {
        let gate = HandshakeGate::new(2);
        let a = gate.try_admit().expect("1st permit");
        let b = gate.try_admit().expect("2nd permit");
        assert!(gate.try_admit().is_none(), "满额必须立即 None（不排队）");
        drop(a);
        assert!(gate.try_admit().is_some(), "释放后立即复用");
        drop(b);
    }

    #[tokio::test]
    async fn wait_first_byte_times_out_when_peer_sends_nothing() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = tokio::spawn(async move { TcpStream::connect(addr).await });
        let (mut server, _) = listener.accept().await.expect("accept");
        let _client = client.await.expect("join").expect("connect");
        let err = wait_first_byte(&mut server, Duration::from_millis(100))
            .await
            .expect_err("沉默对端必须超时");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn wait_first_byte_does_not_consume_the_byte() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt as _;
            let mut s = TcpStream::connect(addr).await.expect("connect");
            s.write_all(b"P").await.expect("write");
            s
        });
        let (mut server, _) = listener.accept().await.expect("accept");
        let _client = client.await.expect("join");
        wait_first_byte(&mut server, Duration::from_secs(2)).await.expect("first byte in time");
        // peek 不消费：后续读仍从 'P' 起（PROXY 头/TLS 首字节语义不被破坏）。
        let mut buf = [0u8; 1];
        use tokio::io::AsyncReadExt as _;
        server.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"P");
    }
}
