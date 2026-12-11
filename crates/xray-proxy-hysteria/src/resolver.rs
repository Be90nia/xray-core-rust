//! Hysteria 服务器地址解析：TTL 有界缓存 + 解析失败回退（GH #241）。
//!
//! 缓存的作用不是"加速"，而是**给地址身份一个稳定窗口**：`ClientManager` 以解析
//! 出的地址作为 client 键，若每次拨号都重新解析，DNS 轮换会让每拨一次就换一个
//! 身份（旧 client 连带 QUIC endpoint 留在缓存里）。缓存 TTL 内复用同一答案，
//! 到期后才可能切到新地址，届时 `ClientManager` 退役旧 client。
//!
//! 失败语义：解析出错或返回空集时**沿用上次成功答案**（真节点 DNS 抖动不该断
//! 掉全部拨号），并在 `xray_frame::hysteria` 域留一条 WARN；连历史答案都没有才
//! 上抛。多答案只取首个——hysteria server 是单点，与既有 `to_socket_addrs().next()`
//! 行为一致，不做多地址 failover。

use std::{
    future::Future,
    net::SocketAddr,
    sync::LazyLock,
    time::{Duration, Instant},
};

use parking_lot::Mutex;
use xray_frame::LogFacade;

/// 解析诊断门面（tracing 宏在本项目工具链上不可用，见 dispatcher 同型说明）。
static RESOLVE_LOG: LazyLock<LogFacade> = LazyLock::new(|| LogFacade::new("hysteria", vec![]));

/// 当前单调时刻（TTL 判定用）。
///
/// 本件构造点在出站 handler `new` 与 dial 闭包之外，没有 `PluginContext` 可拿
/// `Clock`；按 conn.rs 同类登记的豁免方式逐点取墙钟，`Clock` 端口注入留下次迁移。
#[allow(
    clippy::disallowed_methods,
    reason = "TTL 判定的单调取时；本件无 ctx/Clock 注入缝（同 conn.rs 登记，端口注入待接）"
)]
fn now() -> Instant {
    Instant::now()
}

/// 缓存条目：解析目标 + 结果 + 产出时刻。
struct CacheEntry {
    spec: String,
    at: Instant,
    addr: SocketAddr,
}

/// TTL 有界的服务器地址解析器（`&self` 共享，内部 `Mutex`）。
pub struct ServerResolver {
    ttl: Duration,
    cache: Mutex<Option<CacheEntry>>,
}

impl ServerResolver {
    /// 默认 TTL（60s）：DNS 变动最迟在一个 TTL 后生效。
    pub const DEFAULT_TTL: Duration = Duration::from_secs(60);
    /// 单次真实解析的总时限（GH #222）：`lookup_host` 走系统解析器，解析器停摆
    /// 时该 future 可长时间 pending；带上界把「慢解析」变成有界错误（有历史答案
    /// 时仍按 stale 回退沿用），避免一条拨号把解析槽位占住几十秒。
    pub const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

    /// 用给定 TTL 构造空缓存。
    #[must_use]
    pub fn new(ttl: Duration) -> Self {
        Self { ttl, cache: Mutex::new(None) }
    }

    /// 最近一次成功解析结果（无论是否过期），供诊断与测试观察。
    #[must_use]
    pub fn last(&self) -> Option<SocketAddr> {
        self.cache.lock().as_ref().map(|e| e.addr)
    }

    /// 解析 `host:port`（TTL 内复用缓存，真实解析受 [`Self::RESOLVE_TIMEOUT`] 约束）。
    ///
    /// # Errors
    /// 解析失败/超时/空答案且无历史答案时返回带上下文的错误串。
    pub async fn resolve(&self, spec: &str) -> Result<SocketAddr, String> {
        self.resolve_bounded(spec, Self::RESOLVE_TIMEOUT, |s| async move {
            match tokio::net::lookup_host(s.as_str()).await {
                Ok(addrs) => Ok(addrs.collect()),
                Err(e) => Err(e.to_string()),
            }
        })
        .await
    }

    /// [`Self::resolve`] 的时限内核：`lookup` 被总时限包住（超时 → 有界错误，
    /// 走既有 stale 回退）；测试用 pending/慢速替身驱动超时。
    async fn resolve_bounded<F, Fut>(
        &self,
        spec: &str,
        deadline: Duration,
        lookup: F,
    ) -> Result<SocketAddr, String>
    where
        F: FnOnce(String) -> Fut,
        Fut: Future<Output = Result<Vec<SocketAddr>, String>>,
    {
        self.resolve_with(spec, |s| async move {
            match tokio::time::timeout(deadline, lookup(s)).await {
                Ok(r) => r,
                Err(_) => Err(format!("resolve timeout after {deadline:?}")),
            }
        })
        .await
    }

    /// 注入式内核：`lookup` 是真实解析（测试用轮换/失败替身驱动 TTL 与回退）。
    ///
    /// # Errors
    /// 解析失败/空答案且无历史答案时返回带上下文的错误串。
    pub async fn resolve_with<F, Fut>(&self, spec: &str, lookup: F) -> Result<SocketAddr, String>
    where
        F: FnOnce(String) -> Fut,
        Fut: Future<Output = Result<Vec<SocketAddr>, String>>,
    {
        if let Some(entry) = self.cache.lock().as_ref() {
            if entry.spec == spec && entry.at.elapsed() < self.ttl {
                return Ok(entry.addr);
            }
        }
        match lookup(spec.to_string()).await {
            Ok(addrs) => match addrs.first() {
                Some(&addr) => {
                    *self.cache.lock() =
                        Some(CacheEntry { spec: spec.to_string(), at: now(), addr });
                    Ok(addr)
                },
                None => self.stale_or_err(spec, "empty result"),
            },
            Err(e) => self.stale_or_err(spec, &e),
        }
    }

    /// 解析失败：有历史答案就沿用（WARN 留痕），否则上抛。
    fn stale_or_err(&self, spec: &str, reason: &str) -> Result<SocketAddr, String> {
        match self.cache.lock().as_ref() {
            Some(entry) => {
                RESOLVE_LOG.warn(format!(
                    "hysteria server resolve failed ({reason}), reusing {} for {spec}",
                    entry.addr
                ));
                Ok(entry.addr)
            },
            None => Err(format!("resolve {spec}: {reason}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::SocketAddr,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use super::*;

    fn addr(last: u8) -> SocketAddr {
        format!("127.0.0.{last}:443").parse().unwrap()
    }

    /// 轮换解析器：每次调用返回下一个地址，调用次数可观测。
    fn rotating(
        ips: Vec<SocketAddr>,
        calls: Arc<AtomicUsize>,
    ) -> impl FnOnce(String) -> std::future::Ready<Result<Vec<SocketAddr>, String>> {
        move |_| {
            let i = calls.fetch_add(1, Ordering::AcqRel);
            std::future::ready(Ok(vec![ips[i % ips.len()]]))
        }
    }

    #[tokio::test]
    async fn ttl_reuses_answer_then_follows_dns_change() {
        let calls = Arc::new(AtomicUsize::new(0));
        let r = ServerResolver::new(Duration::from_millis(50));

        // TTL 内：即便解析器已能给出新答案，也复用旧答案（地址身份稳定）
        let first = r.resolve_with("hy:443", rotating(vec![addr(1)], Arc::clone(&calls))).await;
        assert_eq!(first.unwrap(), addr(1));
        let cached = r.resolve_with("hy:443", rotating(vec![addr(2)], Arc::clone(&calls))).await;
        assert_eq!(cached.unwrap(), addr(1));
        assert_eq!(calls.load(Ordering::Acquire), 1, "TTL 内不得再次解析");

        tokio::time::sleep(Duration::from_millis(60)).await;
        let rotated = r.resolve_with("hy:443", rotating(vec![addr(2)], Arc::clone(&calls))).await;
        assert_eq!(rotated.unwrap(), addr(2), "TTL 到期后跟随 DNS 新答案");
        assert_eq!(calls.load(Ordering::Acquire), 2);
        assert_eq!(r.last(), Some(addr(2)));
    }

    #[tokio::test]
    async fn multiple_answers_pick_first() {
        let r = ServerResolver::new(ServerResolver::DEFAULT_TTL);
        let picked =
            r.resolve_with("hy:443", |_| std::future::ready(Ok(vec![addr(7), addr(8)]))).await;
        assert_eq!(picked.unwrap(), addr(7));
    }

    #[tokio::test]
    async fn empty_answer_falls_back_to_stale() {
        let r = ServerResolver::new(ServerResolver::DEFAULT_TTL);
        r.resolve_with("hy:443", |_| std::future::ready(Ok(vec![addr(3)]))).await.unwrap();
        let got = r.resolve_with("hy:443", |_| std::future::ready(Ok(Vec::new()))).await;
        assert_eq!(got.unwrap(), addr(3), "空答案沿用上次成功结果");
    }

    #[tokio::test]
    async fn resolve_error_falls_back_to_stale() {
        let r = ServerResolver::new(ServerResolver::DEFAULT_TTL);
        r.resolve_with("hy:443", |_| std::future::ready(Ok(vec![addr(4)]))).await.unwrap();
        let got =
            r.resolve_with("hy:443", |_| std::future::ready(Err("dns timeout".to_string()))).await;
        assert_eq!(got.unwrap(), addr(4));
    }

    #[tokio::test]
    async fn resolve_error_without_cache_fails() {
        let r = ServerResolver::new(ServerResolver::DEFAULT_TTL);
        let got =
            r.resolve_with("hy:443", |_| std::future::ready(Err("dns timeout".to_string()))).await;
        assert_eq!(got.unwrap_err(), "resolve hy:443: dns timeout");
        assert_eq!(r.last(), None);
    }

    /// GH #222：解析器停摆（永久 pending）必须有界失败，期间运行时不独占 worker
    /// ——同一 runtime 上的另一个任务照常推进。
    #[tokio::test]
    async fn stalled_resolver_times_out_without_pinning_worker() {
        let counter = Arc::new(AtomicUsize::new(0));
        let ticker = {
            let counter = Arc::clone(&counter);
            #[allow(clippy::disallowed_methods, reason = "测试：并发推进探针任务")]
            tokio::spawn(async move {
                for _ in 0..3 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    counter.fetch_add(1, Ordering::AcqRel);
                }
            })
        };
        let r = ServerResolver::new(ServerResolver::DEFAULT_TTL);
        let got = r
            .resolve_bounded("hy:443", Duration::from_millis(60), |_| {
                std::future::pending::<Result<Vec<SocketAddr>, String>>()
            })
            .await;
        assert!(got.as_ref().unwrap_err().contains("timeout"), "停摆解析必须有界失败: {got:?}");
        ticker.await.unwrap();
        assert_eq!(counter.load(Ordering::Acquire), 3, "解析 pending 期间其它任务必须继续推进");
        assert_eq!(r.last(), None, "超时不写入缓存");
    }

    /// 超时仍走 stale 回退：真节点 DNS 停摆不应断掉全部拨号。
    #[tokio::test]
    async fn resolve_timeout_falls_back_to_stale() {
        let r = ServerResolver::new(ServerResolver::DEFAULT_TTL);
        r.resolve_with("hy:443", |_| std::future::ready(Ok(vec![addr(5)]))).await.unwrap();
        let got = r
            .resolve_bounded("hy:443", Duration::from_millis(30), |_| {
                std::future::pending::<Result<Vec<SocketAddr>, String>>()
            })
            .await;
        assert_eq!(got.unwrap(), addr(5), "超时沿用上次成功答案");
    }
}
