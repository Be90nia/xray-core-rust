//! 活跃 dispatch link 准入预算（GH #254）：条数上界 + 每连接 pipe 字节聚合账。
//!
//! 为什么需要：`dispatch_with_access` 为每条入站 TCP 连接建两条 pipe（上/下行各
//! `policy.buffer.connection` 字节上限），且 `dispatch_link` 把出站任务交
//! `ComponentScope` 托管——scope 只管生命周期与停机，不管容量 ⇒ 并发会话数不受
//! 任何进程级约束，`N × 2 × limit` 对内存不可见（pipe 惰性分配，真实占用随背压
//! 浮动，上界却是固定的）。
//!
//! 记账口径：许可在**建 pipe 之前**（`dispatch_link` 入口）取得，随 dispatch future
//! 终止（Drop）归还——路由失败 / 出站失败 / 取消 / 停机全部终态都覆盖。每连接
//! 预约 = `2 × clamp(buffer.connection, 0..=MAX_PER_CONN_BUFFER_BYTES)`（`-1` 无限
//! 档按装配硬顶 4 MiB 计），是**满载上界**而非真实占用。
//!
//! 上界来源：档位内存计划（`xray_frame::budget::plan::MemoryPlan`）——条数取 `max_conns`（设计表
//! 13/32/64/170，`XRAY_MAX_CONNS` 可覆盖）；字节取 `total_budget`。条数触顶即
//! fail-fast 拒绝（typed 错误回入站协议，不静默排队）；单条预约本身就超预算时放行
//! （堵死 = 连接挂死，同 `xray_frame::budget::inflight` 口径）。

use std::sync::{
    Arc, Mutex, PoisonError,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};

use xray_frame::budget::MAX_PER_CONN_BUFFER_BYTES;

/// 拒绝日志节流间隔（同 `xray_transport::handshake_gate`：首条 + 每 N 条一条 warn）。
const LOG_EVERY: u64 = 256;

/// 活跃 dispatch link 准入预算。
#[derive(Debug)]
pub struct DispatchLinkBudget {
    max_links: usize,
    max_bytes: usize,
    state: Mutex<BudgetState>,
    rejected: AtomicU64,
    peak_links: AtomicUsize,
    peak_bytes: AtomicUsize,
}

#[derive(Debug, Default)]
struct BudgetState {
    links: usize,
    bytes: usize,
}

/// 单条在途 link 的许可（Drop 即归还）。跨 `.await` 持有安全：与预算之间是
/// `Arc` 关系，无借用。
#[derive(Debug)]
#[must_use = "许可随 drop 归还；立即丢弃 = 没记账"]
pub struct DispatchLinkPermit {
    budget: Arc<DispatchLinkBudget>,
    bytes: usize,
}

impl DispatchLinkBudget {
    /// 建预算（`max_links` 夹到 ≥1：0 = 全拒会让服务不可用）。
    #[must_use]
    pub fn new(max_links: usize, max_bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            max_links: max_links.max(1),
            max_bytes,
            state: Mutex::new(BudgetState::default()),
            rejected: AtomicU64::new(0),
            peak_links: AtomicUsize::new(0),
            peak_bytes: AtomicUsize::new(0),
        })
    }

    /// 按档位内存计划派生（条数 = `max_conns`，字节 = `total_budget`）。
    #[must_use]
    pub fn from_memory_plan() -> Arc<Self> {
        let plan = xray_frame::budget::plan::MemoryPlan::cached();
        Self::new(plan.max_conns, plan.total_budget)
    }

    /// 取一条 link 的许可（`bytes` = 本连接 pipe 满载上界）。满即 `None`（fail-fast）。
    pub fn try_acquire(self: &Arc<Self>, bytes: usize) -> Option<DispatchLinkPermit> {
        let (links, used) = {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            // 单条就超总预算时放行（仅当账上空着）：同 inflight 预算的「大块直通」口径。
            let over_bytes =
                bytes > 0 && st.bytes > 0 && st.bytes.saturating_add(bytes) > self.max_bytes;
            if st.links >= self.max_links || over_bytes {
                drop(st);
                self.record_reject(bytes, over_bytes);
                return None;
            }
            st.links += 1;
            st.bytes += bytes;
            (st.links, st.bytes)
        };
        self.peak_links.fetch_max(links, Ordering::Relaxed);
        self.peak_bytes.fetch_max(used, Ordering::Relaxed);
        Some(DispatchLinkPermit { budget: Arc::clone(self), bytes })
    }

    fn record_reject(&self, bytes: usize, over_bytes: bool) {
        let n = self.rejected.fetch_add(1, Ordering::Relaxed) + 1;
        if n % LOG_EVERY == 1 {
            let reason = if over_bytes { "pipe byte budget" } else { "active link count" };
            tracing::warn!(
                rejected = n,
                active = self.active_links(),
                limit = self.max_links,
                reserved = self.reserved_bytes(),
                byte_limit = self.max_bytes,
                request = bytes,
                "dispatch link admission rejected ({reason}): 活跃 dispatch link 达上限，已 fail-fast 拒绝"
            );
        }
    }

    /// 条数上界。
    #[must_use]
    pub fn max_links(&self) -> usize {
        self.max_links
    }

    /// 字节上界。
    #[must_use]
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// 当前在途 link 数。
    #[must_use]
    pub fn active_links(&self) -> usize {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).links
    }

    /// 当前预约的 pipe 字节。
    #[must_use]
    pub fn reserved_bytes(&self) -> usize {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).bytes
    }

    /// 累计被拒绝的准入次数。
    #[must_use]
    pub fn rejected(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }

    /// 在途 link 峰值（诊断/测试观察面）。
    #[must_use]
    pub fn peak_links(&self) -> usize {
        self.peak_links.load(Ordering::Relaxed)
    }

    /// 预约字节峰值（诊断/测试观察面）。
    #[must_use]
    pub fn peak_bytes(&self) -> usize {
        self.peak_bytes.load(Ordering::Relaxed)
    }
}

impl Drop for DispatchLinkPermit {
    fn drop(&mut self) {
        let mut st = self.budget.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.links = st.links.saturating_sub(1);
        st.bytes = st.bytes.saturating_sub(self.bytes);
    }
}

/// 单条连接两条 pipe 的满载预约（字节）：`2 × clamp(limit, 0..=硬顶)`。
///
/// `limit < 0` = Go 无限档（`-1`），按装配硬顶 [`MAX_PER_CONN_BUFFER_BYTES`] 计。
#[must_use]
pub fn link_reservation_bytes(pipe_limit: i32) -> usize {
    let hard_cap = usize::try_from(MAX_PER_CONN_BUFFER_BYTES).unwrap_or(usize::MAX);
    let per_pipe = if pipe_limit < 0 {
        hard_cap
    } else {
        usize::try_from(pipe_limit).unwrap_or(0).min(hard_cap)
    };
    2 * per_pipe
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_cap_rejects_excess_and_releases_exactly_once() {
        let b = DispatchLinkBudget::new(2, usize::MAX);
        let a = b.try_acquire(1024).expect("1st");
        let c = b.try_acquire(1024).expect("2nd");
        assert_eq!(b.active_links(), 2);
        assert_eq!(b.reserved_bytes(), 2048);
        assert!(b.try_acquire(1024).is_none(), "条数触顶必须立即 None（不排队）");
        assert_eq!(b.rejected(), 1);
        drop(a);
        assert_eq!(b.active_links(), 1, "归还必须恰好 1 条");
        assert_eq!(b.reserved_bytes(), 1024);
        assert!(b.try_acquire(1024).is_some(), "释放后立即复用");
        drop(c);
        assert_eq!(b.active_links(), 0);
        assert!(b.try_acquire(1024).is_some());
    }

    #[test]
    fn byte_budget_bounds_aggregate_and_passes_single_oversize_when_empty() {
        // 3 条 × 100B 预算：第 4 条按字节被拒（即使条数还有空位）。
        let b = DispatchLinkBudget::new(8, 300);
        let _a = b.try_acquire(100).expect("1st");
        let _c = b.try_acquire(100).expect("2nd");
        let _d = b.try_acquire(100).expect("3rd");
        assert_eq!(b.reserved_bytes(), 300);
        assert!(b.try_acquire(1).is_none(), "合计触顶必须拒绝");
        assert_eq!(b.rejected(), 1);
        assert_eq!(b.peak_bytes(), 300);

        // 账上空着时单条超预算放行（堵死 = 连接挂死）。
        let empty = DispatchLinkBudget::new(8, 300);
        let oversize = empty.try_acquire(10_000).expect("单条超预算直通");
        assert_eq!(empty.reserved_bytes(), 10_000);
        assert!(empty.try_acquire(1).is_none(), "已有预约时不得再超发");
        drop(oversize);
        assert_eq!(empty.reserved_bytes(), 0);
    }

    #[test]
    fn reservation_counts_both_pipes_and_clamps_unlimited() {
        assert_eq!(link_reservation_bytes(512 * 1024), 1024 * 1024);
        assert_eq!(link_reservation_bytes(0), 0);
        let cap = usize::try_from(MAX_PER_CONN_BUFFER_BYTES).unwrap();
        assert_eq!(link_reservation_bytes(-1), 2 * cap, "无限档按装配硬顶计");
        assert_eq!(link_reservation_bytes(i32::MAX), 2 * cap, "超硬顶按硬顶计");
    }
}
