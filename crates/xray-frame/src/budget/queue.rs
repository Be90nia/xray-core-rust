//! 共享队列字节账本（bd es91v）：MASQUE 隧道/UDP 队列与 IPStack RX 队列同源。
//!
//! 入队前原子预扣、出队/丢弃时归还；既支持「单队列原子 + 聚合上限」两级账
//! （MASQUE），也支持仅聚合账（IPStack 跨栈）。`total_cap` 是聚合上限。
//!
//! **与 [`crate::budget::inflight::InflightBudget`] 的分工**：本件是同步 drop-newest 账本
//! （生产者不可 await 的持锁/无锁 mpsc 泵路径），Inflight 是 async 等待式背压
//! （许可耗尽时挂起等待）。两者记的内存面不同、阻塞语义互斥，故并列不合并。

use std::sync::{
    Arc,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};

/// 队列字节账本（聚合 + 可选单队列两级）。
#[derive(Debug)]
pub struct QueueByteBudget {
    total: AtomicUsize,
    high_water: AtomicUsize,
    dropped: AtomicU64,
    cap: usize,
}

impl QueueByteBudget {
    /// 构造聚合上限为 `cap` 的账本。
    #[must_use]
    pub fn new(cap: usize) -> Self {
        Self {
            total: AtomicUsize::new(0),
            high_water: AtomicUsize::new(0),
            dropped: AtomicU64::new(0),
            cap,
        }
    }

    /// 当前聚合在账字节。
    #[must_use]
    pub fn used(&self) -> usize {
        self.total.load(Ordering::Relaxed)
    }

    /// 历史聚合峰值（字节）。
    #[must_use]
    pub fn high_water(&self) -> usize {
        self.high_water.load(Ordering::Relaxed)
    }

    /// 因预算/channel 触顶累计丢弃的包数。
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// 聚合计账预扣 `bytes`（仅聚合账，超限返回 false 且零记账）。
    pub fn try_reserve(&self, bytes: usize) -> bool {
        if !try_reserve_atomic(&self.total, self.cap, bytes) {
            return false;
        }
        self.high_water.fetch_max(self.total.load(Ordering::Relaxed), Ordering::Relaxed);
        true
    }

    /// 聚合账归还 `bytes`（与 [`Self::try_reserve`] 成对，每包恰一次）。
    pub fn release_bytes(&self, bytes: usize) {
        release_counter(&self.total, bytes, "queue budget underflow (bookkeeping bug)");
    }

    /// 两级预扣 `len` 字节：先过单队列上限，再过聚合上限；任一失败即回滚并记一次丢弃。
    pub fn reserve(&self, queued: &AtomicUsize, per_queue_cap: usize, len: usize) -> bool {
        if !try_reserve_atomic(queued, per_queue_cap, len) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if !try_reserve_atomic(&self.total, self.cap, len) {
            release_counter(queued, len, "per-queue rollback underflow (bookkeeping bug)");
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        self.high_water.fetch_max(self.total.load(Ordering::Relaxed), Ordering::Relaxed);
        true
    }

    /// 两级预扣并返回持租约（Drop 即归还，覆盖队列关闭/任务取消等早退路径）。
    #[must_use = "租约 drop 即归还字节；忽略返回值等于拒发"]
    pub fn reserve_lease(
        self: &Arc<Self>,
        queued: &Arc<AtomicUsize>,
        per_queue_cap: usize,
        len: usize,
    ) -> Option<QueueByteLease> {
        if !self.reserve(queued.as_ref(), per_queue_cap, len) {
            return None;
        }
        Some(QueueByteLease { budget: Arc::clone(self), queued: Arc::clone(queued), len })
    }

    /// 两级归还 `len` 字节（出队 / 发送失败 / 队列关闭时恰好一次）。
    pub fn release(&self, queued: &AtomicUsize, len: usize) {
        release_counter(queued, len, "per-queue budget underflow (bookkeeping bug)");
        release_counter(&self.total, len, "aggregate queue budget underflow (bookkeeping bug)");
    }

    /// 记一次丢弃（channel 满/关闭等预算拒发之外的原因）。
    pub fn record_drop(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }
}

/// 单次两级预扣的 RAII 租约：队列条目被消费/丢弃/取消时 Drop，归还恰好一次。
#[derive(Debug)]
pub struct QueueByteLease {
    budget: Arc<QueueByteBudget>,
    queued: Arc<AtomicUsize>,
    len: usize,
}

impl Drop for QueueByteLease {
    fn drop(&mut self) {
        self.budget.release(self.queued.as_ref(), self.len);
    }
}

/// 原子减法：零字节为空操作；下溢在 debug 构建即暴露记账 bug。
fn release_counter(counter: &AtomicUsize, len: usize, msg: &str) {
    if len == 0 {
        return;
    }
    let prev = counter.fetch_sub(len, Ordering::AcqRel);
    debug_assert!(prev >= len, "{msg}");
}

/// 原子加法带上限（compare_exchange 循环，失败重读重试）。
fn try_reserve_atomic(counter: &AtomicUsize, cap: usize, len: usize) -> bool {
    let mut cur = counter.load(Ordering::Relaxed);
    loop {
        let next = cur.saturating_add(len);
        if next > cap {
            return false;
        }
        match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Barrier};

    use super::*;

    #[test]
    fn aggregate_and_two_level_ledgers_release_exactly() {
        let agg = QueueByteBudget::new(100);
        assert!(agg.try_reserve(60));
        assert!(!agg.try_reserve(41));
        assert_eq!((agg.used(), agg.high_water()), (60, 60));
        agg.release_bytes(60);
        assert_eq!(agg.used(), 0);

        let two = Arc::new(QueueByteBudget::new(100));
        let queued = AtomicUsize::new(0);
        assert!(two.reserve(&queued, 50, 40));
        assert!(!two.reserve(&queued, 50, 20), "单队列上限 60 > 50");
        assert_eq!(two.used(), 40, "失败预扣不得占账本");
        assert!(two.reserve(&queued, 50, 10));
        assert_eq!(two.dropped(), 1);
        two.release(&queued, 50);
        assert_eq!((two.used(), queued.load(Ordering::Relaxed), two.high_water()), (0, 0, 50));
    }

    #[test]
    fn failed_reserve_rolls_back_per_queue_and_aggregate_counters() {
        let budget = QueueByteBudget::new(100);
        let q1 = AtomicUsize::new(0);
        let q2 = AtomicUsize::new(0);
        assert!(budget.reserve(&q1, 60, 40));
        assert!(!budget.reserve(&q1, 60, 30), "单队列 70 > 60");
        assert_eq!((budget.used(), q1.load(Ordering::Relaxed), budget.dropped()), (40, 40, 1));

        assert!(budget.reserve(&q1, 60, 20));
        assert!(!budget.reserve(&q2, 100, 50), "聚合 60 + 50 > 100");
        assert_eq!(
            (
                budget.used(),
                q1.load(Ordering::Relaxed),
                q2.load(Ordering::Relaxed),
                budget.dropped()
            ),
            (60, 60, 0, 2),
            "聚合拒绝须回滚本队列预扣且不占聚合账"
        );
        budget.release(&q1, 60);
        assert_eq!((budget.used(), q1.load(Ordering::Relaxed)), (0, 0));
    }

    #[test]
    fn zero_length_reservations_are_free_and_safe() {
        let budget = QueueByteBudget::new(0);
        let q = AtomicUsize::new(0);
        assert!(budget.try_reserve(0));
        assert!(budget.reserve(&q, 0, 0));
        budget.release(&q, 0);
        budget.release_bytes(0);
        assert_eq!((budget.used(), q.load(Ordering::Relaxed), budget.dropped()), (0, 0, 0));

        assert!(!budget.try_reserve(1));
        assert!(!budget.reserve(&q, 10, 1));
        assert_eq!((budget.used(), q.load(Ordering::Relaxed), budget.dropped()), (0, 0, 1));
    }

    #[test]
    fn leases_release_exactly_once_and_zero_ledger() {
        let budget = Arc::new(QueueByteBudget::new(100));
        let q1 = Arc::new(AtomicUsize::new(0));
        let q2 = Arc::new(AtomicUsize::new(0));
        let l1 = budget.reserve_lease(&q1, 60, 40).expect("lease 1");
        let l2 = budget.reserve_lease(&q2, 60, 60).expect("lease 2");
        assert_eq!(
            (
                budget.used(),
                q1.load(Ordering::Relaxed),
                q2.load(Ordering::Relaxed),
                budget.high_water()
            ),
            (100, 40, 60, 100)
        );
        assert!(budget.reserve_lease(&q1, 60, 21).is_none(), "单队列 61 > 60");
        assert!(budget.reserve_lease(&q2, 100, 1).is_none(), "聚合 101 > 100");
        assert_eq!(budget.dropped(), 2);

        drop(l1);
        assert_eq!((budget.used(), q1.load(Ordering::Relaxed)), (60, 0));
        drop(l2);
        assert_eq!(
            (budget.used(), q1.load(Ordering::Relaxed), q2.load(Ordering::Relaxed)),
            (0, 0, 0),
            "租约全 drop 后账本必须归零"
        );
    }

    #[test]
    fn aggregate_reserve_outcomes_are_order_independent() {
        let run = |order: [usize; 2]| {
            let budget = Arc::new(QueueByteBudget::new(100));
            let qs = [Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0))];
            let mut leases = Vec::new();
            for idx in order {
                leases.push(budget.reserve_lease(&qs[idx], 70, 60));
            }
            let queued_before = [qs[0].load(Ordering::Relaxed), qs[1].load(Ordering::Relaxed)];
            let summary = (
                budget.used(),
                budget.high_water(),
                budget.dropped(),
                queued_before[0] + queued_before[1],
                leases.iter().filter(|l| l.is_some()).count(),
            );
            drop(leases);
            assert_eq!(budget.used(), 0);
            assert!(qs.iter().all(|q| q.load(Ordering::Relaxed) == 0));
            (summary, queued_before)
        };

        let (forward, queues_forward) = run([0, 1]);
        let (reverse, queues_reverse) = run([1, 0]);
        assert_eq!(forward, (60, 60, 1, 60, 1));
        assert_eq!(forward, reverse, "两种顺序的聚合账/峰值/丢弃数/成功数必须一致");
        assert_eq!(queues_forward, [60, 0]);
        assert_eq!(queues_reverse, [0, 60]);
    }

    /// 8 线程同障起跑：每轮所有线程先预扣、在第二屏障会合后才统一 Drop。
    fn race_round(
        budget: &Arc<QueueByteBudget>,
        queues: &[Arc<AtomicUsize>],
        per_queue_cap: usize,
        len: usize,
    ) -> Vec<bool> {
        let threads = queues.len();
        let start = Arc::new(Barrier::new(threads + 1));
        let attempted = Arc::new(Barrier::new(threads + 1));
        let handles: Vec<_> = queues
            .iter()
            .map(|queue| {
                let budget = Arc::clone(budget);
                let queue = Arc::clone(queue);
                let start = Arc::clone(&start);
                let attempted = Arc::clone(&attempted);
                std::thread::spawn(move || {
                    start.wait();
                    let lease = budget.reserve_lease(&queue, per_queue_cap, len);
                    let won = lease.is_some();
                    attempted.wait();
                    drop(lease);
                    won
                })
            })
            .collect();
        start.wait();
        attempted.wait();
        handles.into_iter().map(|h| h.join().expect("race thread")).collect()
    }

    #[test]
    fn concurrent_reservations_respect_aggregate_and_per_queue_caps() {
        // 聚合上限竞争：预占 55/60，8 线程各抢 5 字节 ⇒ 恰 1 胜、7 丢弃。
        for _ in 0..8 {
            let budget = Arc::new(QueueByteBudget::new(60));
            let prefill_q = Arc::new(AtomicUsize::new(0));
            let held = budget.reserve_lease(&prefill_q, 60, 55).expect("prefill");
            let queues: Vec<_> = (0..8).map(|_| Arc::new(AtomicUsize::new(0))).collect();
            let won = race_round(&budget, &queues, 10, 5);
            assert_eq!(won.iter().filter(|w| **w).count(), 1, "聚合竞争恰一胜者");
            assert_eq!(budget.dropped(), 7);
            assert_eq!((budget.used(), budget.high_water()), (55, 60));
            drop(held);
            assert_eq!(budget.used(), 0);
            assert!(queues.iter().all(|q| q.load(Ordering::Relaxed) == 0));
            assert_eq!(budget.dropped(), 7);
        }

        // 单队列上限竞争：共享队列上限 5，8 线程各抢 5 字节 ⇒ 恰 1 胜。
        for _ in 0..8 {
            let budget = Arc::new(QueueByteBudget::new(100));
            let shared = Arc::new(AtomicUsize::new(0));
            let queues: Vec<_> = (0..8).map(|_| Arc::clone(&shared)).collect();
            let won = race_round(&budget, &queues, 5, 5);
            assert_eq!(won.iter().filter(|w| **w).count(), 1, "单队列竞争恰一胜者");
            assert_eq!(budget.dropped(), 7);
            assert_eq!((budget.used(), shared.load(Ordering::Relaxed)), (0, 0));
            assert_eq!(budget.high_water(), 5);
        }
    }
}
