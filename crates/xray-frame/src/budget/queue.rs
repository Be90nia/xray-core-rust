//! 共享队列字节账本（bd es91v）：MASQUE 隧道/UDP 队列与 IPStack RX 队列同源。
//!
//! 入队前原子预扣、出队/丢弃时归还；既支持「单队列原子 + 聚合上限」两级账
//! （MASQUE），也支持仅聚合账（IPStack 跨栈）。`total_cap` 是聚合上限。

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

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
        if bytes > 0 {
            let prev = self.total.fetch_sub(bytes, Ordering::AcqRel);
            debug_assert!(prev >= bytes, "queue budget underflow (bookkeeping bug)");
        }
    }

    /// 两级预扣 `len` 字节：先过单队列上限，再过聚合上限；任一失败即回滚并记一次丢弃。
    pub fn reserve(&self, queued: &AtomicUsize, per_queue_cap: usize, len: usize) -> bool {
        if !try_reserve_atomic(queued, per_queue_cap, len) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if !try_reserve_atomic(&self.total, self.cap, len) {
            let _ = queued.fetch_sub(len, Ordering::AcqRel);
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        self.high_water.fetch_max(self.total.load(Ordering::Relaxed), Ordering::Relaxed);
        true
    }

    /// 两级归还 `len` 字节（出队 / 发送失败 / 队列关闭时恰好一次）。
    pub fn release(&self, queued: &AtomicUsize, len: usize) {
        let _ = queued.fetch_sub(len, Ordering::AcqRel);
        let _ = self.total.fetch_sub(len, Ordering::AcqRel);
    }

    /// 记一次丢弃（channel 满/关闭等预算拒发之外的原因）。
    pub fn record_drop(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }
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
    use std::sync::Arc;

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
}
