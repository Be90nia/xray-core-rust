//! StaticMuxPicker：最少连接选择算法。
//!
//! 对应 Go `app/reverse/portal.go` 的 `StaticMuxPicker`。
//! 纯算法可独立测试，不依赖 mux/pipe。

use parking_lot::Mutex;

use crate::error::ReverseError;

/// Picker worker trait：暴露 worker 状态给 picker 选择算法。
///
/// 对应 Go `PortalWorker` 的 `IsFull` / `Closed` / `ActiveConnections` / `draining`。
pub trait PickerWorker: Send + Sync {
    /// 是否已满（达到最大连接数）。
    fn is_full(&self) -> bool;

    /// 是否已关闭。
    fn is_closed(&self) -> bool;

    /// 是否处于 drain 状态（不再接收新连接）。
    fn is_draining(&self) -> bool;

    /// 当前活跃连接数（用于最少连接选择）。
    fn active_connections(&self) -> u32;
}

/// StaticMuxPicker：从一组 worker 中选择最少连接的非满 worker。
///
/// 对应 Go `StaticMuxPicker.PickAvailable`：
/// 1. 优先选择 draining=false 且 !IsFull 且 !Closed 的最少连接 worker
/// 2. 若无候选，再选 IsFull=false 的最少连接（含 draining）
/// 3. 仍无 → 返回 Err
pub struct StaticMuxPicker<W: PickerWorker> {
    workers: Mutex<Vec<W>>,
}

impl<W: PickerWorker> StaticMuxPicker<W> {
    pub fn new() -> Self {
        Self { workers: Mutex::new(Vec::new()) }
    }

    /// 添加 worker。
    pub fn add_worker(&self, worker: W) {
        self.workers.lock().push(worker);
    }

    /// 当前 worker 数量。
    pub fn len(&self) -> usize {
        self.workers.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.workers.lock().is_empty()
    }

    /// 清理已关闭的 worker（对应 Go `cleanup`）。
    pub fn cleanup(&self) {
        let mut g = self.workers.lock();
        g.retain(|w| !w.is_closed());
    }

    /// 选择并克隆最少连接的非满 worker（生产路径：`W = Arc<PortalWorker>`）。
    ///
    /// 选择与克隆在同一 guard 内完成，与 Go `StaticMuxPicker.PickAvailable`
    /// 全程持 `p.access`、返回 worker 本体同构——索引一旦离开 guard，并发
    /// [`Self::cleanup`] 会位移或缩短队列，索引就指向别人或越界（GH #64）。
    pub fn pick_available(&self) -> Result<W, ReverseError>
    where
        W: Clone,
    {
        let g = self.workers.lock();
        let idx = Self::pick_locked(&g)?;
        Ok(g[idx].clone())
    }

    /// 索引快照：仅供 `bridge::pick_portal_worker` 这个索引型兼容 API。
    ///
    /// 返回值离开 guard 后即可能失效（并发 cleanup 会位移/缩短队列），
    /// 生产选路一律走 [`Self::pick_available`]，禁跨锁复用该索引。
    pub(crate) fn pick_available_index(&self) -> Result<usize, ReverseError> {
        Self::pick_locked(&self.workers.lock())
    }

    /// 纯算法：在给定 worker 切片上选最少连接的非满 worker。
    ///
    /// 空队列返回 EmptyWorkerList；无可用返回 NoWorkerAvailable。
    fn pick_locked(workers: &[W]) -> Result<usize, ReverseError> {
        if workers.is_empty() {
            return Err(ReverseError::EmptyWorkerList);
        }

        // Pass 1：draining=false, !is_full, !is_closed
        let mut best_idx: Option<usize> = None;
        let mut best_conn: u32 = u32::MAX;
        for (i, w) in workers.iter().enumerate() {
            if w.is_closed() || w.is_draining() || w.is_full() {
                continue;
            }
            let conn = w.active_connections();
            if conn < best_conn {
                best_conn = conn;
                best_idx = Some(i);
            }
        }

        // Pass 2：!is_full（允许 draining）
        if best_idx.is_none() {
            for (i, w) in workers.iter().enumerate() {
                if w.is_closed() || w.is_full() {
                    continue;
                }
                let conn = w.active_connections();
                if conn < best_conn {
                    best_conn = conn;
                    best_idx = Some(i);
                }
            }
        }

        best_idx.ok_or(ReverseError::NoWorkerAvailable)
    }

    /// 取不可变借用 snapshot：所有 worker 的元信息（用于测试）。
    pub fn snapshot(&self) -> Vec<WorkerSnapshot> {
        self.workers
            .lock()
            .iter()
            .map(|w| WorkerSnapshot {
                is_full: w.is_full(),
                is_closed: w.is_closed(),
                is_draining: w.is_draining(),
                active_connections: w.active_connections(),
            })
            .collect()
    }
}

impl<W: PickerWorker> Default for StaticMuxPicker<W> {
    fn default() -> Self {
        Self::new()
    }
}

/// Worker 状态快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerSnapshot {
    pub is_full: bool,
    pub is_closed: bool,
    pub is_draining: bool,
    pub active_connections: u32,
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    };

    use super::*;

    #[derive(Clone)]
    struct MockWorker {
        full: bool,
        closed: bool,
        draining: bool,
        conn: u32,
    }

    impl PickerWorker for MockWorker {
        fn is_full(&self) -> bool {
            self.full
        }

        fn is_closed(&self) -> bool {
            self.closed
        }

        fn is_draining(&self) -> bool {
            self.draining
        }

        fn active_connections(&self) -> u32 {
            self.conn
        }
    }

    /// 并发压测用 worker；`Arc` 容器即生产形态（`W = Arc<PortalWorker>`）。
    struct SharedWorker {
        closed: AtomicBool,
        conn: AtomicU32,
    }

    impl PickerWorker for Arc<SharedWorker> {
        fn is_full(&self) -> bool {
            false
        }

        fn is_closed(&self) -> bool {
            self.closed.load(Ordering::Relaxed)
        }

        fn is_draining(&self) -> bool {
            false
        }

        fn active_connections(&self) -> u32 {
            self.conn.load(Ordering::Relaxed)
        }
    }

    fn mk(conn: u32) -> MockWorker {
        MockWorker { full: false, closed: false, draining: false, conn }
    }

    /// 选择算法（纯切片；`pick_available` 在同一 guard 内调它并取 worker）。
    fn pick(workers: &[MockWorker]) -> Result<usize, ReverseError> {
        StaticMuxPicker::<MockWorker>::pick_locked(workers)
    }

    #[test]
    fn empty_picker_returns_empty_worker_list() {
        assert!(matches!(pick(&[]), Err(ReverseError::EmptyWorkerList)));
    }

    #[test]
    fn single_worker_picked() {
        assert_eq!(pick(&[mk(5)]).unwrap(), 0);
    }

    #[test]
    fn picks_least_connections() {
        assert_eq!(pick(&[mk(10), mk(3), mk(7)]).unwrap(), 1);
    }

    #[test]
    fn skips_draining_in_pass1() {
        // worker 0 是 draining 但 conn 最少，pass 1 应跳过
        let workers = [MockWorker { full: false, closed: false, draining: true, conn: 0 }, mk(5)];
        assert_eq!(pick(&workers).unwrap(), 1);
    }

    #[test]
    fn skips_full_in_pass1() {
        let workers = [MockWorker { full: true, closed: false, draining: false, conn: 0 }, mk(5)];
        assert_eq!(pick(&workers).unwrap(), 1);
    }

    #[test]
    fn skips_closed_in_pass1() {
        let workers = [MockWorker { full: false, closed: true, draining: false, conn: 0 }, mk(5)];
        assert_eq!(pick(&workers).unwrap(), 1);
    }

    #[test]
    fn pass2_accepts_draining() {
        // 所有非 closed 都 draining 或 full → pass 2 选 draining 最少 conn
        let workers = [
            MockWorker { full: true, closed: false, draining: false, conn: 100 },
            MockWorker { full: false, closed: false, draining: true, conn: 2 },
        ];
        assert_eq!(pick(&workers).unwrap(), 1);
    }

    #[test]
    fn no_worker_available_when_all_closed_or_full() {
        let workers = [
            MockWorker { full: true, closed: false, draining: false, conn: 100 },
            MockWorker { full: false, closed: true, draining: false, conn: 0 },
        ];
        assert!(matches!(pick(&workers), Err(ReverseError::NoWorkerAvailable)));
    }

    #[test]
    fn pick_available_clones_the_selected_worker() {
        let p = StaticMuxPicker::new();
        p.add_worker(mk(10));
        p.add_worker(mk(3)); // <- 最少
        assert_eq!(p.pick_available().unwrap().conn, 3);
    }

    #[test]
    fn pick_available_skips_closed_without_panicking() {
        let p = StaticMuxPicker::new();
        p.add_worker(MockWorker { full: false, closed: true, draining: false, conn: 0 });
        assert!(matches!(p.pick_available(), Err(ReverseError::NoWorkerAvailable)));
    }

    /// 并发 pick + cleanup + add：旧实现（索引跨锁复用）会按陈旧索引取到
    /// 别的 worker 或越界 panic；单 guard 实现下恒不 panic（GH #64）。
    #[test]
    fn concurrent_pick_and_cleanup_is_safe() {
        let picker: Arc<StaticMuxPicker<Arc<SharedWorker>>> = Arc::new(StaticMuxPicker::new());
        let stop = Arc::new(AtomicBool::new(false));

        let mutator = {
            let picker = Arc::clone(&picker);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let mut mine: Vec<Arc<SharedWorker>> = Vec::new();
                let mut epoch: u32 = 0;
                while !stop.load(Ordering::Acquire) {
                    // 每轮先补 2 个活口，再全部关闭 + cleanup ⇒ 队列长度在
                    // 0..=2 间抖动，索引随 retain 位移/缩短（最坏情形）。
                    for _ in 0..2 {
                        let w = Arc::new(SharedWorker {
                            closed: AtomicBool::new(false),
                            conn: AtomicU32::new(epoch),
                        });
                        epoch += 1;
                        mine.push(Arc::clone(&w));
                        picker.add_worker(w);
                    }
                    for w in &mine {
                        w.closed.store(true, Ordering::Release);
                    }
                    picker.cleanup();
                    mine.clear();
                }
            })
        };

        let pickers: Vec<_> = (0..4)
            .map(|_| {
                let picker = Arc::clone(&picker);
                std::thread::spawn(move || {
                    for _ in 0..10_000 {
                        // 选中项只经返回值拿走，不再按索引二次取值。
                        if let Ok(w) = picker.pick_available() {
                            std::hint::black_box(w.active_connections());
                        }
                    }
                })
            })
            .collect();
        for t in pickers {
            t.join().expect("picker thread panicked");
        }
        stop.store(true, Ordering::Release);
        mutator.join().expect("mutator thread panicked");
    }

    #[test]
    fn cleanup_removes_closed_workers() {
        let p: StaticMuxPicker<MockWorker> = StaticMuxPicker::new();
        p.add_worker(mk(1));
        p.add_worker(MockWorker { full: false, closed: true, draining: false, conn: 0 });
        p.add_worker(mk(2));
        assert_eq!(p.len(), 3);
        p.cleanup();
        assert_eq!(p.len(), 2);
    }

    #[test]
    fn snapshot_returns_metadata() {
        let p: StaticMuxPicker<MockWorker> = StaticMuxPicker::new();
        p.add_worker(MockWorker { full: true, closed: false, draining: false, conn: 100 });
        p.add_worker(MockWorker { full: false, closed: false, draining: true, conn: 3 });
        let snap = p.snapshot();
        assert_eq!(snap.len(), 2);
        assert!(snap[0].is_full);
        assert!(snap[1].is_draining);
        assert_eq!(snap[1].active_connections, 3);
    }

    #[test]
    fn add_worker_increments_len() {
        let p: StaticMuxPicker<MockWorker> = StaticMuxPicker::new();
        assert!(p.is_empty());
        p.add_worker(mk(1));
        p.add_worker(mk(2));
        assert_eq!(p.len(), 2);
    }

    #[test]
    fn default_is_empty() {
        let p: StaticMuxPicker<MockWorker> = StaticMuxPicker::default();
        assert!(p.is_empty());
    }

    #[test]
    fn equal_connections_picks_first() {
        assert_eq!(pick(&[mk(5), mk(5)]).unwrap(), 0);
    }
}
