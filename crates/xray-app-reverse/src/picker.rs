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

    /// 新工作准入谓词（GH #143）：仅 Active（非 draining/closing/closed/full）
    /// 的 worker 可被选中；Draining 立即移出新工作选择集。
    fn accepts_new_work(&self) -> bool {
        !self.is_closed() && !self.is_draining() && !self.is_full()
    }

    /// 生命周期终态谓词（GH #143）：只有 Closed 终态才从 picker 所有权存储摘除；
    /// Draining 仍由 picker 强持有，直到终态收据出现。
    fn is_terminal(&self) -> bool {
        self.is_closed()
    }
}

/// StaticMuxPicker：从一组 worker 中选择最少连接的可用 worker。
///
/// 对应 Go `StaticMuxPicker.PickAvailable`：
/// 1. 只选 `accepts_new_work()`（非 draining/closing/closed/full）的最少连接 worker
/// 2. 无非 draining 候选时不回退到 Draining（GH #143：Draining 拒绝新工作）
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

    /// 清理终态 Closed worker（对应 Go `cleanup`）；Draining 仍保留在所有权存储里。
    pub fn cleanup(&self) {
        let mut g = self.workers.lock();
        g.retain(|w| !w.is_terminal());
    }

    /// 克隆当前持有的全部 worker（含 Draining 保留项），供宿主停机时逐个收口。
    pub(crate) fn workers_snapshot(&self) -> Vec<W>
    where
        W: Clone,
    {
        self.workers.lock().clone()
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
        self.pick_available_nth(0)
    }

    /// 选第 `rank` 优的可用 worker 并克隆（`rank = 0` 即 [`Self::pick_available`]）。
    ///
    /// 用于 dispatch 失败后换 worker 重试（Go `ClientManager.Dispatch` 的 16 次环，
    /// mux client.go:30-42）：静态 picker 没有 Go `IncrementalWorkerPicker` 的新建/
    /// 清理，重调 `pick_available` 只会拿到同一个 worker 重复同一失败。
    /// 与 `pick_available` 同构：选择与克隆在同一 guard 内完成（GH #64）。
    pub fn pick_available_nth(&self, rank: usize) -> Result<W, ReverseError>
    where
        W: Clone,
    {
        let g = self.workers.lock();
        let idx = Self::pick_locked_ranked(&g, rank)?;
        Ok(g[idx].clone())
    }

    /// 索引快照：仅供 `bridge::pick_portal_worker` 这个索引型兼容 API。
    ///
    /// 返回值离开 guard 后即可能失效（并发 cleanup 会位移/缩短队列），
    /// 生产选路一律走 [`Self::pick_available`]，禁跨锁复用该索引。
    pub(crate) fn pick_available_index(&self) -> Result<usize, ReverseError> {
        Self::pick_locked(&self.workers.lock())
    }

    /// 纯算法：在给定 worker 切片上选最少连接的非满 worker
    /// （[`Self::pick_locked_ranked`] 的 `rank = 0`）。
    fn pick_locked(workers: &[W]) -> Result<usize, ReverseError> {
        Self::pick_locked_ranked(workers, 0)
    }

    /// 纯算法：在给定 worker 切片上选第 `rank` 优的可用 worker。
    ///
    /// 次序 =（活跃连接数，入列序）：只考虑 `accepts_new_work()` 的 worker，
    /// Draining/Closed/Full 不占名次也不回退选中；`rank` 递增即下一个候选。
    ///
    /// 不分配：逐轮取「严格大于上一轮」的最小键，O(n·(rank+1))；rank 0
    /// （每连接热路径）只扫一趟。
    ///
    /// 空队列返回 EmptyWorkerList；可用 worker 不足 `rank + 1` 个返回
    /// NoWorkerAvailable。
    ///
    /// shortcut: 排序键取自本次调用时刻的活跃数，重试期间别的连接改变活跃数
    /// 会让 rank 次序漂移（可能重试到已试过的 worker）；重试次数上限 16，最坏
    /// 是白跑几次，不会死循环。需要严格"每个 worker 只试一次"时改为快照式枚举。
    fn pick_locked_ranked(workers: &[W], rank: usize) -> Result<usize, ReverseError> {
        if workers.is_empty() {
            return Err(ReverseError::EmptyWorkerList);
        }
        let next = |prev: Option<(u32, usize)>| -> Result<(u32, usize), ReverseError> {
            let mut best: Option<(u32, usize)> = None;
            for (i, w) in workers.iter().enumerate() {
                if !w.accepts_new_work() {
                    continue;
                }
                let key = (w.active_connections(), i);
                if prev.is_some_and(|p| key <= p) {
                    continue;
                }
                if best.is_none_or(|b| key < b) {
                    best = Some(key);
                }
            }
            best.ok_or(ReverseError::NoWorkerAvailable)
        };
        let mut key = next(None)?;
        for _ in 0..rank {
            key = next(Some(key))?;
        }
        Ok(key.1)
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
    fn draining_worker_is_never_selected() {
        // GH #143：Draining 拒绝新工作，不与 full/closed 混为一谈、也不回退选中。
        let workers = [
            MockWorker { full: true, closed: false, draining: false, conn: 100 },
            MockWorker { full: false, closed: false, draining: true, conn: 2 },
        ];
        assert!(matches!(pick(&workers), Err(ReverseError::NoWorkerAvailable)));
        let only_draining = [MockWorker { full: false, closed: false, draining: true, conn: 0 }];
        assert!(matches!(pick(&only_draining), Err(ReverseError::NoWorkerAvailable)));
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
    fn cleanup_retains_draining_until_terminal() {
        let p: StaticMuxPicker<MockWorker> = StaticMuxPicker::new();
        p.add_worker(mk(1));
        p.add_worker(MockWorker { full: false, closed: false, draining: true, conn: 0 });
        p.cleanup();
        assert_eq!(p.len(), 2, "draining worker stays strongly owned until terminal");
        // Draining 不可选，但仍在所有权存储里。
        assert_eq!(p.pick_available().unwrap().conn, 1);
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

    /// rank 版选择（`pick_locked` 的 rank 0 即上面的 `pick`）。
    fn pick_ranked(workers: &[MockWorker], rank: usize) -> Result<usize, ReverseError> {
        StaticMuxPicker::<MockWorker>::pick_locked_ranked(workers, rank)
    }

    #[test]
    fn rank_walks_available_workers_in_selection_order() {
        // 活跃数升序；平手取先入列；满/关/draining 的不占名次。
        let workers = [
            mk(10),
            mk(5),
            MockWorker { full: true, closed: false, draining: false, conn: 0 },
            mk(7),
            mk(5),
            MockWorker { full: false, closed: false, draining: true, conn: 0 },
        ];
        assert_eq!(pick_ranked(&workers, 0).unwrap(), 1);
        assert_eq!(pick_ranked(&workers, 1).unwrap(), 4);
        assert_eq!(pick_ranked(&workers, 2).unwrap(), 3);
        assert_eq!(pick_ranked(&workers, 3).unwrap(), 0);
        // draining 不参与选择（即使 conn 最少）。
        assert!(matches!(pick_ranked(&workers, 4), Err(ReverseError::NoWorkerAvailable)));
        let with_draining =
            [MockWorker { full: false, closed: false, draining: true, conn: 0 }, mk(5), mk(5)];
        assert_eq!(pick_ranked(&with_draining, 0).unwrap(), 1);
        assert_eq!(pick_ranked(&with_draining, 1).unwrap(), 2);
        assert!(matches!(pick_ranked(&with_draining, 2), Err(ReverseError::NoWorkerAvailable)));
        // 名次用尽 / 空队列。
        assert!(matches!(pick_ranked(&[], 3), Err(ReverseError::EmptyWorkerList)));
    }

    #[test]
    fn pick_available_nth_clones_ranked_worker() {
        let p = StaticMuxPicker::new();
        p.add_worker(mk(10));
        p.add_worker(mk(3)); // <- rank 0
        p.add_worker(mk(7)); // <- rank 1
        assert_eq!(p.pick_available().unwrap().conn, 3);
        assert_eq!(p.pick_available_nth(1).unwrap().conn, 7);
        assert_eq!(p.pick_available_nth(2).unwrap().conn, 10);
        assert!(matches!(p.pick_available_nth(3), Err(ReverseError::NoWorkerAvailable)));
    }

    /// GH #72/#143：锁竞争不得被误报成「无可用 worker」。picker 用阻塞锁等待，
    /// 竞争者释放后必须选到 worker（而非空转 try_lock 后返回 NoWorkerAvailable）。
    #[test]
    fn pick_waits_for_contended_lock_instead_of_reporting_no_worker() {
        use std::sync::{Arc as StdArc, mpsc};

        let picker = StdArc::new(StaticMuxPicker::new());
        picker.add_worker(mk(1));
        let (locked_tx, locked_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let holder = {
            let picker = StdArc::clone(&picker);
            std::thread::spawn(move || {
                let guard = picker.workers.lock();
                locked_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                drop(guard);
            })
        };
        locked_rx.recv().unwrap();

        let (started_tx, started_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let picker_thread = {
            let picker = StdArc::clone(&picker);
            std::thread::spawn(move || {
                started_tx.send(()).unwrap();
                let result = picker.pick_available();
                done_tx.send(result.map(|w| w.conn)).unwrap();
            })
        };
        started_rx.recv().unwrap();
        // Give the picker thread time to block on the contended mutex, then assert
        // it has not returned a spurious NoWorkerAvailable while the lock is held.
        std::thread::sleep(std::time::Duration::from_millis(30));
        assert!(done_rx.try_recv().is_err(), "picker must wait on contention, not fail");
        release_tx.send(()).unwrap();
        holder.join().expect("holder");
        assert_eq!(done_rx.recv().unwrap().expect("picked after contention"), 1);
        picker_thread.join().expect("picker thread");
    }
}
