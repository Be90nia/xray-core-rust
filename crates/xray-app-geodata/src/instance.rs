//! Scheduler trait + GeodataInstance 编排。
//!
//! 对应 Go `app/geodata/geodata.go` 的 `Instance` + cron 调度。

use parking_lot::Mutex;

use crate::{
    config::GeodataConfig,
    downloader::{
        AssetDownloader, GeodataReloader, reload_with_update, reload_with_update_parallel,
    },
    error::{GeodataError, at_error},
    loader::GeodataLoadPool,
};

/// Scheduler trait：把 cron 表达式 + 回调注册到调度器，返回可取消的 handle。
///
/// 对应 Go `cron.Cron` + `tasker.AddFunc`。具体 cron 解析由上层实现。
pub trait Scheduler: Send + Sync {
    /// 注册一个 cron 调度的回调。
    fn schedule(
        &self,
        cron_expr: &str,
        callback: Box<dyn Fn() + Send + Sync>,
    ) -> Result<ScheduleHandle, GeodataError>;
}

/// 调度句柄：可 cancel 一个已注册的任务。
pub struct ScheduleHandle {
    cancel: Box<dyn FnOnce() + Send>,
}

impl ScheduleHandle {
    /// 构造调度句柄，传入 cancel 闭包。
    pub fn new(cancel: impl FnOnce() + Send + 'static) -> Self {
        Self { cancel: Box::new(cancel) }
    }

    /// 取消调度。
    pub fn cancel(self) {
        (self.cancel)();
    }
}

/// Noop scheduler：测试用，不实际调度。
pub struct NoopScheduler;
impl Scheduler for NoopScheduler {
    fn schedule(
        &self,
        _cron: &str,
        _cb: Box<dyn Fn() + Send + Sync>,
    ) -> Result<ScheduleHandle, GeodataError> {
        Ok(ScheduleHandle::new(|| {}))
    }
}

/// GeodataInstance：geodata crate 的主编排类。
///
/// 持有 config + downloader + reloader，编排：
///   - `start_with_callback()`：通过 scheduler 注册 cron 调度， 传入的闭包是 cron
///     触发时**真正执行**的代码（不是占位的 `|| {}`）。
///   - `execute()`：手动触发一次 reload（cron 调度的回调内会调用此方法）
///   - `close()`：取消调度
pub struct GeodataInstance {
    config: GeodataConfig,
    state: Mutex<InstanceState>,
}

struct InstanceState {
    running: bool,
    handle: Option<ScheduleHandle>,
}

impl GeodataInstance {
    pub fn new(config: GeodataConfig) -> Self {
        Self { config, state: Mutex::new(InstanceState { running: false, handle: None }) }
    }

    pub fn config(&self) -> &GeodataConfig {
        &self.config
    }

    pub fn is_running(&self) -> bool {
        self.state.lock().running
    }

    /// Start：通过 scheduler 注册 cron 调度。
    ///
    /// 若 config.cron 为空，则不调度（与 Go 版 `if config.Cron == ""` 一致）。
    ///
    /// `callback` 是 cron 触发时实际调用的闭包。**不是 `|| {}` 占位**——
    /// bd issue Xray-core-rust-gpc 修复：之前 `|| {}` 导致自动下载/swap reload
    /// 全是死代码。调用方需传入真正执行 `execute()` 的闭包。
    pub fn start_with_callback(
        &self,
        scheduler: &dyn Scheduler,
        callback: Box<dyn Fn() + Send + Sync>,
    ) -> Result<(), GeodataError> {
        let mut g = self.state.lock();
        if g.running {
            return Err(GeodataError::AlreadyRunning);
        }

        if !self.config.cron.is_empty() {
            let handle = scheduler.schedule(&self.config.cron, callback)?;
            g.handle = Some(handle);
        }
        g.running = true;
        Ok(())
    }

    /// Close：取消调度。幂等（GH #404，对齐 Go `Instance.Close`）：未启动或
    /// 重复 close 都返回 `Ok(())`。并发 close 持同一把状态锁，首个 caller
    /// 执行取消并阻塞到 join 完成，其余 caller 排队后看到已关闭直接成功。
    pub fn close(&self) -> Result<(), GeodataError> {
        let mut g = self.state.lock();
        if let Some(h) = g.handle.take() {
            h.cancel();
        }
        g.running = false;
        Ok(())
    }

    /// 执行一次 reload（含 download + swap）。
    ///
    /// 对应 Go `Instance.execute` + `reloadWithUpdate`。
    pub fn execute(
        &self,
        downloader: &dyn AssetDownloader,
        reloader: &dyn GeodataReloader,
    ) -> Result<(), GeodataError> {
        if self.config.assets.is_empty() {
            // 无 asset：仅 reload（GH #417：失败按 Error 留痕一次）
            return reloader.reload().inspect_err(at_error);
        }
        // download=Info / reload·commit=Error 已在 reload_with_update 内按阶段记录。
        reload_with_update(downloader, reloader, &self.config.assets)
    }

    /// 生产更新路径（GH #722）：走 GeodataLoadPool 并行下载/暂存，随后按
    /// 与原串行路径相同的 swap/reload/commit/rollback 语义落地。
    pub fn execute_with_pool(
        &self,
        downloader: std::sync::Arc<dyn AssetDownloader>,
        reloader: &dyn GeodataReloader,
        pool: &GeodataLoadPool,
    ) -> Result<(), GeodataError> {
        if self.config.assets.is_empty() {
            return reloader.reload().inspect_err(at_error);
        }
        reload_with_update_parallel(downloader, reloader, &self.config.assets, pool)
    }

    /// 仅 reload（不下载，与 Go `reload()` 等价）。
    pub fn reload_only<R: GeodataReloader + ?Sized>(
        &self,
        reloader: &R,
    ) -> Result<(), GeodataError> {
        reloader.reload()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use super::*;

    fn counting_scheduler() -> (Arc<CountingScheduler>, Arc<AtomicUsize>) {
        let counter = Arc::new(AtomicUsize::new(0));
        let s = Arc::new(CountingScheduler { counter: counter.clone() });
        (s, counter)
    }

    struct CountingScheduler {
        counter: Arc<AtomicUsize>,
    }

    impl Scheduler for CountingScheduler {
        fn schedule(
            &self,
            _cron: &str,
            _cb: Box<dyn Fn() + Send + Sync>,
        ) -> Result<ScheduleHandle, GeodataError> {
            self.counter.fetch_add(1, Ordering::SeqCst);
            Ok(ScheduleHandle::new(|| {}))
        }
    }

    #[test]
    fn instance_with_empty_cron_does_not_schedule() {
        let cfg = GeodataConfig::default();
        let inst = GeodataInstance::new(cfg);
        let (s, c) = counting_scheduler();
        inst.start_with_callback(&*s, Box::new(|| {})).unwrap();
        assert!(inst.is_running());
        assert_eq!(c.load(Ordering::SeqCst), 0);
        inst.close().unwrap();
    }

    #[test]
    fn instance_with_cron_schedules_once() {
        let cfg = GeodataConfig { cron: "0 0 * * *".into(), ..Default::default() };
        let inst = GeodataInstance::new(cfg);
        let (s, c) = counting_scheduler();
        inst.start_with_callback(&*s, Box::new(|| {})).unwrap();
        assert_eq!(c.load(Ordering::SeqCst), 1);
        inst.close().unwrap();
    }

    #[test]
    fn instance_start_twice_errors() {
        let cfg = GeodataConfig::default();
        let inst = GeodataInstance::new(cfg);
        let (s, _) = counting_scheduler();
        inst.start_with_callback(&*s, Box::new(|| {})).unwrap();
        let err = inst.start_with_callback(&*s, Box::new(|| {})).unwrap_err();
        assert!(matches!(err, GeodataError::AlreadyRunning));
        inst.close().unwrap();
    }

    /// GH #404（行为变更）：旧行为 close-before-start 返回 NotRunning；Go
    /// `Instance.Close` 幂等，未启动应返回 Ok。
    #[test]
    fn instance_close_without_start_is_ok() {
        let cfg = GeodataConfig::default();
        let inst = GeodataInstance::new(cfg);
        inst.close().expect("close before start must be idempotent Ok");
        assert!(!inst.is_running());
    }

    #[test]
    fn instance_repeated_close_is_ok() {
        let cfg = GeodataConfig { cron: "* * * * *".into(), ..Default::default() };
        let inst = GeodataInstance::new(cfg);
        let (s, _) = counting_scheduler();
        inst.start_with_callback(&*s, Box::new(|| {})).unwrap();
        inst.close().unwrap();
        inst.close().unwrap();
        assert!(!inst.is_running());
    }

    #[test]
    #[allow(clippy::disallowed_methods, reason = "测试：并发 close 竞态需真线程，非生产路径")]
    fn instance_concurrent_close_cancels_once() {
        let cfg = GeodataConfig { cron: "* * * * *".into(), ..Default::default() };
        let inst = Arc::new(GeodataInstance::new(cfg));
        let cancels = Arc::new(AtomicUsize::new(0));
        struct CancelCountingScheduler(Arc<AtomicUsize>);
        impl Scheduler for CancelCountingScheduler {
            fn schedule(
                &self,
                _cron: &str,
                _cb: Box<dyn Fn() + Send + Sync>,
            ) -> Result<ScheduleHandle, GeodataError> {
                let c = Arc::clone(&self.0);
                Ok(ScheduleHandle::new(move || {
                    c.fetch_add(1, Ordering::SeqCst);
                }))
            }
        }
        let s = CancelCountingScheduler(Arc::clone(&cancels));
        inst.start_with_callback(&s, Box::new(|| {})).unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(3));
        let mut threads = Vec::new();
        for _ in 0..2 {
            let inst = Arc::clone(&inst);
            let barrier = Arc::clone(&barrier);
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                inst.close()
            }));
        }
        barrier.wait();
        for t in threads {
            t.join().unwrap().expect("concurrent close must succeed");
        }
        assert_eq!(cancels.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn instance_close_after_start_succeeds() {
        let cfg = GeodataConfig::default();
        let inst = GeodataInstance::new(cfg);
        let (s, _) = counting_scheduler();
        inst.start_with_callback(&*s, Box::new(|| {})).unwrap();
        inst.close().unwrap();
        assert!(!inst.is_running());
    }

    /// GH #404：schedule 注册失败后实例仍未运行，close 必须安全幂等。
    #[test]
    fn instance_close_after_failed_schedule_is_safe() {
        struct FailingScheduler;
        impl Scheduler for FailingScheduler {
            fn schedule(
                &self,
                _cron: &str,
                _cb: Box<dyn Fn() + Send + Sync>,
            ) -> Result<ScheduleHandle, GeodataError> {
                Err(GeodataError::ScheduleFailed("boom".into()))
            }
        }
        let cfg = GeodataConfig { cron: "* * * * *".into(), ..Default::default() };
        let inst = GeodataInstance::new(cfg);
        let err = inst.start_with_callback(&FailingScheduler, Box::new(|| {})).unwrap_err();
        assert!(matches!(err, GeodataError::ScheduleFailed(_)), "got {err:?}");
        assert!(!inst.is_running());
        inst.close().expect("close after failed schedule must be safe");
        inst.close().expect("repeated close stays idempotent");
    }

    #[test]
    fn instance_restart_after_close() {
        let cfg = GeodataConfig { cron: "*".into(), ..Default::default() };
        let inst = GeodataInstance::new(cfg);
        let (s, _) = counting_scheduler();
        inst.start_with_callback(&*s, Box::new(|| {})).unwrap();
        inst.close().unwrap();
        inst.start_with_callback(&*s, Box::new(|| {})).unwrap();
        assert!(inst.is_running());
        inst.close().unwrap();
    }

    #[test]
    fn noop_scheduler_returns_handle() {
        let s = NoopScheduler;
        let h = s.schedule("*", Box::new(|| {})).unwrap();
        h.cancel(); // no panic
    }

    struct RecordingDownloader {
        dir: std::path::PathBuf,
    }
    impl AssetDownloader for RecordingDownloader {
        fn download_to(&self, _url: &str, temp: &std::path::Path) -> Result<(), GeodataError> {
            std::fs::write(temp, b"x").unwrap();
            Ok(())
        }

        fn resolve_target(&self, file: &str) -> Result<std::path::PathBuf, GeodataError> {
            Ok(self.dir.join(file))
        }
    }

    #[test]
    fn execute_with_empty_assets_calls_only_reload() {
        let cfg = GeodataConfig::default();
        let inst = GeodataInstance::new(cfg);
        struct CountingReloader(Mutex<u32>);
        impl GeodataReloader for CountingReloader {
            fn reload(&self) -> Result<(), GeodataError> {
                *self.0.lock() += 1;
                Ok(())
            }
        }
        let r = CountingReloader(Mutex::new(0));
        inst.execute(&RecordingDownloader { dir: std::env::temp_dir() }, &r).unwrap();
        assert_eq!(*r.0.lock(), 1);
    }

    #[test]
    fn reload_only_invokes_reloader() {
        let cfg = GeodataConfig::default();
        let inst = GeodataInstance::new(cfg);
        struct Once;
        impl GeodataReloader for Once {
            fn reload(&self) -> Result<(), GeodataError> {
                Ok(())
            }
        }
        inst.reload_only(&Once).unwrap();
    }

    #[test]
    fn schedule_handle_cancel_does_not_panic() {
        let called = Arc::new(AtomicUsize::new(0));
        let c = called.clone();
        let h = ScheduleHandle::new(move || {
            c.fetch_add(1, Ordering::SeqCst);
        });
        h.cancel();
        assert_eq!(called.load(Ordering::SeqCst), 1);
    }
}
