//! GeodataFeature —— 将 xray-app-geodata 接入 Feature 系统。
//!
//! 对应 Go `app/geodata/geodata.go` 的 `Instance`（实现 `features.Feature`）。
//! 解决 bd issue Xray-core-rust-gpc：之前 `register.rs` 把 geodata 注册为
//! `SimpleFeature` no-op，`GeodataInstance` 从不实例化，cron 自动下载 + swap
//! reload 全是死代码。
//!
//! 本模块把 `GeodataInstance` 包成 `Feature`，在 `start()` 中：
//! 1. 构造执行闭包（捕获 downloader + reloader Arc 句柄）
//! 2. 通过 `Scheduler` 注册 cron 回调
//! 3. 回调真正调用 `execute()` —— 不是占位的 `|| {}`
//!
//! `close()` 取消调度 handle。

use std::sync::Arc;

use xray_features::{Feature, FeatureError};

use crate::{
    config::GeodataConfig,
    downloader::{AssetDownloader, GeodataDialer, GeodataReloader},
    instance::{GeodataInstance, Scheduler},
    loader::GeodataLoadPool,
};

/// Geodata app Feature 实现。
///
/// 持有 `Arc<GeodataInstance>` + scheduler/downloader/reloader 三个 trait object。
/// `start()` 把真正的 `execute()` 闭包传给 `GeodataInstance::start_with_callback`，
/// 不再用 `|| {}` 占位。
///
/// P1-2 起装配互喂池 [`GeodataLoadPool`]（L2 能力句柄：启动期加载/低频更新
/// 走池，禁自建线程；经 [`Self::load_pool`] 取用）。
pub struct GeodataFeature {
    instance: Arc<GeodataInstance>,
    scheduler: Arc<dyn Scheduler>,
    downloader: Arc<dyn AssetDownloader>,
    reloader: Arc<dyn GeodataReloader>,
    load_pool: Arc<GeodataLoadPool>,
}

impl GeodataFeature {
    /// 从配置 + 注入的 scheduler/downloader/reloader 构造。
    ///
    /// 互喂池按固定默认值 + env 覆盖装配（PM 拍板 §2 P1-2.1）。
    pub fn new(
        config: GeodataConfig,
        scheduler: Arc<dyn Scheduler>,
        downloader: Arc<dyn AssetDownloader>,
        reloader: Arc<dyn GeodataReloader>,
    ) -> Self {
        Self {
            instance: Arc::new(GeodataInstance::new(config)),
            scheduler,
            downloader,
            reloader,
            load_pool: Arc::new(GeodataLoadPool::from_env()),
        }
    }

    /// 暴露内部 instance（测试与探针用）。
    pub fn instance(&self) -> &Arc<GeodataInstance> {
        &self.instance
    }

    /// 互喂池句柄（启动期 geodata 加载/低频更新专用；数据面 IO 禁入）。
    pub fn load_pool(&self) -> &GeodataLoadPool {
        self.load_pool.as_ref()
    }

    /// 注入 Dispatcher 背书的资产拨号器（GH #409；Go `newClient` 的
    /// `tagged.Dialer`）。`geodata.outbound` 随 config 交给下载器，空 = 正常路由。
    ///
    /// 装配期（provider 就绪后、`start` 前）恰好调用一次；未注入时生产下载器
    /// 在 `start` 与拨号点都 fail-visible，绝不直连。
    pub fn install_geodata_dialer(&self, dialer: Arc<dyn GeodataDialer>) {
        let outbound = self.instance.config().outbound.clone();
        self.downloader.install_geodata_dialer(dialer, &outbound);
    }
}

impl Feature for GeodataFeature {
    fn feature_name(&self) -> &'static str {
        "geodata"
    }

    fn start(&self) -> xray_features::Result<()> {
        // GH #409：配置了会真实下载的资产（cron 非空）却没有 Dispatcher 拨号器
        // （如 `start_from_built` 无 dispatcher 的装配路径）⇒ 拒启，不静默直连。
        let config = self.instance.config();
        if !config.cron.is_empty()
            && !config.assets.is_empty()
            && self.downloader.requires_geodata_dialer()
            && !self.downloader.has_geodata_dialer()
        {
            return Err(FeatureError::StartFailed {
                name: "geodata",
                message: "geodata asset downloads have no dispatcher-bound dialer in this \
                          assembly path; downloads would bypass routing policy"
                    .into(),
            });
        }
        // 闭包捕获 Arc clone；`GeodataInstance::execute` 错误仅记录（与 Go
        // `errors.LogInfo` + `errors.LogError` 等价，不向上传播到 cron tick）。
        let instance = Arc::clone(&self.instance);
        let downloader = Arc::clone(&self.downloader);
        let reloader = Arc::clone(&self.reloader);
        let pool = Arc::clone(&self.load_pool);
        let callback = Box::new(move || {
            // GH #417/#722：错误在更新路径按阶段记录（download=Info，reload=Error）；
            // 生产更新走已装配的 GeodataLoadPool。
            let _ = instance.execute_with_pool(
                Arc::clone(&downloader),
                reloader.as_ref(),
                pool.as_ref(),
            );
        });
        self.instance
            .start_with_callback(self.scheduler.as_ref(), callback)
            .map_err(|e| FeatureError::StartFailed { name: "geodata", message: e.to_string() })
    }

    fn close(&self) -> xray_features::Result<()> {
        // Go `Instance.close` 取消 ctx：在途 fetch（含挂起的 connect）随之中止。
        self.downloader.cancel_in_flight();
        self.instance
            .close()
            .map_err(|e| FeatureError::CloseFailed { name: "geodata", message: e.to_string() })?;
        // GH #390/#722：instance.close 已封回调准入并 join 调度 worker；
        // 随后关闭并 join 解码/下载池，返回即无残留 worker。
        self.load_pool.shutdown_join();
        Ok(())
    }
}

fn _assert_send_sync<T: Send + Sync>() {}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use parking_lot::Mutex;
    use xray_frame::reload::{CommitToken, PreparedApply};

    use super::*;
    use crate::{
        downloader::{AssetDownloader, GeodataReloader},
        error::GeodataError,
        instance::{ScheduleHandle, Scheduler},
        swap::Stage,
    };

    /// 捕获最近注册的 cron 回调（仅保留最后一次），允许测试触发。
    pub struct CallbackCapturingScheduler {
        captured: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
        schedule_calls: AtomicUsize,
    }

    impl CallbackCapturingScheduler {
        pub fn new() -> Arc<Self> {
            Arc::new(Self { captured: Mutex::new(None), schedule_calls: AtomicUsize::new(0) })
        }
    }

    impl Scheduler for CallbackCapturingScheduler {
        fn schedule(
            &self,
            _cron: &str,
            callback: Box<dyn Fn() + Send + Sync>,
        ) -> std::result::Result<ScheduleHandle, GeodataError> {
            self.schedule_calls.fetch_add(1, Ordering::SeqCst);
            *self.captured.lock() = Some(callback);
            Ok(ScheduleHandle::new(|| {}))
        }
    }

    /// 测试用 downloader：成功但不写真实文件。
    pub struct DummyDownloader;
    impl AssetDownloader for DummyDownloader {
        fn download_to(
            &self,
            _url: &str,
            _temp: &std::path::Path,
        ) -> std::result::Result<(), GeodataError> {
            Ok(())
        }

        fn resolve_target(
            &self,
            file: &str,
        ) -> std::result::Result<std::path::PathBuf, GeodataError> {
            Ok(std::env::temp_dir().join(file))
        }
    }

    /// 计数 reloader。
    pub struct CountingReloader(pub Arc<AtomicUsize>);
    impl GeodataReloader for CountingReloader {
        fn reload(&self) -> std::result::Result<(), GeodataError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn prepare_reload(
            &self,
            _staged: &[Stage],
            _token: CommitToken,
        ) -> std::result::Result<Box<dyn PreparedApply>, GeodataError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(crate::downloader::NoopPreparedApply))
        }
    }

    /// caih2：生产装配（`GeodataFeature::new`）**不得起 OS 线程**——互喂池
    /// 改为首次 submit 才建（见 [`crate::loader::GeodataLoadPool`]）。修复前
    /// 每次装配即 spawn 2 个空转 worker 线程（无消费方）。
    #[test]
    fn feature_construction_spawns_no_pool_threads() {
        let scheduler: Arc<CallbackCapturingScheduler> = CallbackCapturingScheduler::new();
        let downloader: Arc<dyn AssetDownloader> = Arc::new(DummyDownloader);
        let reloader: Arc<dyn GeodataReloader> =
            Arc::new(CountingReloader(Arc::new(AtomicUsize::new(0))));
        let feature = GeodataFeature::new(
            GeodataConfig::default(),
            scheduler as Arc<dyn Scheduler>,
            downloader,
            reloader,
        );
        assert!(
            feature.load_pool().threads().is_none(),
            "生产装配不得起池线程（无消费方 ⇒ 零线程）"
        );
    }

    #[test]
    fn feature_name_is_geodata() {
        let scheduler: Arc<CallbackCapturingScheduler> = CallbackCapturingScheduler::new();
        let downloader: Arc<dyn AssetDownloader> = Arc::new(DummyDownloader);
        let reloader: Arc<dyn GeodataReloader> =
            Arc::new(CountingReloader(Arc::new(AtomicUsize::new(0))));
        let feature = GeodataFeature::new(
            GeodataConfig::default(),
            scheduler as Arc<dyn Scheduler>,
            downloader,
            reloader,
        );
        assert_eq!(feature.feature_name(), "geodata");
    }

    /// GH #409：会真实下载（cron + assets）却没有 Dispatcher 拨号器 → 拒启，
    /// 不静默直连。
    #[test]
    fn start_with_assets_but_no_dialer_fails_visible() {
        let scheduler: Arc<CallbackCapturingScheduler> = CallbackCapturingScheduler::new();
        let downloader: Arc<dyn AssetDownloader> =
            Arc::new(crate::downloader::RealAssetDownloader::new(std::env::temp_dir()));
        let reloader: Arc<dyn GeodataReloader> =
            Arc::new(CountingReloader(Arc::new(AtomicUsize::new(0))));
        let feature = GeodataFeature::new(
            GeodataConfig {
                cron: "* * * * *".into(),
                assets: vec![crate::config::GeodataAsset {
                    url: "https://example.com/geoip.dat".into(),
                    file: "geoip.dat".into(),
                }],
                outbound: String::new(),
            },
            scheduler as Arc<dyn Scheduler>,
            downloader,
            reloader,
        );
        let err = feature.start().expect_err("missing dialer must fail start");
        assert!(err.to_string().contains("dialer"), "unexpected error: {err}");
    }

    #[test]
    fn start_with_empty_cron_does_not_register_callback() {
        let scheduler: Arc<CallbackCapturingScheduler> = CallbackCapturingScheduler::new();
        let downloader: Arc<dyn AssetDownloader> = Arc::new(DummyDownloader);
        let reloader: Arc<dyn GeodataReloader> =
            Arc::new(CountingReloader(Arc::new(AtomicUsize::new(0))));
        let feature = GeodataFeature::new(
            GeodataConfig::default(),
            scheduler.clone() as Arc<dyn Scheduler>,
            downloader,
            reloader,
        );
        feature.start().expect("start should succeed");
        assert_eq!(
            scheduler.schedule_calls.load(Ordering::SeqCst),
            0,
            "empty cron must not schedule (matches Go `if config.Cron == \"\"`)"
        );
        assert!(
            scheduler.captured.lock().is_none(),
            "no callback should be registered for empty cron"
        );
        feature.close().expect("close should succeed");
    }

    /// bd issue Xray-core-rust-gpc 验收测试：cron 非空时，scheduler
    /// 收到的回调**不是空 closure**——它真正调用 `execute()`，进而调用
    /// `reloader.reload()`。
    #[test]
    fn start_with_cron_registers_execute_callback() {
        let scheduler: Arc<CallbackCapturingScheduler> = CallbackCapturingScheduler::new();
        let downloader: Arc<dyn AssetDownloader> = Arc::new(DummyDownloader);
        let reload_count = Arc::new(AtomicUsize::new(0));
        let reloader: Arc<dyn GeodataReloader> =
            Arc::new(CountingReloader(Arc::clone(&reload_count)));

        let feature = GeodataFeature::new(
            GeodataConfig { cron: "* * * * *".into(), ..Default::default() },
            scheduler.clone() as Arc<dyn Scheduler>,
            downloader,
            reloader,
        );
        feature.start().expect("start should succeed");

        // cron 非空 → schedule 调用 1 次
        assert_eq!(
            scheduler.schedule_calls.load(Ordering::SeqCst),
            1,
            "cron set must trigger one schedule() call"
        );

        // 闭包类型 `Box<dyn Fn() + Send + Sync>` 不能直接调用 by-value，
        // 但 Option::take 后是 owned Box<dyn Fn>——可直接调用。
        let cb = scheduler.captured.lock().take();
        assert!(cb.is_some(), "callback must be captured (was `|| {{}}` before fix)");
        cb.unwrap()();

        assert_eq!(
            reload_count.load(Ordering::SeqCst),
            1,
            "registered callback must invoke execute() which calls reloader.reload()"
        );

        feature.close().expect("close should succeed");
    }

    #[test]
    fn feature_is_send_sync() {
        _assert_send_sync::<GeodataFeature>();
    }

    /// GH #722：生产更新路径真的走 GeodataLoadPool（回调触发后池已建），
    /// 且 close 会 shutdown_join 池（之后 submit 拒绝）。
    #[test]
    #[allow(
        clippy::disallowed_methods,
        reason = "测试 unique_dir 取时保持原语义（测试断言不得改语义）"
    )]
    fn production_update_uses_load_pool_and_close_joins_it() {
        use std::io::Write as _;

        struct FileDownloader(std::path::PathBuf);
        impl AssetDownloader for FileDownloader {
            fn download_to(
                &self,
                url: &str,
                temp: &std::path::Path,
            ) -> std::result::Result<(), GeodataError> {
                let mut f = std::fs::OpenOptions::new().append(true).open(temp).unwrap();
                f.write_all(url.as_bytes()).unwrap();
                Ok(())
            }

            fn resolve_target(
                &self,
                file: &str,
            ) -> std::result::Result<std::path::PathBuf, GeodataError> {
                Ok(self.0.join(file))
            }
        }
        let dir = std::env::temp_dir().join(format!(
            "xray-geodata-feature-pool-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let scheduler: Arc<CallbackCapturingScheduler> = CallbackCapturingScheduler::new();
        let reload_count = Arc::new(AtomicUsize::new(0));
        let downloader: Arc<dyn AssetDownloader> = Arc::new(FileDownloader(dir.clone()));
        let reloader: Arc<dyn GeodataReloader> =
            Arc::new(CountingReloader(Arc::clone(&reload_count)));
        let feature = GeodataFeature::new(
            GeodataConfig {
                cron: "* * * * *".into(),
                assets: vec![
                    crate::config::GeodataAsset { url: "one".into(), file: "one.dat".into() },
                    crate::config::GeodataAsset { url: "two".into(), file: "two.dat".into() },
                ],
                outbound: String::new(),
            },
            scheduler.clone() as Arc<dyn Scheduler>,
            downloader,
            reloader,
        );
        feature.start().expect("start");
        assert!(feature.load_pool().threads().is_none(), "pool is lazy before first update");
        let cb = scheduler.captured.lock().take().expect("callback captured");
        cb();
        assert_eq!(reload_count.load(Ordering::SeqCst), 1);
        assert!(
            feature.load_pool().threads().is_some(),
            "production update path must use the configured GeodataLoadPool"
        );
        assert!(dir.join("one.dat").exists() && dir.join("two.dat").exists());
        feature.close().expect("close");
        assert!(feature.load_pool().is_closed(), "close must shut down the load pool");
        assert!(
            feature.load_pool().submit(|_| {}).is_err(),
            "closed pool must reject new submissions"
        );
        // 幂等 close
        feature.close().expect("second close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// GH #414/#722：并行更新任一资产失败时清掉全部暂存、不换文件、不 reload。
    #[test]
    #[allow(
        clippy::disallowed_methods,
        reason = "测试 unique_dir 取时保持原语义（测试断言不得改语义）"
    )]
    fn failed_production_update_preserves_old_assets_and_leaves_no_temp() {
        use std::io::Write as _;

        struct MixedDownloader(std::path::PathBuf);
        impl AssetDownloader for MixedDownloader {
            fn download_to(
                &self,
                url: &str,
                temp: &std::path::Path,
            ) -> std::result::Result<(), GeodataError> {
                if url == "fail" {
                    return Err(GeodataError::Other("boom".into()));
                }
                let mut f = std::fs::OpenOptions::new().append(true).open(temp).unwrap();
                f.write_all(url.as_bytes()).unwrap();
                Ok(())
            }

            fn resolve_target(
                &self,
                file: &str,
            ) -> std::result::Result<std::path::PathBuf, GeodataError> {
                Ok(self.0.join(file))
            }
        }
        let dir = std::env::temp_dir().join(format!(
            "xray-geodata-feature-fail-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("good.dat"), b"old").unwrap();
        let scheduler: Arc<CallbackCapturingScheduler> = CallbackCapturingScheduler::new();
        let reload_count = Arc::new(AtomicUsize::new(0));
        let downloader: Arc<dyn AssetDownloader> = Arc::new(MixedDownloader(dir.clone()));
        let reloader: Arc<dyn GeodataReloader> =
            Arc::new(CountingReloader(Arc::clone(&reload_count)));
        let feature = GeodataFeature::new(
            GeodataConfig {
                cron: "* * * * *".into(),
                assets: vec![
                    crate::config::GeodataAsset { url: "fail".into(), file: "first.dat".into() },
                    crate::config::GeodataAsset { url: "good".into(), file: "good.dat".into() },
                ],
                outbound: String::new(),
            },
            scheduler.clone() as Arc<dyn Scheduler>,
            downloader,
            reloader,
        );
        feature.start().expect("start");
        let cb = scheduler.captured.lock().take().expect("callback captured");
        cb();
        assert_eq!(reload_count.load(Ordering::SeqCst), 0, "failed update must not reload");
        assert_eq!(std::fs::read(dir.join("good.dat")).unwrap(), b"old");
        let tmp: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().is_some_and(|x| x == "tmp"))
            .collect();
        assert!(tmp.is_empty(), "staged temps must be cleaned: {tmp:?}");
        feature.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// GH #722：close 先于任何更新时不得建池（零线程）；关闭后回调再触发
    /// 也拿不到池（submit 拒绝），零下载/零 reload/零 temp 残留。
    #[test]
    #[allow(
        clippy::disallowed_methods,
        reason = "测试 unique_dir 取时保持原语义（测试断言不得改语义）"
    )]
    fn close_before_update_keeps_pool_unbuilt_and_rejects_late_callback() {
        let dir = std::env::temp_dir().join(format!(
            "xray-geodata-feature-close-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let scheduler: Arc<CallbackCapturingScheduler> = CallbackCapturingScheduler::new();
        let reload_count = Arc::new(AtomicUsize::new(0));
        let downloader: Arc<dyn AssetDownloader> = Arc::new(DummyDownloader);
        let reloader: Arc<dyn GeodataReloader> =
            Arc::new(CountingReloader(Arc::clone(&reload_count)));
        let feature = GeodataFeature::new(
            GeodataConfig {
                cron: "* * * * *".into(),
                assets: vec![crate::config::GeodataAsset {
                    url: "https://example.com/a.dat".into(),
                    file: "a.dat".into(),
                }],
                outbound: String::new(),
            },
            scheduler.clone() as Arc<dyn Scheduler>,
            downloader,
            reloader,
        );
        feature.start().expect("start");
        let cb = scheduler.captured.lock().take().expect("callback captured");
        feature.close().expect("close before first update");
        assert!(feature.load_pool().is_closed(), "close must gate the pool");
        assert!(
            feature.load_pool().threads().is_none(),
            "close with no updates must not build pool"
        );

        cb();
        assert_eq!(reload_count.load(Ordering::SeqCst), 0, "closed update must not reload");
        assert!(feature.load_pool().submit(|_| {}).is_err(), "closed pool must reject submissions");
        assert!(
            feature.load_pool().threads().is_none(),
            "rejected post-close submit must not build pool"
        );
        let leftovers: Vec<_> = std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()).collect();
        assert!(leftovers.is_empty(), "post-close update must leave no files: {leftovers:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
