//! GH #417：定时更新失败按阶段记录（download=Info，reload=Error，各一条）。
#![allow(clippy::unwrap_used, reason = "集成测试夹具不在 #[test] 函数体内")]

use std::{
    fmt::Write as _,
    io::Write as _,
    sync::{Arc, Mutex},
};

use xray_app_geodata::{
    GeodataAsset, GeodataConfig, GeodataError, GeodataFeature, GeodataReloader, ScheduleHandle,
    Scheduler, downloader::AssetDownloader, swap::Stage,
};
use xray_features::Feature;
use xray_frame::reload::{CommitToken, PreparedApply, ReloadError, RetiredApply};

#[derive(Clone, Default)]
struct Collector(Arc<Mutex<Vec<(tracing::Level, String)>>>);

struct MessageVisitor(String);

impl tracing::field::Visit for MessageVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.0, "{value:?}");
        } else {
            let _ = write!(self.0, " {}={value:?}", field.name());
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.0.push_str(value);
        } else {
            let _ = write!(self.0, " {}={value}", field.name());
        }
    }
}

impl tracing::Subscriber for Collector {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut v = MessageVisitor(String::new());
        event.record(&mut v);
        self.0.lock().unwrap().push((*event.metadata().level(), v.0));
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

struct OneShotScheduler(Mutex<Option<Box<dyn Fn() + Send + Sync>>>);

impl Scheduler for OneShotScheduler {
    fn schedule(
        &self,
        _cron: &str,
        callback: Box<dyn Fn() + Send + Sync>,
    ) -> Result<ScheduleHandle, GeodataError> {
        *self.0.lock().unwrap() = Some(callback);
        Ok(ScheduleHandle::new(|| {}))
    }
}

struct FailingDownloader {
    root: std::path::PathBuf,
    fail: bool,
}

impl AssetDownloader for FailingDownloader {
    fn download_to(&self, _url: &str, temp: &std::path::Path) -> Result<(), GeodataError> {
        if self.fail {
            return Err(GeodataError::DownloadFailed {
                url: xray_app_geodata::error::redact_url(
                    "https://user:secret@example.com/geo.dat?token=abc",
                ),
                reason: "boom".into(),
            });
        }
        std::fs::OpenOptions::new().append(true).open(temp).unwrap().write_all(b"x").unwrap();
        Ok(())
    }

    fn resolve_target(&self, file: &str) -> Result<std::path::PathBuf, GeodataError> {
        Ok(self.root.join(file))
    }
}

struct NoopApply;

impl PreparedApply for NoopApply {
    fn publish(&mut self) -> Result<RetiredApply, ReloadError> {
        Ok(RetiredApply::noop())
    }

    fn abort(&mut self) {}
}

struct FailingReloader;

impl GeodataReloader for FailingReloader {
    fn reload(&self) -> Result<(), GeodataError> {
        Err(GeodataError::ReloadFailed("reload boom".into()))
    }

    fn prepare_reload(
        &self,
        _staged: &[Stage],
        _token: CommitToken,
    ) -> Result<Box<dyn PreparedApply>, GeodataError> {
        Err(GeodataError::ReloadFailed("reload boom".into()))
    }
}

struct OkReloader;

impl GeodataReloader for OkReloader {
    fn reload(&self) -> Result<(), GeodataError> {
        Ok(())
    }

    fn prepare_reload(
        &self,
        _staged: &[Stage],
        _token: CommitToken,
    ) -> Result<Box<dyn PreparedApply>, GeodataError> {
        Ok(Box::new(NoopApply))
    }
}

#[allow(clippy::disallowed_methods, reason = "测试夹具 unique_dir 取纳秒命名，保持原语义")]
fn unique_dir(label: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!(
        "xray-geodata-log-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

const CRON: &str = "* * * * *";

fn assert_one_event(events: &[(tracing::Level, String)], level: tracing::Level, needle: &str) {
    let matching: Vec<_> =
        events.iter().filter(|(l, m)| *l == level && m.contains(needle)).collect();
    assert_eq!(
        matching.len(),
        1,
        "expected exactly one {level} event containing {needle:?}, got: {events:?}"
    );
}

#[test]
fn scheduled_update_failures_are_logged_by_stage() {
    let collector = Collector::default();
    tracing::dispatcher::set_global_default(collector.clone().into())
        .map_err(|e| format!("set_global_default: {e}"))
        .unwrap();

    // 1) download failure → exactly one Info, zero Error; secret redacted.
    let dir = unique_dir("download");
    let scheduler = Arc::new(OneShotScheduler(Mutex::new(None)));
    let feature = GeodataFeature::new(
        GeodataConfig {
            cron: CRON.into(),
            assets: vec![GeodataAsset {
                url: "https://example.com/a.dat".into(),
                file: "a.dat".into(),
            }],
            outbound: String::new(),
        },
        scheduler.clone() as Arc<dyn Scheduler>,
        Arc::new(FailingDownloader { root: dir.clone(), fail: true }) as Arc<dyn AssetDownloader>,
        Arc::new(OkReloader) as Arc<dyn GeodataReloader>,
    );
    feature.start().unwrap();
    let cb = scheduler.0.lock().unwrap().take().unwrap();
    cb();
    {
        let events = collector.0.lock().unwrap();
        assert_one_event(&events, tracing::Level::INFO, "geodata update failed");
        assert!(
            !events.iter().any(|(l, m)| *l == tracing::Level::ERROR && !m.contains("enqueued")),
            "download failure must not emit Error: {:?}",
            *events
        );
        assert!(
            events
                .iter()
                .filter(|(_, m)| m.contains("geodata update failed"))
                .all(|(_, m)| !m.contains("secret") && !m.contains("abc")),
            "url credentials/query token leaked: {:?}",
            *events
        );
    }
    feature.close().unwrap();

    // 2) reload failure → exactly one Error, no duplicate.
    let dir2 = unique_dir("reload");
    collector.0.lock().unwrap().clear();
    let scheduler2 = Arc::new(OneShotScheduler(Mutex::new(None)));
    let feature2 = GeodataFeature::new(
        GeodataConfig {
            cron: CRON.into(),
            assets: vec![GeodataAsset {
                url: "https://example.com/a.dat".into(),
                file: "a.dat".into(),
            }],
            outbound: String::new(),
        },
        scheduler2.clone() as Arc<dyn Scheduler>,
        Arc::new(FailingDownloader { root: dir2.clone(), fail: false }) as Arc<dyn AssetDownloader>,
        Arc::new(FailingReloader) as Arc<dyn GeodataReloader>,
    );
    feature2.start().unwrap();
    let cb2 = scheduler2.0.lock().unwrap().take().unwrap();
    cb2();
    {
        let events = collector.0.lock().unwrap();
        assert_one_event(&events, tracing::Level::ERROR, "reload boom");
    }
    feature2.close().unwrap();

    // 3) successful update emits no Info/Error.
    let dir3 = unique_dir("ok");
    collector.0.lock().unwrap().clear();
    let scheduler3 = Arc::new(OneShotScheduler(Mutex::new(None)));
    let feature3 = GeodataFeature::new(
        GeodataConfig {
            cron: CRON.into(),
            assets: vec![GeodataAsset {
                url: "https://example.com/a.dat".into(),
                file: "a.dat".into(),
            }],
            outbound: String::new(),
        },
        scheduler3.clone() as Arc<dyn Scheduler>,
        Arc::new(FailingDownloader { root: dir3.clone(), fail: false }) as Arc<dyn AssetDownloader>,
        Arc::new(OkReloader) as Arc<dyn GeodataReloader>,
    );
    feature3.start().unwrap();
    let cb3 = scheduler3.0.lock().unwrap().take().unwrap();
    cb3();
    {
        let events = collector.0.lock().unwrap();
        assert!(
            !events.iter().any(|(l, m)| {
                matches!(*l, tracing::Level::ERROR | tracing::Level::INFO)
                    && m.contains("geodata update failed")
            }),
            "successful update must not emit update-failure logs: {:?}",
            *events
        );
    }
    feature3.close().unwrap();

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&dir2);
    let _ = std::fs::remove_dir_all(&dir3);
}
