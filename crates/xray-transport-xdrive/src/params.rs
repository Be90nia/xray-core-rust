//! 参数缺省/上限/按后端覆盖。对应 Go `transport/internet/xdrive/params.go`。
//!
//! [`Params::for_storage`] 只在 storage 是 [`SlotStore`](crate::storage::SlotStore)
//! 时套 Drive 槽路径缺省（concurrency 64 / flush 10ms / maxPoll 200ms），且只覆盖
//! 配置留 0 的字段——WAL 后端（local/template/s3）的 concurrency 与 flush 语义
//! 不同，套用会放大请求风暴（规划 §7 R5）。B1 仅 `local`（恒非 slot）。

use std::time::Duration;

use crate::{config::Config, storage::Storage};

const DEFAULT_SEGMENT_BYTES: usize = 512 * 1024;
const DEFAULT_FLUSH_INTERVAL: Duration = Duration::from_millis(20);
const DEFAULT_MIN_POLL_INTERVAL: Duration = Duration::from_millis(50);
const DEFAULT_MAX_POLL_INTERVAL: Duration = Duration::from_millis(500);
const DEFAULT_EAGER_WINDOW: Duration = Duration::from_millis(2000);
const DEFAULT_HOLE_TIMEOUT: Duration = Duration::from_millis(30_000);
const DEFAULT_SESSION_TTL: Duration = Duration::from_millis(5 * 60 * 1000);
const DEFAULT_CONCURRENCY: usize = 8;

pub(crate) const MAX_SEGMENT_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONCURRENCY: usize = 256;

/// WAL 读写节拍参数（Go `params` struct）。
#[derive(Debug, Clone, Copy)]
pub struct Params {
    pub segment_bytes: usize,
    pub flush_interval: Duration,
    pub min_poll_interval: Duration,
    pub max_poll_interval: Duration,
    pub eager_window: Duration,
    pub hole_timeout: Duration,
    pub session_ttl: Duration,
    pub concurrency: usize,
}

fn millis(value: u32, fallback: Duration) -> Duration {
    if value == 0 { fallback } else { Duration::from_millis(u64::from(value)) }
}

fn seconds(value: u32, fallback: Duration) -> Duration {
    if value == 0 { fallback } else { Duration::from_secs(u64::from(value)) }
}

fn capped(value: u32, fallback: usize, limit: usize) -> usize {
    if value == 0 { fallback } else { usize::try_from(value).unwrap_or(limit).min(limit) }
}

impl Params {
    /// Go `paramsFromConfig`：逐字段缺省/封顶，maxPoll 抬到 min 下限。
    #[must_use]
    pub fn from_config(c: &Config) -> Self {
        let mut p = Params {
            segment_bytes: capped(c.segment_bytes, DEFAULT_SEGMENT_BYTES, MAX_SEGMENT_BYTES),
            flush_interval: millis(c.flush_interval_ms, DEFAULT_FLUSH_INTERVAL),
            min_poll_interval: millis(c.poll_interval_ms, DEFAULT_MIN_POLL_INTERVAL),
            max_poll_interval: millis(c.max_poll_interval_ms, DEFAULT_MAX_POLL_INTERVAL),
            eager_window: millis(c.eager_window_ms, DEFAULT_EAGER_WINDOW),
            hole_timeout: millis(c.hole_timeout_ms, DEFAULT_HOLE_TIMEOUT),
            session_ttl: seconds(c.session_ttl_seconds, DEFAULT_SESSION_TTL),
            concurrency: capped(c.concurrency, DEFAULT_CONCURRENCY, MAX_CONCURRENCY),
        };
        if p.max_poll_interval < p.min_poll_interval {
            p.max_poll_interval = p.min_poll_interval;
        }
        p
    }

    /// Go `paramsForStorage`：仅 slot 后端覆盖 Drive 槽路径缺省（只动配置留 0 的
    /// 字段）。判定严格按 trait（[`Storage::as_slot_store`]）——B1 起单测钉死
    /// local 不触发覆盖。
    #[must_use]
    pub fn for_storage(c: &Config, storage: &dyn Storage) -> Self {
        if storage.as_slot_store().is_some() {
            Self::with_slot_defaults(c)
        } else {
            Self::from_config(c)
        }
    }

    /// 同 [`Params::for_storage`]，后端形态按 service 名判定
    /// （[`service_has_slots`](crate::storage::service_has_slots) 与
    /// [`Storage::as_slot_store`] 同一覆盖面）。装配期账本与 `dial`/`serve` 的
    /// 预算闸拿不到后端句柄，用本入口保证账本与运行时是**同一份归一化参数**。
    #[must_use]
    pub fn for_config(c: &Config) -> Self {
        if crate::storage::service_has_slots(&c.service) {
            Self::with_slot_defaults(c)
        } else {
            Self::from_config(c)
        }
    }

    /// 槽位后端覆盖（Go `paramsForStorage`）：只改 Drive 槽路径的 concurrency
    /// 缺省（64）与 maxPoll 缺省（200ms，且不低于 minPoll）；**不改 flush**
    /// （Go `c932fd8f`：flush 只属 WAL）。
    fn with_slot_defaults(c: &Config) -> Self {
        let mut p = Self::from_config(c);
        p.concurrency = capped(c.concurrency, 64, MAX_CONCURRENCY);
        p.max_poll_interval =
            p.min_poll_interval.max(millis(c.max_poll_interval_ms, Duration::from_millis(200)));
        p
    }

    /// 每会话 WAL 缓冲账面上限（字节），由归一化字段派生（bd 8e4fn / GH #729）。
    ///
    /// 驻留点（[`crate::wal`]）：
    /// - 写侧：累计 buf < 1 段 + 在飞上传 ≤ `concurrency` 段（上传队列的上界由
    ///   写侧背压票收口，本式按「队列同样受 `concurrency` 段封顶」记账）；
    /// - 读侧：段投递 mpsc 容量 = `concurrency` 段 + 在取/在投 1 段 （`wal_reader_poll`
    ///   逐段取段直送，不暂存整批）。
    ///
    /// 即 `(2 × concurrency + 2) × segment_bytes`。`saturating_*`：`Params` 字段
    /// 公开，手工构造的极端值不得回绕成小账（溢出饱和到 `usize::MAX`）。
    ///
    /// 槽位模式偏差（**披露，公式不改**）。本式是 WAL 口径（写侧 `1 + c` 段、
    /// 读侧 `c + 1` 段 ⇒ 合计 `2c + 2`）。槽位路径的驻留点是——
    /// - 写侧：`1 + min(环深, write_inflight = 12)` 段（在飞上传封顶 12，不按 `c` 计）；
    /// - 读侧：`min(对端环深, c)` 段取件窗口（在取未交付）+ `c` 段通道 + 1 段在投。
    ///
    /// 两者相抵 ⇒ 槽位模式实际驻留**上界** = `(1 + 12) + (c + c + 1)` 段
    /// = `(2c + 2 + 12)` 段（环深 ≥ `max(c, 12)` 时取到该上界，环深更浅则更小），
    /// 相对本式的偏差上界 = `12 / (2c + 2)`：并发 64 ⇒ ≤ +9.2%，并发 8 ⇒ ≤ +67%
    /// （上界口径，随本端配置单调变小）。
    /// 账本按 WAL 公式记（PM 裁定 keep ONE formula），偏差只披露不并入
    /// （账本文案「slot mode approximated」即此口径）。
    #[must_use]
    pub fn session_wal_buffer_bytes(&self) -> usize {
        self.segment_bytes.saturating_mul(self.concurrency.saturating_mul(2).saturating_add(2))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::LocalStorage;

    fn config(service: &str) -> Config {
        Config {
            service: service.to_string(),
            remote_folder: "/tmp/xdrive-params-test".to_string(),
            ..Config::default()
        }
    }

    #[test]
    fn defaults_match_go() {
        let p = Params::from_config(&config("local"));
        assert_eq!(p.segment_bytes, 512 * 1024);
        assert_eq!(p.flush_interval, Duration::from_millis(20));
        assert_eq!(p.min_poll_interval, Duration::from_millis(50));
        assert_eq!(p.max_poll_interval, Duration::from_millis(500));
        assert_eq!(p.eager_window, Duration::from_millis(2000));
        assert_eq!(p.hole_timeout, Duration::from_millis(30_000));
        assert_eq!(p.session_ttl, Duration::from_millis(5 * 60 * 1000));
        assert_eq!(p.concurrency, 8);
    }

    #[test]
    fn caps_and_clamp_match_go() {
        let mut c = config("local");
        c.segment_bytes = u32::MAX; // > 16 MiB → 封顶
        c.concurrency = u32::MAX; // > 256 → 封顶
        // maxPoll 留 0 → 缺省 500ms；500 > min(200) 不触发抬升（Go 同款）。
        c.poll_interval_ms = 200;
        let p = Params::from_config(&c);
        assert_eq!(p.segment_bytes, 16 * 1024 * 1024);
        assert_eq!(p.concurrency, 256);
        assert_eq!(p.min_poll_interval, Duration::from_millis(200));
        assert_eq!(p.max_poll_interval, Duration::from_millis(500));

        // min > max（poll=700 > 缺省 max=500）→ max 抬到 min。
        let mut c2 = config("local");
        c2.poll_interval_ms = 700;
        let p2 = Params::from_config(&c2);
        assert_eq!(p2.max_poll_interval, Duration::from_millis(700));
    }

    #[test]
    fn local_storage_never_gets_slot_overrides() {
        let dir = std::env::temp_dir().join(format!("xdrive-params-{}", std::process::id()));
        let storage = LocalStorage::new(&dir.join("r").to_string_lossy()).unwrap();
        let c = config("local");
        let p = Params::for_storage(&c, &storage);
        assert_eq!(p.concurrency, 8);
        assert_eq!(p.flush_interval, Duration::from_millis(20));
        assert_eq!(p.max_poll_interval, Duration::from_millis(500));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// 账本/预算闸的归一化入口与运行时 `for_storage` 同一判据：service 名单
    /// 与 `Storage::as_slot_store` 覆盖面一致（槽位缺省 64/20ms/200ms；flush 不变）。
    #[test]
    fn for_config_matches_runtime_slot_overrides() {
        let drive = config("google-drive");
        let p = Params::for_config(&drive);
        assert_eq!(p.concurrency, 64);
        assert_eq!(p.flush_interval, Duration::from_millis(20));
        assert_eq!(p.max_poll_interval, Duration::from_millis(200));
        assert!(crate::storage::service_has_slots("google-drive"));
        assert!(crate::storage::service_has_slots("Google Drive"));

        for service in ["local", "template", "s3"] {
            assert!(!crate::storage::service_has_slots(service));
            let p = Params::for_config(&config(service));
            assert_eq!(p.concurrency, 8, "{service} 不得套槽位缺省");
            assert_eq!(p.max_poll_interval, Duration::from_millis(500));
        }
    }

    /// GH #729 / bd 8e4fn：每会话账面随 `segmentBytes`/`concurrency` 走，不再是
    /// 缺省常量；极端配置封顶后仍按公式派生（变异回固定常量即红）。
    #[test]
    fn session_wal_budget_follows_normalized_params() {
        let default = Params::from_config(&config("local"));
        assert_eq!(default.session_wal_buffer_bytes(), (2 * 8 + 2) * 512 * 1024);
        assert_eq!(default.session_wal_buffer_bytes(), 9 * 1024 * 1024);

        let mixed = Params::from_config(&Config {
            segment_bytes: 1 << 20,
            concurrency: 4,
            ..config("local")
        });
        assert_eq!(mixed.session_wal_buffer_bytes(), (2 * 4 + 2) << 20);

        let max = Params::from_config(&Config {
            segment_bytes: u32::MAX,
            concurrency: u32::MAX,
            ..config("local")
        });
        assert_eq!((max.segment_bytes, max.concurrency), (16 * 1024 * 1024, 256));
        assert_eq!(max.session_wal_buffer_bytes(), (2 * 256 + 2) * 16 * 1024 * 1024);

        // 槽位后端缺省 64 并发 ⇒ 账面随归一化值放大（不是 WAL 缺省 8）。
        let slot = Params::for_config(&config("google-drive"));
        assert_eq!(slot.session_wal_buffer_bytes(), (2 * 64 + 2) * 512 * 1024);
    }

    /// 溢出饱和：`Params` 字段公开，手工构造的极端值不得回绕成小账。
    #[test]
    fn session_wal_budget_saturates_on_overflow() {
        let p = Params {
            segment_bytes: usize::MAX,
            concurrency: usize::MAX,
            ..Params::from_config(&config("local"))
        };
        assert_eq!(p.session_wal_buffer_bytes(), usize::MAX);
    }
}
