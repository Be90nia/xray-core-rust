//! HealthPingSettings + HealthPingConfig + 默认值校验。
//!
//! 对应 Go `app/observatory/burst/healthping.go` 的 `HealthPingSettings` + `NewHealthPing`。

use serde::{Deserialize, Serialize};
use xray_proto::xray::core::app::observatory::burst::HealthPingConfig as ProtoHealthPingConfig;

use crate::error::ObservatoryError;

/// HealthPingConfig，对应 proto `HealthPingConfig`。
/// JSON 字段命名采用 camelCase 对齐 Go proto（`samplingCount` / `httpMethod`）。
/// 缺失字段用 `Default::default()`（空字符串 / 0）——proto 默认零值语义。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HealthPingConfig {
    pub destination: String,
    pub connectivity: String,
    /// Go json `interval` 为 `duration.Duration`：整数（纳秒）或字符串（`"1m"`/`"500ms"`）。
    #[serde(deserialize_with = "duration_nanos::deserialize")]
    pub interval: i64,
    /// Go json 键为 `sampling`（router_strategy.go:51）、proto 字段 `samplingCount`；
    /// 两者都接受。
    #[serde(alias = "sampling")]
    pub sampling_count: i32,
    /// 同 `interval`：Go `duration.Duration` 双形态。
    #[serde(deserialize_with = "duration_nanos::deserialize")]
    pub timeout: i64,
    pub http_method: String,
}

/// Go `duration.Duration` JSON 双形态反序列化：整数 = 纳秒；
/// 字符串 = Go duration（统一走 [`xray_common::go_duration::parse_duration_ns`]，
/// `time.ParseDuration` 字节级移植——GH #512：此前是本文件私有的 f64 方言
/// 解析器（trim 空白、无 µs/μs 微符号、`checked_add` 截断），与 Go 分歧且与
/// Plain observatory 不是同一个实现）。
mod duration_nanos {
    use serde::{Deserialize, Deserializer};

    pub fn deserialize<'de, D>(deserializer: D) -> Result<i64, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum V {
            Nanos(i64),
            Str(String),
        }
        match V::deserialize(deserializer)? {
            V::Nanos(n) => Ok(n),
            V::Str(s) => parse_go_duration(&s)
                .ok_or_else(|| serde::de::Error::custom(format!("invalid Go duration: {s}"))),
        }
    }

    /// `"300ms"` / `"1.5h"` / `"2h45m"` → 纳秒。非法输入返回 `None`。
    pub(super) fn parse_go_duration(s: &str) -> Option<i64> {
        xray_common::go_duration::parse_duration_ns(s)
    }
}

impl HealthPingConfig {
    pub fn from_proto(p: &ProtoHealthPingConfig) -> Self {
        Self {
            destination: p.destination.clone(),
            connectivity: p.connectivity.clone(),
            interval: p.interval,
            sampling_count: p.sampling_count,
            timeout: p.timeout,
            http_method: p.http_method.clone(),
        }
    }

    #[allow(clippy::field_reassign_with_default)] // 测试装配逐字段赋值对齐 Go 表意
    pub fn to_proto(&self) -> ProtoHealthPingConfig {
        let mut out = ProtoHealthPingConfig::default();
        out.destination = self.destination.clone();
        out.connectivity = self.connectivity.clone();
        out.interval = self.interval;
        out.sampling_count = self.sampling_count;
        out.timeout = self.timeout;
        out.http_method = self.http_method.clone();
        out
    }
}

/// HealthPingSettings：从 proto 配置归一化的运行时设置。
///
/// 时间字段以纳秒为单位（与 Go time.Duration 兼容），便于跨语言一致。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthPingSettings {
    pub destination: String,
    pub connectivity: String,
    pub interval: i64,
    pub sampling_count: i32,
    pub timeout: i64,
    pub http_method: String,
}

/// 默认 destination（Chromium connectivity check 204 endpoint）。
pub const DEFAULT_DESTINATION: &str = "https://connectivitycheck.gstatic.com/generate_204";

/// 默认 interval（1 分钟，纳秒）。
pub const DEFAULT_INTERVAL_NANOS: i64 = 60_000_000_000;

/// 最小允许 interval（10 秒，纳秒）。
pub const MIN_INTERVAL_NANOS: i64 = 10_000_000_000;

/// 默认 sampling count。
pub const DEFAULT_SAMPLING_COUNT: i32 = 10;

/// sampling_count 上界（GH #316 残余面）：环形缓冲按 `sampling_count` 预分配
/// （每条样本 = time + value = 16 B），proto `int32` 上界（2³¹−1）会让首个样本
/// 写入时尝试分配 ~34 GB——失败形态是 OOM abort 而非可见配置错误。Go 侧
/// `make([]int64, samplingCount)` 同样无护栏（且会减半分配）；Rust 按 redesign
/// 对齐条款在构造期显式拒绝 oversized 值。65536 = 每 tag 环 1 MiB，远超任何
/// 健康采样档位（默认 10）。
pub const MAX_SAMPLING_COUNT: i32 = 65_536;

/// 默认 timeout（5 秒，纳秒）。
pub const DEFAULT_TIMEOUT_NANOS: i64 = 5_000_000_000;

/// 默认 HTTP method。
pub const DEFAULT_HTTP_METHOD: &str = "HEAD";

impl Default for HealthPingSettings {
    fn default() -> Self {
        Self {
            destination: DEFAULT_DESTINATION.into(),
            connectivity: String::new(),
            interval: DEFAULT_INTERVAL_NANOS,
            sampling_count: DEFAULT_SAMPLING_COUNT,
            timeout: DEFAULT_TIMEOUT_NANOS,
            http_method: DEFAULT_HTTP_METHOD.into(),
        }
    }
}

impl HealthPingSettings {
    /// 从 proto HealthPingConfig 构造，应用默认值与最小约束。
    ///
    /// 对应 Go `NewHealthPing` 的 settings 归一化逻辑：
    /// - destination 空 → DEFAULT_DESTINATION
    /// - interval 0 → DEFAULT_INTERVAL_NANOS；< MIN → MIN
    /// - sampling_count <= 0 → DEFAULT_SAMPLING_COUNT
    /// - timeout <= 0 → DEFAULT_TIMEOUT_NANOS
    /// - http_method 空 → "HEAD"；非空 → trim
    pub fn from_config(config: Option<&HealthPingConfig>) -> Self {
        let mut s = Self::default();
        if let Some(c) = config {
            // destination
            let dest = c.destination.trim();
            if !dest.is_empty() {
                s.destination = dest.to_string();
            }
            // connectivity
            s.connectivity = c.connectivity.trim().to_string();
            // interval
            if c.interval != 0 {
                if c.interval < MIN_INTERVAL_NANOS {
                    s.interval = MIN_INTERVAL_NANOS;
                } else {
                    s.interval = c.interval;
                }
            }
            // sampling count
            if c.sampling_count > 0 {
                s.sampling_count = c.sampling_count;
            }
            // timeout
            if c.timeout > 0 {
                s.timeout = c.timeout;
            }
            // http method
            let m = c.http_method.trim();
            if !m.is_empty() {
                s.http_method = m.to_string();
            }
        }
        s
    }

    /// 调度 tick 周期 `interval × sampling_count`（纳秒），checked 乘法。
    /// 溢出 → [`ObservatoryError::InvalidConfig`]。
    pub(super) fn tick_interval_nanos(&self) -> Result<i64, ObservatoryError> {
        self.interval.checked_mul(self.sampling_count as i64).ok_or_else(|| {
            ObservatoryError::InvalidConfig(format!(
                "interval * sampling_count overflows i64: interval={}, sampling_count={}",
                self.interval, self.sampling_count
            ))
        })
    }

    /// RTT 有效期 `interval × sampling_count × 2`（纳秒），checked 乘法。
    /// 溢出 → [`ObservatoryError::InvalidConfig`]。
    pub(super) fn validity_nanos(&self) -> Result<i64, ObservatoryError> {
        self.tick_interval_nanos()?.checked_mul(2).ok_or_else(|| {
            ObservatoryError::InvalidConfig(format!(
                "interval * sampling_count * 2 overflows i64: interval={}, sampling_count={}",
                self.interval, self.sampling_count
            ))
        })
    }

    /// 校验配置自洽性。
    pub fn validate(&self) -> Result<(), ObservatoryError> {
        if self.sampling_count <= 0 {
            return Err(ObservatoryError::InvalidConfig(format!(
                "sampling_count must be > 0, got {}",
                self.sampling_count
            )));
        }
        if self.interval <= 0 {
            return Err(ObservatoryError::InvalidConfig(format!(
                "interval must be > 0, got {}",
                self.interval
            )));
        }
        if self.sampling_count > MAX_SAMPLING_COUNT {
            return Err(ObservatoryError::InvalidConfig(format!(
                "sampling_count must be <= {MAX_SAMPLING_COUNT} (ring preallocation bound), got {}",
                self.sampling_count
            )));
        }
        if self.timeout <= 0 {
            return Err(ObservatoryError::InvalidConfig(format!(
                "timeout must be > 0, got {}",
                self.timeout
            )));
        }
        // 派生周期（tick / RTT 有效期）checked 乘法 + i64 上界：溢出即拒，
        // 不让构造/调度阶段 panic（debug）或 wrap（release）。
        self.validity_nanos()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_settings_have_defaults() {
        let s = HealthPingSettings::default();
        assert_eq!(s.destination, DEFAULT_DESTINATION);
        assert_eq!(s.interval, DEFAULT_INTERVAL_NANOS);
        assert_eq!(s.sampling_count, DEFAULT_SAMPLING_COUNT);
        assert_eq!(s.timeout, DEFAULT_TIMEOUT_NANOS);
        assert_eq!(s.http_method, DEFAULT_HTTP_METHOD);
        assert!(s.connectivity.is_empty());
    }

    #[test]
    fn from_config_none_uses_defaults() {
        let s = HealthPingSettings::from_config(None);
        let d = HealthPingSettings::default();
        assert_eq!(s, d);
    }

    #[test]
    fn from_config_empty_uses_defaults() {
        let c = HealthPingConfig::default();
        let s = HealthPingSettings::from_config(Some(&c));
        let d = HealthPingSettings::default();
        assert_eq!(s, d);
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    fn from_config_overrides_destination() {
        let mut c = HealthPingConfig::default();
        c.destination = "  https://custom.test  ".into();
        let s = HealthPingSettings::from_config(Some(&c));
        assert_eq!(s.destination, "https://custom.test");
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    fn from_config_empty_destination_keeps_default() {
        let mut c = HealthPingConfig::default();
        c.destination = "   ".into();
        let s = HealthPingSettings::from_config(Some(&c));
        assert_eq!(s.destination, DEFAULT_DESTINATION);
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    fn from_config_interval_zero_uses_default() {
        let mut c = HealthPingConfig::default();
        c.interval = 0;
        let s = HealthPingSettings::from_config(Some(&c));
        assert_eq!(s.interval, DEFAULT_INTERVAL_NANOS);
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    fn from_config_interval_below_min_clamped() {
        let mut c = HealthPingConfig::default();
        c.interval = 1_000; // 1us, way below MIN
        let s = HealthPingSettings::from_config(Some(&c));
        assert_eq!(s.interval, MIN_INTERVAL_NANOS);
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    fn from_config_interval_valid_kept() {
        let mut c = HealthPingConfig::default();
        c.interval = 120_000_000_000; // 2 min
        let s = HealthPingSettings::from_config(Some(&c));
        assert_eq!(s.interval, 120_000_000_000);
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    fn from_config_sampling_zero_uses_default() {
        let mut c = HealthPingConfig::default();
        c.sampling_count = 0;
        let s = HealthPingSettings::from_config(Some(&c));
        assert_eq!(s.sampling_count, DEFAULT_SAMPLING_COUNT);
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    fn from_config_sampling_valid_kept() {
        let mut c = HealthPingConfig::default();
        c.sampling_count = 20;
        let s = HealthPingSettings::from_config(Some(&c));
        assert_eq!(s.sampling_count, 20);
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    fn from_config_timeout_zero_uses_default() {
        let mut c = HealthPingConfig::default();
        c.timeout = 0;
        let s = HealthPingSettings::from_config(Some(&c));
        assert_eq!(s.timeout, DEFAULT_TIMEOUT_NANOS);
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    fn from_config_timeout_valid_kept() {
        let mut c = HealthPingConfig::default();
        c.timeout = 10_000_000_000; // 10s
        let s = HealthPingSettings::from_config(Some(&c));
        assert_eq!(s.timeout, 10_000_000_000);
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    fn from_config_http_method_empty_uses_default() {
        let mut c = HealthPingConfig::default();
        c.http_method = "".into();
        let s = HealthPingSettings::from_config(Some(&c));
        assert_eq!(s.http_method, "HEAD");
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    fn from_config_http_method_trimmed() {
        let mut c = HealthPingConfig::default();
        c.http_method = "  GET  ".into();
        let s = HealthPingSettings::from_config(Some(&c));
        assert_eq!(s.http_method, "GET");
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    fn from_config_connectivity_trimmed() {
        let mut c = HealthPingConfig::default();
        c.connectivity = "  https://c.test  ".into();
        let s = HealthPingSettings::from_config(Some(&c));
        assert_eq!(s.connectivity, "https://c.test");
    }

    #[test]
    fn validate_passes_for_default() {
        let s = HealthPingSettings::default();
        assert!(s.validate().is_ok());
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    fn validate_fails_for_zero_sampling() {
        let mut s = HealthPingSettings::default();
        s.sampling_count = 0;
        assert!(s.validate().is_err());
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    fn validate_fails_for_negative_sampling() {
        let mut s = HealthPingSettings::default();
        s.sampling_count = -1;
        assert!(s.validate().is_err());
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    fn validate_fails_for_zero_interval() {
        let mut s = HealthPingSettings::default();
        s.interval = 0;
        assert!(s.validate().is_err());
    }

    /// GH #316 残余面：oversized sampling_count 在构造期显式拒绝（错误点名
    /// 字段与上界），不让首个样本写入时才撞 ~34 GB 的环形预分配。
    #[test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    fn validate_rejects_sampling_count_above_cap() {
        let mut s = HealthPingSettings::default();
        s.sampling_count = MAX_SAMPLING_COUNT + 1;
        let err = s.validate().unwrap_err();
        assert!(
            matches!(&err, ObservatoryError::InvalidConfig(m)
                if m.contains("sampling_count") && m.contains(&MAX_SAMPLING_COUNT.to_string())),
            "must name field and cap, got: {err}"
        );
        // 上界本身合法。
        let mut at_cap = HealthPingSettings::default();
        at_cap.sampling_count = MAX_SAMPLING_COUNT;
        assert!(at_cap.validate().is_ok(), "cap value itself must validate");
    }

    /// GH #316 残余面：构造路径（BurstObserver::new）同样拒绝 oversized
    /// sampling_count——不等到 put_sample 的环形预分配才失败。
    #[test]
    fn observer_new_rejects_oversized_sampling_count() {
        let s = HealthPingSettings {
            sampling_count: MAX_SAMPLING_COUNT + 1,
            ..HealthPingSettings::default()
        };
        assert!(matches!(
            crate::burst::BurstObserver::new(s),
            Err(ObservatoryError::InvalidConfig(m)) if m.contains("sampling_count")
        ));
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    fn validate_fails_for_interval_sampling_overflow() {
        let mut s = HealthPingSettings::default();
        s.interval = i64::MAX / 2;
        s.sampling_count = 10;
        assert!(matches!(s.validate(), Err(ObservatoryError::InvalidConfig(_))));
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    fn validate_fails_for_zero_timeout() {
        let mut s = HealthPingSettings::default();
        s.timeout = 0;
        assert!(s.validate().is_err());
    }

    #[test]
    fn config_proto_roundtrip() {
        let c = HealthPingConfig {
            destination: "d".into(),
            connectivity: "c".into(),
            interval: 60_000_000_000,
            sampling_count: 10,
            timeout: 5_000_000_000,
            http_method: "GET".into(),
        };
        let p = c.to_proto();
        assert_eq!(HealthPingConfig::from_proto(&p), c);
    }

    /// Go 键双读：`sampling`（Go json）与 `samplingCount`（proto camelCase）都接受；
    /// `interval`/`timeout` 接受 Go duration 字符串或纳秒整数。
    #[test]
    fn sampling_alias_and_duration_strings() {
        let c: HealthPingConfig = serde_json::from_value(serde_json::json!({
            "destination": "https://x/204",
            "interval": "2m",
            "sampling": 20,
            "timeout": "5s"
        }))
        .unwrap();
        assert_eq!(c.interval, 120_000_000_000);
        assert_eq!(c.sampling_count, 20);
        assert_eq!(c.timeout, 5_000_000_000);

        let camel: HealthPingConfig = serde_json::from_value(serde_json::json!({
            "samplingCount": 7, "interval": 500, "timeout": "500ms"
        }))
        .unwrap();
        assert_eq!(camel.sampling_count, 7);
        assert_eq!(camel.interval, 500);
        assert_eq!(camel.timeout, 500_000_000);

        // 归一化链路：字符串 duration → settings（经 from_config 默认值/下限钳制）
        let settings = HealthPingSettings::from_config(Some(&c));
        assert_eq!(settings.sampling_count, 20);
        assert_eq!(settings.interval, 120_000_000_000);
    }

    /// parse_go_duration：复合形式 + 非法输入。
    #[test]
    fn parse_go_duration_units_and_errors() {
        use super::duration_nanos::parse_go_duration;
        assert_eq!(parse_go_duration("1m"), Some(60_000_000_000));
        assert_eq!(parse_go_duration("500ms"), Some(500_000_000));
        assert_eq!(parse_go_duration("1h30m"), Some(5_400_000_000_000));
        assert_eq!(parse_go_duration("1.5s"), Some(1_500_000_000));
        assert_eq!(parse_go_duration("10us"), Some(10_000));
        assert_eq!(parse_go_duration(""), None);
        assert_eq!(parse_go_duration("abc"), None);
        assert_eq!(parse_go_duration("5x"), None);
    }
}
