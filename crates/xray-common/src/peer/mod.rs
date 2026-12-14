//! 对端延迟统计
//!
//! 对应 Go 版本 `common/peer` 包，提供延迟度量和加权移动平均。

use std::sync::Arc;

use parking_lot::Mutex;

/// 延迟度量 trait。
///
/// 对应 Go `peer.Latency` 接口。
pub trait Latency: Send + Sync {
    /// 返回当前延迟值（纳秒）。
    fn value(&self) -> u64;
}

/// 同时提供连接延迟与握手延迟的能力接口。
///
/// 对应 Go `peer.HasLatency`（`common/peer/latency.go`）：Go 消费方通过类型断言
/// 检测对象是否具备该能力；Rust 等价为显式实现本 trait，未实现者不能经
/// `dyn HasLatency` 使用。
///
/// ```compile_fail
/// use xray_common::peer::{HasLatency, Latency};
///
/// struct LatencyOnly;
/// impl Latency for LatencyOnly {
///     fn value(&self) -> u64 { 1 }
/// }
/// fn consume(_: &dyn HasLatency) {}
/// consume(&LatencyOnly);
/// ```
pub trait HasLatency: Send + Sync {
    /// 连接延迟统计（对应 Go `ConnectionLatency`）。
    fn connection_latency(&self) -> Arc<dyn Latency>;

    /// 握手延迟统计（对应 Go `HandshakeLatency`）。
    fn handshake_latency(&self) -> Arc<dyn Latency>;
}

/// 加权移动平均延迟。
///
/// 对应 Go `peer.AverageLatency`。
/// 更新公式：`new = (old + sample * 2) / 3`，新样本权重 2/3。
pub struct AverageLatency {
    inner: Mutex<AverageLatencyInner>,
}

struct AverageLatencyInner {
    value: u64,
}

impl AverageLatency {
    /// 创建零初始值的平均延迟。
    #[must_use]
    pub fn new() -> Self {
        Self { inner: Mutex::new(AverageLatencyInner { value: 0 }) }
    }

    /// 用初始值创建平均延迟。
    #[must_use]
    pub fn with_value(value: u64) -> Self {
        Self { inner: Mutex::new(AverageLatencyInner { value }) }
    }

    /// 用新采样值更新延迟（加权移动平均）。
    ///
    /// 公式：`(old + sample * 2) / 3`。与 Go `common/peer/latency.go` 一致
    /// 按 uint64 回绕（Go 无符号整数溢出即回绕）；Rust 缺省在 debug 下 panic，
    /// 故显式 `wrapping_*`。
    pub fn update(&self, new_value: u64) {
        let mut inner = self.inner.lock();
        inner.value = inner.value.wrapping_add(new_value.wrapping_mul(2)) / 3;
    }
}

impl Latency for AverageLatency {
    fn value(&self) -> u64 {
        self.inner.lock().value
    }
}

impl Default for AverageLatency {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct PeerLatencyFixture {
        connection: Arc<AverageLatency>,
        handshake: Arc<AverageLatency>,
    }

    impl PeerLatencyFixture {
        fn new(connection: u64, handshake: u64) -> Self {
            Self {
                connection: Arc::new(AverageLatency::with_value(connection)),
                handshake: Arc::new(AverageLatency::with_value(handshake)),
            }
        }
    }

    impl HasLatency for PeerLatencyFixture {
        fn connection_latency(&self) -> Arc<dyn Latency> {
            self.connection.clone()
        }

        fn handshake_latency(&self) -> Arc<dyn Latency> {
            self.handshake.clone()
        }
    }

    #[test]
    fn test_has_latency_through_trait_object() {
        let fixture = PeerLatencyFixture::new(12, 34);
        let has_latency: &dyn HasLatency = &fixture;
        assert_eq!(has_latency.connection_latency().value(), 12);
        assert_eq!(has_latency.handshake_latency().value(), 34);
    }

    #[test]
    fn test_has_latency_returns_shared_latency() {
        let fixture = PeerLatencyFixture::new(30, 60);
        let has_latency: &dyn HasLatency = &fixture;
        let connection = has_latency.connection_latency();
        // (30 + 60 * 2) / 3 = 50；返回的 Arc 与 fixture 共享同一 AverageLatency
        fixture.connection.update(60);
        assert_eq!(connection.value(), 50);
    }

    #[test]
    fn test_new_starts_at_zero() {
        let latency = AverageLatency::new();
        assert_eq!(latency.value(), 0);
    }

    #[test]
    fn test_with_value() {
        let latency = AverageLatency::with_value(100);
        assert_eq!(latency.value(), 100);
    }

    #[test]
    fn test_update_weighted_average() {
        let latency = AverageLatency::with_value(30);
        // (30 + 60 * 2) / 3 = 150 / 3 = 50
        latency.update(60);
        assert_eq!(latency.value(), 50);
    }

    /// GH #683：Go 的 uint64 溢出即回绕，Rust 必须显式 wrapping（否则 debug
    /// 下大样本 panic，release 回绕 = 行为随 profile 变）。
    #[test]
    fn test_update_wraps_like_go_on_overflow() {
        // (0 + u64::MAX * 2 mod 2^64) / 3 = (2^64 - 2) / 3
        let latency = AverageLatency::new();
        latency.update(u64::MAX);
        assert_eq!(latency.value(), 6148914691236517204, "Go uint64 回绕语义");

        // (u64::MAX + u64::MAX * 2 mod 2^64) / 3 = (2^64 - 3) / 3
        let latency = AverageLatency::with_value(u64::MAX);
        latency.update(u64::MAX);
        assert_eq!(latency.value(), 6148914691236517204, "Go uint64 回绕语义");
    }

    #[test]
    fn test_update_converges_to_sample() {
        let latency = AverageLatency::new();
        // 连续更新同一值，应收敛到该值
        for _ in 0..20 {
            latency.update(100);
        }
        // 加权平均会趋近 100 但不完全等于
        let v = latency.value();
        assert!(v > 90, "should converge toward 100, got {v}");
    }

    #[test]
    fn test_default_is_new() {
        let latency = AverageLatency::default();
        assert_eq!(latency.value(), 0);
    }

    #[test]
    fn test_latency_trait_object() {
        let latency: Box<dyn Latency> = Box::new(AverageLatency::with_value(42));
        assert_eq!(latency.value(), 42);
    }
}
