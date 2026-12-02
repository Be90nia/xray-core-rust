//! `DomainLimits::parse`（S2 纯函数化）单测：重复键 / 空项 / 空白 / 溢出 / 0 /
//! 负数 / 小数 / 未知域轴 / 缺 `=` / 无并发闸的 pending 全量覆盖。
//!
//! 运行：`cargo test -p xray-frame --test p0b_scope_limits`

#![allow(clippy::disallowed_methods)]

use xray_frame::{limits::DomainLimits, scope::ScopeLimits};

fn limits_of(raw: &str) -> Result<DomainLimits, String> {
    DomainLimits::parse(raw)
}

#[test]
fn parse_accepts_valid_multi_domain_input() {
    let limits = limits_of("arm.max_concurrency=8,conn.max_tracked=2,component.max_concurrency=4")
        .expect("合法输入必须通过");
    assert_eq!(limits.arm.concurrency.map(|v| v.get()), Some(8));
    assert_eq!(limits.arm.pending, None);
    assert_eq!(limits.conn.tracked.map(|v| v.get()), Some(2));
    assert_eq!(limits.component.concurrency.map(|v| v.get()), Some(4));
}

#[test]
fn parse_rejects_duplicate_keys() {
    // S2：重复键静默后者覆盖会让「部分生效」难察觉 ⇒ 拒起。
    let err = limits_of("arm.max_concurrency=4,arm.max_concurrency=8").expect_err("重复键必须拒");
    assert!(err.contains("重复键"), "错误点名重复键: {err}");
}

#[test]
fn parse_rejects_pending_without_concurrency_gate() {
    // S2/udf 语义：无并发闸则等待轴恒不触发 ⇒ 接受它 = 「以为限了、实际空转」。
    let err = limits_of("arm.max_pending=1").expect_err("无并发闸的 max_pending 必须拒");
    assert!(err.contains("max_pending"), "错误点名轴: {err}");
    // 同域有并发闸 ⇒ 通过。
    limits_of("arm.max_concurrency=2,arm.max_pending=1").expect("同域并发闸 + pending 必须通过");
    // 跨域各自校验：conn 有闸、arm 没闸 ⇒ arm.pending 拒。
    let err =
        limits_of("conn.max_concurrency=2,arm.max_pending=1").expect_err("跨域不互救（arm 无闸）");
    assert!(err.contains("arm"), "错误点名域: {err}");
}

#[test]
fn parse_tolerates_empty_items_and_whitespace() {
    let limits = limits_of(" arm.max_concurrency = 2 , ,conn.max_tracked=3,")
        .expect("空项 / 尾逗号 / 键值空白容忍");
    assert_eq!(limits.arm.concurrency.map(|v| v.get()), Some(2));
    assert_eq!(limits.conn.tracked.map(|v| v.get()), Some(3));
}

#[test]
fn parse_rejects_zero_negative_fraction_overflow_and_garbage() {
    for raw in [
        "arm.max_concurrency=0",
        "arm.max_concurrency=-1",
        "arm.max_concurrency=1.5",
        "arm.max_concurrency=99999999999999999999999",
        "arm.max_concurrency=oops",
        "arm.max_concurrency",
        "arm=1",
        "bogus.max_concurrency=1",
        "arm.max_tasks=1",
    ] {
        let err = limits_of(raw).expect_err("非法输入必须拒");
        assert!(!err.is_empty(), "{raw:?} ⇒ 非空错误: {err}");
    }
}

#[test]
fn parse_of_empty_string_is_unbounded() {
    // 空串（env 设成空）= 全不限（与未设同口径）。
    let limits = limits_of("").expect("空串必须通过");
    assert_eq!(limits.arm, ScopeLimits::unbounded());
    assert_eq!(limits.conn, ScopeLimits::unbounded());
    assert_eq!(limits.component, ScopeLimits::unbounded());
}
