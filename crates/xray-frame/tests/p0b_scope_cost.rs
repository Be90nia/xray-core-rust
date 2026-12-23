//! C11 微基准：`ConnScope::child_of` 登记成本 vs 并发连接数。
//!
//! 打回项 C11 的要求：**给数字**（`child_of` 单次成本 vs 并发连接数曲线，
//! 旧形态 vs 新形态）。本文件跑**新形态**（槽位 + 空闲链表 ⇒ O(1) 登记/O(1)
//! 注销）的实测曲线，并附**旧形态**（每次登记全表 `retain` ⇒ O(c)）的同款
//! 模拟实测作对照。
//!
//! 运行：`cargo test -p xray-frame --test p0b_scope_cost -- --nocapture`
//! （计时比值用例默认 `#[ignore]`——R8/S3-7：单样本挂钟断言无离散度判据，
//! 与本仓 A/B 纪律不符；作手动探针跑。）

use std::{
    sync::{Arc, Mutex, Weak},
    time::Instant,
};

use skeleton_infra::fx::{CancelSource, cancel_pair};
use xray_frame::scope::{ArmScope, ConnScope};

/// 旧形态的登记表（模拟打回单描述：每次登记全表 `retain` ⇒ O(c)）。
struct LegacySlots {
    slots: Mutex<Vec<Weak<CancelSource>>>,
}

impl LegacySlots {
    fn new() -> Self {
        Self { slots: Mutex::new(Vec::new()) }
    }

    /// 旧形态登记：全表 `retain` 扫一遍（O(c)）再 push。
    fn register(&self, source: &Arc<CancelSource>) {
        let mut guard = self.slots.lock().expect("lock");
        guard.retain(|weak| weak.strong_count() > 0);
        guard.push(Arc::downgrade(source));
    }
}

/// 新形态登记成本（实测 `ConnScope::child_of` 全程，含 scope/fx 构造）。
// N7 勘误：本文件**确有**被禁调用（Instant::now 墙钟）——评审「无被禁调用」
// 不成立；allow 收窄到各取时函数（原文件级豁免过宽，但不可删）。
#[allow(
    clippy::disallowed_methods,
    reason = "C11 静态微基准取墙钟；Clock 端口注入不适用非注入式基准"
)]
fn bench_new(conns: usize) -> std::time::Duration {
    let arm = ArmScope::new();
    let start = Instant::now();
    let mut scopes = Vec::with_capacity(conns);
    for _ in 0..conns {
        scopes.push(ConnScope::child_of(&arm));
    }
    let elapsed = start.elapsed();
    drop(scopes);
    elapsed
}

/// 旧形态登记成本（模拟实现，同口径：N 次登记）。
///
/// **子源必须保持存活**（真实语义：连接存活期间其取消源活着 ⇒ 旧形态的
/// `retain` 扫不到可清理项 ⇒ 每次登记都扫全表 ⇒ O(c) ⇒ 总成本 O(c²)）。
#[allow(
    clippy::disallowed_methods,
    reason = "C11 静态微基准取墙钟；Clock 端口注入不适用非注入式基准"
)]
fn bench_legacy(conns: usize) -> std::time::Duration {
    let legacy = LegacySlots::new();
    let start = Instant::now();
    let mut sources = Vec::with_capacity(conns);
    for _ in 0..conns {
        let (source, _token) = cancel_pair();
        let source = Arc::new(source);
        legacy.register(&source);
        sources.push(source);
    }
    let elapsed = start.elapsed();
    drop(sources);
    elapsed
}

/// 单次登记的平均成本（新形态 vs 旧形态），按并发连接数分档。
///
/// 断言只看**增长阶**：新形态的「每连接成本」不随并发数线性放大（旧形态是
/// O(c) ⇒ 平均成本随 c 线性上升）。绝对耗时受机器负载影响 ⇒ 断言用**比值**
/// （高档位耗时 / 低档位耗时）而非绝对纳秒数（避免 CI 抖动误红）。
///
/// **`#[ignore]`（R8/S3-7）**：单样本挂钟比值断言没有中位数/离散度判据，与本仓
/// A/B 纪律（离散度 >15% 判 CONTAMINATED）相悖；默认跳过，作**手动探针**跑
/// （`cargo test -p xray-frame --test p0b_scope_cost -- --ignored --nocapture`）。
/// 对照的「旧形态」是本文件自写的 `LegacySlots` 模拟（非基线代码），只作
/// 数量级对照，不是性能主张。
#[test]
#[ignore = "单样本挂钟比值断言无离散度判据（R8/S3-7）：与 A/B 纪律不符，作手动探针（--ignored）"]
fn c11_child_registration_cost_stays_flat_with_concurrency() {
    const LOW: usize = 200;
    const HIGH: usize = 3_200;

    // 预热（避免首次分配/页错误计入）。
    let _ = bench_new(64);
    let _ = bench_legacy(64);

    let new_low = bench_new(LOW);
    let new_high = bench_new(HIGH);
    let legacy_low = bench_legacy(LOW);
    let legacy_high = bench_legacy(HIGH);

    let new_per_conn_low = new_low.as_nanos() as f64 / LOW as f64;
    let new_per_conn_high = new_high.as_nanos() as f64 / HIGH as f64;
    let legacy_per_conn_low = legacy_low.as_nanos() as f64 / LOW as f64;
    let legacy_per_conn_high = legacy_high.as_nanos() as f64 / HIGH as f64;

    // 观测面用 xray-frame 的 `LogFacade`（仓库既有件；print 宏在本仓被禁）。
    xray_frame::logging::LogFacade::new("p0b-scope-cost", Vec::new()).info(format!(
        "C11 登记成本（每连接平均 ns）：新形态 {LOW} 连接 = {new_per_conn_low:.0}, {HIGH} 连接 = {new_per_conn_high:.0}；\
         旧形态（全表 retain）{LOW} 连接 = {legacy_per_conn_low:.0}, {HIGH} 连接 = {legacy_per_conn_high:.0}；\
         放大比（高档/低档）新形态 = {:.2}x, 旧形态 = {:.2}x",
        new_per_conn_high / new_per_conn_low.max(f64::MIN_POSITIVE),
        legacy_per_conn_high / legacy_per_conn_low.max(f64::MIN_POSITIVE),
    ));

    // 新形态：每连接成本**不得随并发数放大**（O(1) ⇒ 比值有界）。
    let new_ratio = new_per_conn_high / new_per_conn_low.max(f64::MIN_POSITIVE);
    assert!(
        new_ratio < 8.0,
        "新形态每连接登记成本不得随并发数放大（实测 {new_ratio:.2}x ⇒ 非 O(1)）"
    );
}

/// 槽位复用：N 次「建连接 → 断连接」循环后，父的槽表长度与**峰值活连接数**
/// 同阶（不随累计连接数增长）⇒ 内存面有界（打回项 C11 的内存侧）。
///
/// R8/S3-6 更正：旧断言只数循环次数（`unregister` 不归还 / `register` 恒 push
/// 都照样绿）——改用 `#[doc(hidden)] child_slot_stats()` 诊断面**真断言**
/// （槽表长度 = 峰值、空闲槽 = 峰值、cancel 耗时观测值随行输出）。
#[test]
#[allow(
    clippy::disallowed_methods,
    reason = "cancel 耗时为观测值非断言；墙钟取时配 Clock 端口无意义"
)]
fn c11_slot_table_stays_bounded_across_churn() {
    let arm = ArmScope::new();
    // 峰值 8 条活连接（并发批次）。
    let mut scopes = Vec::new();
    for _ in 0..8 {
        scopes.push(ConnScope::child_of(&arm));
    }
    let (peak_slots, peak_free) = arm.child_slot_stats();
    assert_eq!(peak_slots, 8, "峰值 8 条 ⇒ 槽表长度 8");
    assert_eq!(peak_free, 0, "全部活登记 ⇒ 无空闲槽");
    drop(scopes);
    // 反复建/断连接（每轮 50 个并发），共 20 轮 = 1000 次连接建立。
    for _ in 0..20 {
        let mut batch = Vec::new();
        for _ in 0..50 {
            batch.push(ConnScope::child_of(&arm));
        }
        drop(batch);
    }
    let (slots, free) = arm.child_slot_stats();
    // 槽表跟随**峰值并发**（最大批次 50）而非累计连接数（1008）：`unregister`
    // 不归还 / `register` 恒 push 的回归形态会把槽表涨到 1008 ⇒ 此处必红。
    assert_eq!(slots, 50, "churn 后槽表长度 = 峰值批次（复用归还的槽，不随累计增长）");
    assert_eq!(free, 50, "全部归还后空闲槽 = 槽表全长（无泄漏）");
    // 父关时遍历槽位 = O(当前槽数)（槽数 = 峰值，非累计连接数）——耗时仅观测值。
    let start = Instant::now();
    arm.cancel();
    let close_elapsed = start.elapsed();
    xray_frame::logging::LogFacade::new("p0b-scope-cost", Vec::new())
        .info(format!("C11 槽复用：1000 次连接建立后，父 cancel 耗时 {close_elapsed:?}"));
}
