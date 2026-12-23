//! P0-B 验收（#744 三轴有界准入 + #747 Arm 取消语义 + #746 精确配置身份）。
//!
//! 覆盖契约 A1–A6（含 **component 域**——PM 拍板纳入）：
//! - **A1** 三轴各自独立触顶 ⇒ 各自 typed 错误（`PendingFull` / `TrackedFull`）；
//!   **禁**把容量拒绝映射成闸关（`Closed` 只表示准入闸已关）。
//! - **A2** 收割边界：`max_tracked` 含「已完成未收割」；观测顺序按上游口径 （① 先等 `in_flight() ==
//!   0`；② 再以 `counts().completed_unreaped == 0` 判集合已净）；**禁**拿 `try_reap()`
//!   的返回值当判据；名额释放可观测。
//! - **A3** `PluginContext::token()` 在 `ArmScope::cancel()` 与 `shutdown_timeout()` 两条路径下都变
//!   cancelled；父关级联取消子 ConnScope 令牌且不影响兄弟 Arm；重复/并发 close+shutdown 幂等。
//! - **A4** 既有无界构造器行为不变；既有测试全绿（既有测试文件不动）。
//! - **A5** P0-3 修正：`ConnScope` 配 `max_concurrency = 1` 时连接泵**仍能
//!   运行**（监视任务不占连接级并发许可），且父关闭仍能级联取消（两级取消 均可观测）。
//! - **A6** 精确配置身份：同 protocol 两 outbound 各拿自己那条段、各 build 一次；跨
//!   inbound/outbound 不串；无 tag 重复条目身份互不相同且稳定； 重复 tag 在任何 build
//!   之前失败；一条畸形条目 ⇒ 全部候选插件回滚； 既有「首个 protocol 匹配」兼容 API
//!   行为不变（**显式** opt-in）。

#![allow(clippy::disallowed_methods)]

use std::{
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use skeleton_infra::fx::AdmissionError;
use xray_frame::{
    ConfigTarget, FrameworkOptions, PluginContext, ScopeLimits,
    assembly::{CtxRecipe, Framework},
    config::build_plugins_per_entry,
    plugin::Plugin,
    scope::{ArmScope, ComponentScope, ConnScope},
};

fn limits(concurrency: usize, pending: usize, tracked: usize) -> ScopeLimits {
    ScopeLimits::unbounded()
        .with_concurrency(NonZeroUsize::new(concurrency).expect("nonzero"))
        .with_pending(NonZeroUsize::new(pending).expect("nonzero"))
        .with_tracked(NonZeroUsize::new(tracked).expect("nonzero"))
}

/// 等到 scope 在途任务归零（真实 sleep 让核 → drop 序列推进）。
async fn wait_idle(scope: &ArmScope) {
    for _ in 0..500 {
        if scope.in_flight() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    panic!("scope did not drain: in_flight={}", scope.in_flight());
}

// ── A1：三轴各自独立触顶 ⇒ 各自 typed 错误 ──────────────────────────────

/// A1a：`max_tracked` 触顶 ⇒ typed `TrackedFull`（**不是**闸关）。
#[tokio::test]
async fn a1_tracked_cap_rejects_with_typed_error() {
    let scope = ArmScope::with_limits(limits(1, 4, 1));
    // 第一条占用保留槽（不收割 ⇒ 条目留在集合里）。
    let held = scope.spawn(async {
        tokio::time::sleep(Duration::from_secs(60)).await;
    });
    assert!(held.is_ok(), "第一条必须准入");
    // 第二条：保留集合已满 ⇒ typed 拒绝。
    let rejected = scope.spawn(async {});
    assert!(
        matches!(rejected, Err(AdmissionError::TrackedFull)),
        "保留闸触顶必须 typed TrackedFull（实测 {:?}）",
        rejected.err()
    );
    assert!(
        !matches!(rejected, Err(AdmissionError::Closed)),
        "容量拒绝禁映射成闸关（Closed 只表示准入闸已关）"
    );
}

/// A1b：`max_pending` 触顶 ⇒ typed `PendingFull`（并发闸满 + 等待闸满）。
#[tokio::test]
async fn a1_pending_cap_rejects_with_typed_error() {
    let scope = ArmScope::with_limits(limits(1, 1, 8));
    // 第一条占唯一并发许可（准入即取许可，任务体不返回 ⇒ 许可不回收）。
    let holder = scope.spawn(async {
        tokio::time::sleep(Duration::from_secs(60)).await;
    });
    assert!(holder.is_ok(), "第一条必须准入（占并发槽）");
    // 第二条：并发许可取不到 ⇒ 落等待档（waiting=1，等待闸内）。
    let waiting = scope.spawn(async {});
    assert!(waiting.is_ok(), "第二条在等待闸内准入");
    // 第三条：等待闸已满 ⇒ typed 拒绝。
    let rejected = scope.spawn(async {});
    assert!(
        matches!(rejected, Err(AdmissionError::PendingFull)),
        "等待闸触顶必须 typed PendingFull（实测 {:?}）",
        rejected.err()
    );
    assert!(!matches!(rejected, Err(AdmissionError::Closed)), "容量拒绝禁映射成闸关");
}

/// A1c：三轴**各自独立**：只设 `max_concurrency` 不影响另两轴语义
/// （上游 `limits_are_independent` 同款口径）。
#[tokio::test]
async fn a1_axes_are_independent() {
    // 只设并发闸：并发槽外的任务落等待档（不拒），保留闸不限 ⇒ 不触顶。
    let scope = ArmScope::with_limits(
        ScopeLimits::unbounded().with_concurrency(NonZeroUsize::new(1).expect("nonzero")),
    );
    let holder = scope.spawn(async {
        tokio::time::sleep(Duration::from_secs(60)).await;
    });
    assert!(holder.is_ok());
    // 并发闸满 ⇒ 落等待档（等待闸不限 ⇒ 准入成功，不拒）。
    assert!(scope.spawn(async {}).is_ok(), "等待闸不限 ⇒ 并发闸满不拒发");
}

// ── A2：收割边界（上游口径观测顺序） ─────────────────────────────────────

/// A2：`max_tracked` 含「已完成未收割」条目（udf 口径：join **不**移除集合
/// 条目 ⇒ 计数可见）；**收割后名额释放可观测**；判「集合已净」用
/// `counts().completed_unreaped`，**不**用收割返回值。
///
/// **S1 新语义**：限额档持有件在准入前**预收割**（知道自己的 tracked 限额）⇒
/// 「已完成未收割占槽」不再产生 typed 误拒——名额释放由持有件自动完成（见
/// `s1_*` 用例）。本用例保留 udf 层语义锚：手动收割把条目清出集合。
#[tokio::test]
async fn a2_tracked_cap_counts_completed_unreaped_until_reaped() {
    let scope = ArmScope::with_limits(limits(1, 4, 1));
    // 第一条正常完成（join 只消费结果，**不**移除集合条目）。
    let done = scope.spawn(async { 7u8 }).expect("admitted");
    assert_eq!(done.join().await, Ok(7));
    // ① 先等在途归零（终局记账已落）。
    wait_idle(&scope).await;
    // ② 再看未收割计数：已完成未收割 ⇒ 保留槽仍被占（udf 口径）。
    assert_eq!(scope.counts().completed_unreaped, 1, "已完成未收割条目仍占保留槽");
    // 收割 ⇒ 名额释放（可观测：又能准入了）。
    // **收割返回值不是判据**（上游口径：`try_reap` 只装错误载荷，正常完成不入
    // Vec ⇒ 返回空 ≠ 集合已净）⇒ 判据是 `counts().completed_unreaped`。
    let reaped_errors = xray_frame::compat::reap_into(
        scope.fx_scope(),
        &xray_frame::logging::LogFacade::new("test", vec![]),
        "test",
    );
    assert_eq!(reaped_errors, 0, "正常完成条目不产生错误载荷（收割返回值 ≠ 集合已净判据）");
    assert_eq!(
        scope.counts().completed_unreaped,
        0,
        "收割后未收割计数归零 ⇒ 集合已净（上游口径判据）"
    );
    assert!(scope.spawn(async {}).is_ok(), "收割释放保留容量 ⇒ 可再准入（名额释放可观测）");
}

/// S1：保留闸限额档的**准入前预收割**——「已完成未收割占槽」不再产生
/// typed 误拒（持有件知道自己的 tracked 限额，占用达限 ∧ 有可收割条目 ⇒
/// 自动收割后再准入）。真实过载（无可收割条目）仍 typed 拒绝（见 A1a）。
#[tokio::test]
async fn s1_completed_unreaped_entries_do_not_cause_false_rejection() {
    let scope = ArmScope::with_limits(limits(1, 4, 1));
    let done = scope.spawn(async { 7u8 }).expect("admitted");
    assert_eq!(done.join().await, Ok(7));
    wait_idle(&scope).await;
    assert_eq!(scope.counts().completed_unreaped, 1, "前置：有一条已完成未收割");
    // 直接再 spawn（无手动收割）：预收割自动释放名额（旧行为 = TrackedFull 误拒）。
    assert!(scope.spawn(async {}).is_ok(), "S1：预收割 ⇒ 已完成未收割不误拒");
    assert_eq!(scope.counts().completed_unreaped, 0, "预收割已把滞留条目清出集合");
}

// ── A3：Arm 取消语义 ────────────────────────────────────────────────────

/// A3a：`PluginContext::token()` 在 `ArmScope::cancel()` 后变 cancelled。
#[tokio::test]
async fn a3_context_token_cancelled_after_close() {
    let arm = ArmScope::new();
    // ctx 复用同一 arm scope（构造面公开 arm_scope 句柄）。
    let ctx = PluginContext::new(
        "test",
        Arc::clone(&arm),
        std::sync::Arc::new(skeleton::clock::SystemClock),
        0,
        std::sync::Arc::new(skeleton::config::StdEnv),
        serde_json::json!({}),
        xray_frame::logging::LogFacade::new("test", vec![]),
        std::sync::Arc::new(xray_frame::audit::AuditHandle::new(
            xray_frame::audit::DEFAULT_AUDIT_RING_CAP,
        )),
    );
    let token = ctx.token();
    assert!(!token.is_cancelled(), "关前未 cancelled");
    arm.cancel();
    assert!(token.is_cancelled(), "ArmScope::cancel() 后 ctx 令牌必 cancelled");
}

/// A3b：不经显式 close，直接 `shutdown_timeout()` 同样变 cancelled。
#[tokio::test]
async fn a3_context_token_cancelled_after_shutdown_timeout() {
    let arm = ArmScope::new();
    let token = arm.token();
    assert!(!token.is_cancelled());
    let _report = arm.shutdown_timeout(Duration::from_millis(200)).await;
    assert!(token.is_cancelled(), "shutdown_timeout() 路径同样 cancelled（同一幂等转换）");
}

/// A3c：父 Arm 关闭级联取消子 ConnScope 令牌，且**不影响兄弟 Arm**。
#[tokio::test]
async fn a3_parent_close_cascades_to_child_conn_scope_only() {
    let parent = ArmScope::new();
    let sibling = ArmScope::new();
    let child = ConnScope::child_of(&parent);
    let sibling_child = ConnScope::child_of(&sibling);
    let child_token = child.token();
    let sibling_token = sibling_child.token();
    assert!(!child_token.is_cancelled() && !sibling_token.is_cancelled());
    parent.cancel();
    assert!(child_token.is_cancelled(), "父关 ⇒ 子 ConnScope 令牌 cancelled");
    assert!(!sibling_token.is_cancelled(), "父关不影响兄弟 Arm 及其子 scope");
}

/// A3d：重复/并发 cancel + shutdown 幂等（不丢取消信号、无 panic）。
///
/// **真并发**（S3-1 更正：旧形态 `#[tokio::test]` current-thread 下实为串行且
/// 不含子 scope）：N 线程 `cancel()` × M 线程 `ConnScope::child_of`（登记 ↔
/// `close_all` 的同锁竞态面）+ 1 线程排空档；断言每个子令牌终态 cancelled
/// （登记要么看到未关（随后被级联取消）、要么看到已关（自行取消）——N2）。）
#[test]
fn a3_repeated_and_concurrent_close_is_idempotent() {
    let arm = ArmScope::new();
    let token = arm.token();
    // 子令牌在 scope 内收集；scope 结束 = 全部线程 join（cancel/排空必已完成）
    // ⇒ scope 外断言子令牌终态无「登记先于取消」的假阴性。
    let child_tokens: Vec<_> = std::thread::scope(|s| {
        // cancel 线程（幂等转换）+ 排空档线程（shutdown_timeout 共用 terminate）。
        for _ in 0..3 {
            let arm = std::sync::Arc::clone(&arm);
            s.spawn(move || {
                for _ in 0..8 {
                    arm.cancel();
                }
            });
        }
        {
            let arm = std::sync::Arc::clone(&arm);
            s.spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("rt")
                    .block_on(async {
                        // 排空档与取消档共用 terminate（幂等）；报告面只承载
                        // panic/超时清单——本用例不消费。
                        let _report = arm.shutdown_timeout(Duration::from_millis(100)).await;
                    });
            });
        }
        // 登记线程与 cancel 并发（register_child ↔ close_all 同锁互斥）；
        // join 在 scope 内完成（ScopedJoinHandle 不可离开 scope）。
        (0..4)
            .map(|_| {
                let arm = std::sync::Arc::clone(&arm);
                s.spawn(move || ConnScope::child_of(&arm).token())
                    .join()
                    .expect("child thread must not panic")
            })
            .collect::<Vec<_>>()
    });
    for (i, t) in child_tokens.iter().enumerate() {
        assert!(t.is_cancelled(), "并发登记的子令牌 {i} 终态必须 cancelled");
    }
    assert!(token.is_cancelled(), "重复/并发 close + shutdown 后取消信号不丢");
}

// ── A4：既有无界构造器行为不变 ──────────────────────────────────────────

/// A4a：无界构造器（`ArmScope::new` / `ConnScope::new`）三轴不限 ⇒ 准入
/// 不因容量被拒（既有行为）。
#[tokio::test]
async fn a4_unbounded_constructors_do_not_reject_on_capacity() {
    let arm = ArmScope::new();
    let conn = ConnScope::new();
    for _ in 0..16 {
        assert!(arm.spawn(async {}).is_ok(), "无界 arm scope 不因容量拒发");
        assert!(conn.spawn(async {}).is_ok(), "无界 conn scope 不因容量拒发");
    }
}

/// A4b：闸关仍回 `Closed`（与容量拒绝**分型**）。
#[tokio::test]
async fn a4_closed_gate_reports_closed_not_capacity() {
    let arm = ArmScope::new();
    arm.cancel();
    assert!(
        matches!(arm.spawn(async {}), Err(AdmissionError::Closed)),
        "闸关 ⇒ Closed（与容量拒绝分型）"
    );
}

// ── A1/A2/A4（component 域，PM 拍板纳入） ───────────────────────────────

/// A1c（component 域）：`ComponentScope` 三轴各自独立触顶 ⇒ 各自 typed 错误。
#[tokio::test]
async fn a1_component_scope_tracked_cap_rejects_with_typed_error() {
    let scope = ComponentScope::with_limits("component-test", limits(1, 4, 1));
    let held = scope.spawn(async {
        tokio::time::sleep(Duration::from_secs(60)).await;
    });
    assert!(held.is_ok(), "第一条必须准入");
    let rejected = scope.spawn(async {});
    assert!(
        matches!(rejected, Err(AdmissionError::TrackedFull)),
        "component 域保留闸触顶必须 typed TrackedFull（实测 {:?}）",
        rejected.err()
    );
    assert!(!matches!(rejected, Err(AdmissionError::Closed)), "容量拒绝禁映射成闸关");
}

/// A1d（component 域）：`max_pending` 触顶 ⇒ typed `PendingFull`。
#[tokio::test]
async fn a1_component_scope_pending_cap_rejects_with_typed_error() {
    let scope = ComponentScope::with_limits("component-test", limits(1, 1, 8));
    assert!(
        scope
            .spawn(async {
                tokio::time::sleep(Duration::from_secs(60)).await;
            })
            .is_ok()
    );
    assert!(scope.spawn(async {}).is_ok(), "第二条在等待闸内准入");
    let rejected = scope.spawn(async {});
    assert!(
        matches!(rejected, Err(AdmissionError::PendingFull)),
        "component 域等待闸触顶必须 typed PendingFull（实测 {:?}）",
        rejected.err()
    );
}

/// A2b（component 域）：收割边界同上游口径（`counts().completed_unreaped`）；
/// **S1 新语义**：限额档准入前预收割 ⇒ 滞留条目不误拒（自动出集，名额释放可观测）。
#[tokio::test]
async fn a2_component_scope_tracked_cap_counts_completed_unreaped() {
    let scope = ComponentScope::with_limits("component-test", limits(1, 4, 1));
    let done = scope
        .spawn(async {
            let _ = 7u8;
        })
        .expect("admitted");
    assert_eq!(done.join().await, Ok(()));
    assert_eq!(scope.counts().completed_unreaped, 1, "已完成未收割条目仍占保留槽");
    // S1 新语义：下一次 spawn 准入前预收割 ⇒ 无需手动 reap，滞留条目自动出集。
    assert!(scope.spawn(async {}).is_ok(), "预收割释放保留名额 ⇒ 再准入成功（S1）");
    assert_eq!(scope.counts().completed_unreaped, 0, "预收割后未收割计数归零");
}

/// A4c（component 域）：无界构造器不因容量拒发；闸关仍回 `Closed`（分型）。
#[tokio::test]
async fn a4_component_scope_unbounded_does_not_reject_on_capacity() {
    let scope = ComponentScope::new("component-test");
    for _ in 0..16 {
        assert!(scope.spawn(async {}).is_ok(), "无界 component scope 不因容量拒发");
    }
    scope.close_gate();
    assert!(
        matches!(scope.spawn(async {}), Err(AdmissionError::Closed)),
        "闸关 ⇒ Closed（与容量拒绝分型）"
    );
}

// ── A5：P0-3 修正（连接级并发许可不被监视任务占用） ──────────────────────

/// A5：`ConnScope` 配 `max_concurrency = 1` 时**连接泵仍能运行**（监视任务
/// 不占连接级并发许可），且父关闭仍能级联取消（两级取消均可观测）。
#[tokio::test]
async fn a5_conn_scope_concurrency_one_still_runs_pump_and_cascades() {
    let parent = ArmScope::new();
    let conn = ConnScope::child_of_with_limits(&parent, limits(1, 4, 8));
    let ran = Arc::new(AtomicUsize::new(0));
    let ran_task = Arc::clone(&ran);
    // 连接泵：唯一连接级并发许可 ⇒ 必须能跑起来（旧形态被监视任务占死）。
    let handle = conn
        .spawn(async move {
            ran_task.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_secs(60)).await;
        })
        .expect("连接泵必须准入（并发许可不被监视任务占用）");
    for _ in 0..500 {
        if ran.load(Ordering::SeqCst) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(ran.load(Ordering::SeqCst), 1, "连接泵必须真跑到（不被挂死）");

    // 两级取消均可观测：父关 ⇒ conn 令牌 cancelled ⇒ 连接泵了结（join 得
    // `Ok(None)`：任务被取消而非正常完成，S3-2 补强）+ 父令牌同样 cancelled。
    let conn_token = conn.token();
    let parent_token = parent.token();
    parent.cancel();
    assert!(conn_token.is_cancelled(), "父关 ⇒ conn 令牌 cancelled");
    assert!(parent_token.is_cancelled(), "父令牌 cancelled（两级取消的父侧观测）");
    let joined = handle.join().await;
    assert_eq!(joined, Ok(None), "连接泵被取消 ⇒ join Ok(None)（与正常完成可区分）");
}

// ── A6：精确配置身份 ────────────────────────────────────────────────────

/// 记录 build 过的段值（断言两侧读到**不同**值）。
struct Recorder {
    built: std::sync::Mutex<Vec<(String, serde_json::Value)>>,
}

impl Recorder {
    fn new() -> Arc<Self> {
        Arc::new(Self { built: std::sync::Mutex::new(Vec::new()) })
    }

    fn values(&self) -> Vec<(String, serde_json::Value)> {
        self.built.lock().expect("lock").clone()
    }
}

/// 读自己那条段的测试插件（段路由断言锚）。
struct Probe {
    name: &'static str,
    recorder: Arc<Recorder>,
    fail: bool,
}

impl xray_frame::plugin::Plugin for Probe {
    fn name(&self) -> &'static str {
        self.name
    }

    fn version(&self) -> &'static str {
        "0.0.1"
    }

    fn contract(&self) -> &xray_frame::plugin::PluginContract {
        &PROBE_CONTRACT
    }

    fn lifecycle(&self) -> &'static dyn xray_frame::plugin::Lifecycle {
        &NOOP_LIFECYCLE
    }

    fn build(&self, ctx: &mut PluginContext) -> Result<(), xray_frame::error::PluginError> {
        let section = ctx.section()?.clone();
        self.recorder.built.lock().expect("lock").push((self.name.to_owned(), section));
        if self.fail {
            return Err(xray_frame::error::PluginError::Other(
                "probe build failed (deliberate)".into(),
            ));
        }
        Ok(())
    }
}

struct NoopLifecycle;

static PROBE_CONTRACT: xray_frame::plugin::PluginContract =
    xray_frame::plugin::PluginContract { clauses: &[], extra: &[], not_applicable: &[] };

impl xray_frame::plugin::Lifecycle for NoopLifecycle {
    fn init(&self, _ctx: &PluginContext) -> Result<(), xray_frame::error::PluginError> {
        Ok(())
    }

    fn start(&self, _ctx: &PluginContext) -> Result<(), xray_frame::error::PluginError> {
        Ok(())
    }

    fn stop(&self) -> Result<(), xray_frame::error::PluginError> {
        Ok(())
    }
}

static NOOP_LIFECYCLE: NoopLifecycle = NoopLifecycle;

/// 配方（与装配根同源；测试用独立 scope —— 段由条目逐条绑定）。
fn recipe(root: &serde_json::Value) -> CtxRecipe {
    CtxRecipe::new(
        ArmScope::new(),
        0,
        root.clone(),
        std::sync::Arc::new(xray_frame::audit::AuditHandle::new(
            xray_frame::audit::DEFAULT_AUDIT_RING_CAP,
        )),
        None,
    )
}

/// A6a：同 protocol 两个 outbound、不同 tag/不同配置值 ⇒ 两个 ctx 各拿到
/// **自己那条**段、各 build 一次（两侧读到不同值）。
#[test]
fn a6_same_protocol_two_outbounds_each_get_own_section() {
    let recorder = Recorder::new();
    let root = serde_json::json!({
        "outbounds": [
            {"protocol": "probe", "tag": "a", "settings": {"port": 1}},
            {"protocol": "probe", "tag": "b", "settings": {"port": 2}},
        ],
    });
    let rec = Arc::clone(&recorder);
    // N5：同 protocol 多条目须给**不同实例**（同一实例二次 build = 契约违例，
    // `Arc::ptr_eq` 拦截）⇒ resolve 每次调用新造一份。
    let built = build_plugins_per_entry(&recipe(&root), move |_target: &ConfigTarget| {
        Some(Arc::new(Probe { name: "probe", recorder: Arc::clone(&rec), fail: false })
            as Arc<dyn Plugin>)
    })
    .expect("装配成功");
    assert_eq!(built.len(), 2, "两条目各自 build 一次");
    let values = recorder.values();
    assert_eq!(values.len(), 2, "两次 build 各读自己那条段");
    let ports: Vec<i64> =
        values.iter().map(|(_, v)| v["settings"]["port"].as_i64().expect("port")).collect();
    assert_ne!(ports[0], ports[1], "两侧读到不同值（各拿自己那条段）：{ports:?}");
    assert_eq!(ports[0], 1);
    assert_eq!(ports[1], 2);
}

/// A6b：同 protocol 跨 `inbound[]` / `outbound[]` **不串**（namespace 分离）。
#[test]
fn a6_same_protocol_across_layouts_does_not_cross_talk() {
    let recorder = Recorder::new();
    let root = serde_json::json!({
        "outbounds": [{"protocol": "probe", "tag": "out", "settings": {"port": 1}}],
        "inbounds": [{"protocol": "probe", "tag": "in", "settings": {"port": 2}}],
    });
    let rec = Arc::clone(&recorder);
    let built = build_plugins_per_entry(&recipe(&root), move |_target: &ConfigTarget| {
        Some(Arc::new(Probe { name: "probe", recorder: Arc::clone(&rec), fail: false })
            as Arc<dyn Plugin>)
    })
    .expect("装配成功");
    assert_eq!(built.len(), 2, "两个命名空间各一条");
    assert_ne!(built[0].target.layout, built[1].target.layout, "布局必须不同");
    let values = recorder.values();
    let ports: Vec<i64> =
        values.iter().map(|(_, v)| v["settings"]["port"].as_i64().expect("port")).collect();
    assert_ne!(ports[0], ports[1], "跨布局不串段：{ports:?}");
}

/// A6c：无 tag 的同 protocol 重复条目身份**互不相同**且**稳定**（两次装配
/// 同一份配置 ⇒ 身份相同）。
#[test]
fn a6_untagged_duplicates_have_distinct_but_stable_identity() {
    let root = serde_json::json!({
        "outbounds": [
            {"protocol": "probe", "settings": {"port": 1}},
            {"protocol": "probe", "settings": {"port": 2}},
        ],
    });
    let entries = xray_frame::config::config_entries(&root).expect("枚举成功");
    assert_eq!(entries.len(), 2);
    assert_ne!(
        entries[0].target, entries[1].target,
        "无 tag 重复条目身份必须互不相同（结构体全字段比较）"
    );
    // 稳定：同一份配置再次装配 ⇒ 身份相同。
    let again = xray_frame::config::config_entries(&root).expect("枚举成功");
    assert_eq!(entries[0].target, again[0].target);
    assert_eq!(entries[1].target, again[1].target);
}

/// A6d：重复 tag 在**任何插件 build 之前**失败（零 build）。
#[test]
fn a6_duplicate_tag_fails_before_any_build() {
    let recorder = Recorder::new();
    let root = serde_json::json!({
        "outbounds": [
            {"protocol": "probe", "tag": "dup", "settings": {"port": 1}},
            {"protocol": "probe", "tag": "dup", "settings": {"port": 2}},
        ],
    });
    let rec = Arc::clone(&recorder);
    let result = build_plugins_per_entry(&recipe(&root), move |_target: &ConfigTarget| {
        Some(Arc::new(Probe { name: "probe", recorder: Arc::clone(&rec), fail: false })
            as Arc<dyn Plugin>)
    });
    assert!(result.is_err(), "重复 tag 必须失败");
    assert!(recorder.values().is_empty(), "重复 tag ⇒ 任何插件 build 之前失败（零 build）");
}

/// A6e：一条畸形条目 ⇒ **全部候选插件回滚**（已 build 的候选插件不进结果）。
#[test]
fn a6_malformed_entry_rolls_back_all_candidates() {
    // 第二条目的 build 失败（畸形）⇒ 整链 Err，且第一条已 build 的候选插件
    // **不进返回值**（回滚 ⇒ 不半发布）。
    let root = serde_json::json!({
        "outbounds": [
            {"protocol": "probe", "settings": {"port": 1}},
            {"protocol": "probe", "settings": {"port": 2}},
        ],
    });
    let recorder = Recorder::new();
    let rec = Arc::clone(&recorder);
    let built_count = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&built_count);
    let result = build_plugins_per_entry(&recipe(&root), move |_target: &ConfigTarget| {
        let n = counter.fetch_add(1, Ordering::SeqCst);
        Some(Arc::new(Probe {
            name: "probe",
            recorder: Arc::clone(&rec),
            // 第二条 build 失败（畸形条目）。
            fail: n == 1,
        }) as Arc<dyn Plugin>)
    });
    assert!(result.is_err(), "畸形条目必须失败（fail-visible）");
    // R8（S3-3 更正）：三条断言各管一面——① 第一条**确已 build**（计数=2）；
    // ② 失败发生在第二条（错误带归属插件名）；③ 候选**全部丢弃**（Err ⇒
    // `Vec` 不外泄 ⇒ 不半发布）。
    let err = match &result {
        Ok(_) => panic!("畸形条目必须失败"),
        Err(err) => err,
    };
    assert!(err.to_string().contains("probe"), "错误带归属插件名");
    assert_eq!(built_count.load(Ordering::SeqCst), 2, "两条目都走到 build（第二条失败）");
    // 对照组：两条目都正常 ⇒ 装配成功（两条目各自 build 一次）。
    let recorder2 = Recorder::new();
    let rec2 = Arc::clone(&recorder2);
    let result2 = build_plugins_per_entry(&recipe(&root), move |_target: &ConfigTarget| {
        Some(Arc::new(Probe { name: "probe", recorder: Arc::clone(&rec2), fail: false })
            as Arc<dyn Plugin>)
    });
    assert!(result2.is_ok(), "对照组：两条目都正常 ⇒ 装配成功");
    assert_eq!(recorder2.values().len(), 2, "对照组：两条目各 build 一次");
}

/// A6f：既有「首个 protocol 匹配」兼容 API 行为不变（**显式** opt-in，非生产
/// 默认）；未绑定 ctx 的 `section()` 必须 `Err`（fail-visible，R8 补用例）。
#[test]
fn a6_legacy_first_match_api_unchanged() {
    let root = serde_json::json!({
        "outbounds": [
            {"protocol": "probe", "tag": "a", "settings": {"port": 1}},
            {"protocol": "probe", "tag": "b", "settings": {"port": 2}},
        ],
    });
    // 兼容面（显式 opt-in）：首个 protocol 匹配（R8/S3-4：改测
    // `PluginContext::section_first_match` 本尊——旧用例测的是 `PluginConfig::section`）。
    let ctx = recipe(&root).ctx("probe");
    let section = ctx.section_first_match().expect("段存在");
    assert_eq!(section["settings"]["port"].as_i64(), Some(1), "兼容面 = 首个匹配");
    // 未绑定 ctx 的 `section()` 必须 `Err`（fail-visible，禁静默回落兼容面）。
    assert!(ctx.section().is_err(), "未绑定 ctx 的 section() 必须 Err");
}

/// A6g（R5 台账 ⑤ 行为级）：同布局重复 tag ⇒ 框架路
/// `FrameworkBuilder::build()` **整配置拒起**（零 build；与 Go `existing tag
/// found` 对齐）；**跨布局同 tag 必须放行**（两命名空间）。
#[test]
fn a6_duplicate_tag_rejects_assembly_and_cross_layout_tag_passes() {
    // ① 同布局（outbounds 内）重复 tag ⇒ build 整链 Err（零 build：校验先于
    // 任何插件 build ⇒ recorder 空）。
    let recorder = Recorder::new();
    let dup = serde_json::json!({
        "outbounds": [
            {"protocol": "probe", "tag": "dup", "settings": {"port": 1}},
            {"protocol": "probe", "tag": "dup", "settings": {"port": 2}},
        ],
    });
    let rec = Arc::clone(&recorder);
    let err = Framework::builder(FrameworkOptions {
        registry_cap: 8,
        id_fingerprint: None,
        shutdown_timeout: None,
    })
    .expect("builder")
    .register(Arc::new(Probe { name: "probe", recorder: Arc::clone(&rec), fail: false })
        as Arc<dyn Plugin>)
    .expect("register")
    .with_config(dup)
    .build()
    .expect_err("同布局重复 tag ⇒ 整配置拒起");
    assert!(err.to_string().contains("duplicate tag"), "错误点名重复 tag: {err}");
    assert!(recorder.values().is_empty(), "零 build（校验先于任何插件 build）");

    // ② inbounds 内重复 tag 同样拒（两布局各查各的）。
    let dup_in = serde_json::json!({
        "inbounds": [
            {"protocol": "probe", "tag": "same", "settings": {"port": 1}},
            {"protocol": "probe", "tag": "same", "settings": {"port": 2}},
        ],
    });
    let err = Framework::builder(FrameworkOptions {
        registry_cap: 8,
        id_fingerprint: None,
        shutdown_timeout: None,
    })
    .expect("builder")
    .register(Arc::new(Probe { name: "probe", recorder: Recorder::new(), fail: false })
        as Arc<dyn Plugin>)
    .expect("register")
    .with_config(dup_in)
    .build()
    .expect_err("inbounds 内重复 tag ⇒ 整配置拒起");
    assert!(err.to_string().contains("inbounds[]"), "错误点名布局: {err}");

    // ③ 跨布局同 tag（inbound 与 outbound 同名）必须**放行**（两命名空间；
    // R5：改错成跨布局查重此用例必红）。
    let cross = serde_json::json!({
        "outbounds": [{"protocol": "probe", "tag": "same", "settings": {"port": 1}}],
        "inbounds": [{"protocol": "probe", "tag": "same", "settings": {"port": 2}}],
    });
    let recorder = Recorder::new();
    let rec = Arc::clone(&recorder);
    let built = Framework::builder(FrameworkOptions {
        registry_cap: 8,
        id_fingerprint: None,
        shutdown_timeout: None,
    })
    .expect("builder")
    .register(Arc::new(Probe { name: "probe", recorder: Arc::clone(&rec), fail: false })
        as Arc<dyn Plugin>)
    .expect("register")
    .with_config(cross)
    .build()
    .expect("跨布局同 tag 必须放行");
    assert!(!built.is_running(), "build 只装配不启动（观察锚）");
    assert_eq!(recorder.values().len(), 1, "注册表按插件名唯一 ⇒ build 首个同 protocol 条目");
}

// （C11 槽表复用 churn 用例在 `p0b_scope_cost.rs`——`#[doc(hidden)]
// child_slot_stats()` 诊断面的真断言归宿在该文件（评审 S3-6 点名处）。）
