//! #744 / bd 34nb2：conn 域有界准入 + `PluginContext::spawn_conn` 的确定性语义。
//!
//! - `conn.max_concurrency=1` 不挂死（连接泵自身占唯一许可；无监视任务抢占）；
//! - `pending` 轴触顶回 typed `PendingFull`（不折成闸关）；
//! - arm 域并发被长驻任务占满时，`spawn_conn` 仍能运行（连接不占 arm 许可）。

#![allow(clippy::disallowed_methods)]

use std::{num::NonZeroUsize, sync::Arc, time::Duration};

use skeleton::{clock::SystemClock, config::StdEnv};
use skeleton_infra::fx::AdmissionError;
use xray_frame::{
    PluginContext,
    logging::LogFacade,
    scope::{ArmScope, ConnScope, ScopeLimits},
};

fn one() -> NonZeroUsize {
    NonZeroUsize::new(1).expect("non-zero")
}

fn test_ctx(arm: Arc<ArmScope>) -> PluginContext {
    PluginContext::new(
        "bounded-conn-test",
        arm,
        Arc::new(SystemClock),
        0x4242,
        Arc::new(StdEnv),
        serde_json::json!({}),
        LogFacade::new("bounded-conn-test", vec![]),
        Arc::new(xray_frame::audit::AuditHandle::new(8)),
    )
}

/// conn.max_concurrency=1：单连接任务必须立即拿到许可并跑完（旧监视任务形态
/// 会占掉唯一许可 ⇒ 连接泵永不运行）。
#[tokio::test]
async fn conn_concurrency_one_does_not_hang() {
    let arm = ArmScope::new();
    let limits = ScopeLimits::unbounded().with_concurrency(one());
    let conn = ConnScope::child_of_with_limits(&arm, limits);
    let handle = conn.spawn(async { 7u32 }).expect("conn admits one task");
    let got = tokio::time::timeout(Duration::from_secs(2), handle.join())
        .await
        .expect("conn max_concurrency=1 must not hang")
        .expect("task joins");
    assert_eq!(got, Some(7));
    assert_eq!(conn.in_flight(), 0);
}

/// pending 轴触顶回 typed `PendingFull`；父取消级联到在途连接任务（回 `None`）。
#[tokio::test]
async fn conn_pending_full_is_typed_and_parent_cancel_cascades() {
    let arm = ArmScope::new();
    let limits = ScopeLimits::unbounded().with_concurrency(one()).with_pending(one());
    let conn = ConnScope::child_of_with_limits(&arm, limits);
    let held = conn
        .spawn(std::future::pending::<()>())
        .expect("first task takes the single concurrency permit");
    assert!(conn.spawn(std::future::pending::<()>()).is_ok(), "one waiter fits the pending axis");
    let rejected = match conn.spawn(async {}) {
        Ok(_) => panic!("third admission must exceed the pending axis"),
        Err(err) => err,
    };
    assert_eq!(
        rejected,
        AdmissionError::PendingFull,
        "capacity rejection is typed, never folded into Closed"
    );
    arm.cancel();
    let joined = tokio::time::timeout(Duration::from_secs(2), held.join())
        .await
        .expect("parent cancel cascades promptly")
        .expect("task joins");
    assert_eq!(joined, None, "cancelled conn task joins as None");
}

/// arm 域并发被长驻任务占满时，conn 域任务仍可运行（连接不占 arm 许可）。
#[tokio::test]
async fn arm_concurrency_full_does_not_starve_connections() {
    let arm = ArmScope::with_limits_labelled(
        ScopeLimits::unbounded().with_concurrency(one()),
        "arm-test",
    );
    let long_lived = arm
        .spawn(std::future::pending::<()>())
        .expect("long-lived arm task takes the only arm permit");
    assert_eq!(arm.counts().active, 1, "arm concurrency permit is fully occupied");
    let ctx = test_ctx(Arc::clone(&arm));
    let toks = ctx.token();
    let handle = ctx.spawn_conn(async { 9u32 }).expect("conn spawn bypasses arm permit");
    let got = tokio::time::timeout(Duration::from_secs(2), handle.join())
        .await
        .expect("connection must not be starved by arm limits")
        .expect("conn task joins");
    assert_eq!(got, Some(9));
    assert!(!toks.is_cancelled(), "parent arm still open");
    let _ = arm.shutdown_timeout(Duration::from_secs(1)).await;
    let _ = tokio::time::timeout(Duration::from_secs(1), long_lived.join())
        .await
        .expect("arm shutdown must abort the long-lived task");
}
