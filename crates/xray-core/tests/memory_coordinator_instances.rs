//! GH #597：真实 `start_full` 两 Instance 的 MemoryCoordinator 身份化预留端到端回归。
//!
//! 覆盖：同一进程双 Instance 预留共存、进程聚合连接软阈值/握手预算 = Σ 各实例派生值、
//! 启动顺序无关、close A 只释放 A 且 B 的 limits 不变、全部 close 后聚合归零并回落
//! 单项计划值。

use xray_conf::Config;
use xray_core::Instance;
use xray_frame::budget::plan::MemoryPlan;

async fn built_with(port: u16, buffer_size_kb: u32) -> xray_conf::BuiltConfig {
    let cfg = Config::from_json_str(
        &serde_json::json!({
            "log": {"loglevel": "warning"},
            "policy": {"levels": {"0": {"bufferSize": buffer_size_kb}}},
            "inbounds": [{
                "tag": format!("bh-{port}"),
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "blackhole",
                "settings": {"response": {"type": "http"}},
            }],
            "outbounds": [{"protocol": "freedom", "tag": "direct"}],
        })
        .to_string(),
    )
    .expect("config json parses");
    cfg.build().expect("config builds")
}

async fn close_instance(
    mut instance: std::sync::Arc<Instance>,
    handles: Vec<tokio::task::JoinHandle<()>>,
) {
    std::sync::Arc::get_mut(&mut instance).expect("sole owner").close().expect("instance close");
    for handle in handles {
        handle.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_instances_keep_memory_coordinator_reservations_order_independent_and_release() {
    let ports = xray_common::testing::pick_free_ports(6).await;
    let heavy = built_with(ports[0], 4096).await;
    let light = built_with(ports[1], 512).await;
    let plan = MemoryPlan::cached();

    // Order 1: heavy A → light B.
    let (mut a, _oa, ha) = xray_core::start_full(&heavy).await.expect("start heavy A");
    let a_only = a.memory_reservation_snapshot().expect("A must own a memory reservation");
    assert_eq!(a_only.aggregate.reservations, 1);
    assert_eq!(a_only.limits.listener_count, 1);
    assert!(a_only.limits.conn_soft_limit >= 1);
    assert!(a_only.limits.handshake_limit_per_listener >= 1);
    assert!(a_only.limits.committed_bytes > 0);

    let (mut b, _ob, hb) = xray_core::start_full(&light).await.expect("start light B");
    let a_with_b = a.memory_reservation_snapshot().expect("A snapshot");
    let b_with_a = b.memory_reservation_snapshot().expect("B snapshot");
    assert_eq!(a_with_b.generation, a_only.generation, "B start must not replace A generation");
    assert_eq!(a_with_b.aggregate.reservations, 2);
    assert_eq!(b_with_a.aggregate.reservations, 2);
    assert_eq!(
        a_with_b.aggregate.conn_soft_limit,
        a_with_b.limits.conn_soft_limit + b_with_a.limits.conn_soft_limit,
        "process conn soft limit must be the sum of active instance reservations"
    );
    assert_eq!(
        a_with_b.aggregate.handshake_budget_permits,
        a_with_b.limits.listener_count * a_with_b.limits.handshake_limit_per_listener
            + b_with_a.limits.listener_count * b_with_a.limits.handshake_limit_per_listener
    );
    assert_eq!(
        a_with_b.aggregate.committed_bytes,
        a_with_b.limits.committed_bytes + b_with_a.limits.committed_bytes
    );
    assert_eq!(
        plan.effective_max_conns(),
        a_with_b.aggregate.conn_soft_limit,
        "execution conn soft limit must read the coordinator aggregate"
    );

    // Close A while B stays live: B limits unchanged, A reservation released.
    std::sync::Arc::get_mut(&mut a).expect("sole A").close().expect("close A");
    let a_closed = a.memory_reservation_snapshot().expect("A snapshot after close");
    let b_after = b.memory_reservation_snapshot().expect("B snapshot after A close");
    assert_eq!(a_closed.aggregate.reservations, 1, "A close releases exactly A");
    assert_eq!(b_after.aggregate.reservations, 1);
    assert_eq!(b_after.limits, b_with_a.limits, "B limits must not change on A close");
    assert_eq!(b_after.aggregate.conn_soft_limit, b_with_a.limits.conn_soft_limit);
    assert_eq!(plan.effective_max_conns(), b_with_a.limits.conn_soft_limit);
    std::sync::Arc::get_mut(&mut b).expect("sole B").close().expect("close B");
    let b_closed = b.memory_reservation_snapshot().expect("B snapshot after close");
    assert_eq!(b_closed.aggregate.reservations, 0, "no reservations after both close");
    assert_eq!(
        plan.effective_max_conns(),
        b_with_a.limits.conn_soft_limit,
        "no active reservations falls back to the last report-derived conn limit"
    );
    for handle in ha.into_iter().chain(hb) {
        handle.abort();
    }

    // Order 2: light B → heavy A; per-instance derived limits and aggregate match order 1.
    let light2 = built_with(ports[2], 512).await;
    let heavy2 = built_with(ports[3], 4096).await;
    let (b2, _ob2, hb2) = xray_core::start_full(&light2).await.expect("start light B first");
    let (a2, _oa2, ha2) = xray_core::start_full(&heavy2).await.expect("start heavy A second");
    let b2_snap = b2.memory_reservation_snapshot().expect("B2 snapshot");
    let a2_snap = a2.memory_reservation_snapshot().expect("A2 snapshot");
    assert_eq!(b2_snap.limits, b_with_a.limits, "light limits order-independent");
    assert_eq!(a2_snap.limits, a_with_b.limits, "heavy limits order-independent");
    assert_eq!(a2_snap.aggregate, a_with_b.aggregate, "aggregate order-independent");
    close_instance(b2, hb2).await;
    close_instance(a2, ha2).await;
}
