//! GH #597 MemoryCoordinator 集成回归：身份化预留、顺序无关聚合、幂等 close、
//! 陈旧 close 不释放新代、失败回滚归还、进程连接软阈值由协调器派生。

use xray_frame::budget::{
    HANDSHAKE_TASK_EST_BYTES,
    coordinator::{
        InstanceMemoryLimits, aggregate_conn_soft_limit, aggregate_snapshot,
        reserve_instance_memory,
    },
    plan::MemoryPlan,
};

fn limits(
    conn_soft_limit: usize,
    listener_count: usize,
    handshake: usize,
    established: usize,
) -> InstanceMemoryLimits {
    InstanceMemoryLimits {
        conn_soft_limit,
        listener_count,
        handshake_limit_per_listener: handshake,
        established_limit_per_listener: established,
        committed_bytes: conn_soft_limit * 1024 + listener_count * 55 * 1024,
    }
}

#[test]
fn coordinator_reservations_are_order_independent_generation_safe_and_idempotent() {
    // Order 1: heavy A → light B.
    let mut a = reserve_instance_memory(limits(13, 4, 8, 20));
    let b = reserve_instance_memory(limits(32, 1, 64, 100));
    let order1_a = a.snapshot();
    let order1_b = b.snapshot();
    assert_eq!(order1_a.limits, limits(13, 4, 8, 20));
    assert_eq!(order1_b.limits, limits(32, 1, 64, 100));
    assert_eq!(order1_a.aggregate.reservations, 2);
    assert_eq!(order1_a.aggregate.conn_soft_limit, 45);
    assert_eq!(order1_a.aggregate.listener_count, 5);
    assert_eq!(order1_a.aggregate.handshake_budget_permits, 4 * 8 + 64);
    assert_eq!(order1_a.aggregate.handshake_budget_bytes, (4 * 8 + 64) * HANDSHAKE_TASK_EST_BYTES);
    assert_eq!(order1_a.aggregate.established_budget_permits, 4 * 20 + 100);
    assert_eq!(
        order1_a.aggregate.committed_bytes,
        order1_a.limits.committed_bytes + order1_b.limits.committed_bytes
    );
    assert_eq!(aggregate_conn_soft_limit(), Some(45));
    let plan = MemoryPlan::from_available(256 * 1024 * 1024);
    assert_eq!(
        plan.effective_max_conns(),
        45,
        "aggregate coordinator conn soft limit must govern effective_max_conns"
    );

    // close A: B limits unchanged; aggregate drops to B-only exactly once;
    // heavier/lighter order cannot allow overwrite.
    a.close();
    let b_after = b.snapshot();
    assert_eq!(b_after.limits, order1_b.limits, "B effective limits unchanged after A close");
    assert_eq!(b_after.aggregate.reservations, 1);
    assert_eq!(b_after.aggregate.conn_soft_limit, 32);
    assert_eq!(b_after.aggregate.listener_count, 1);
    assert_eq!(b_after.aggregate.handshake_budget_permits, 64);
    assert_eq!(plan.effective_max_conns(), 32, "A closing must not erase B threshold");
    a.close(); // idempotent
    assert_eq!(b.snapshot().aggregate, b_after.aggregate, "double close must not double-remove");
    drop(b);
    assert_eq!(aggregate_snapshot().reservations, 0);
    assert_eq!(aggregate_conn_soft_limit(), None);
    assert_eq!(
        plan.effective_max_conns(),
        plan.max_conns,
        "no active reservations falls back to plan derived limit"
    );

    // Order 2: light B → heavy A; all limits and aggregate identical.
    let mut b2 = reserve_instance_memory(limits(32, 1, 64, 100));
    let mut a2 = reserve_instance_memory(limits(13, 4, 8, 20));
    let order2_a = a2.snapshot();
    let order2_b = b2.snapshot();
    assert_eq!(order2_a.limits, order1_a.limits);
    assert_eq!(order2_b.limits, order1_b.limits);
    assert_eq!(order2_a.aggregate, order1_a.aggregate, "aggregate order-independent");
    assert_eq!(order2_b.aggregate, order1_b.aggregate);

    // Stale close cannot release newer generation: close old, reserve new,
    // then stale close/drop of old handle is a no-op; new remains intact.
    a2.close();
    b2.close();
    let mut old = reserve_instance_memory(limits(20, 2, 16, 16));
    let old_gen = old.generation();
    old.close();
    let mut new = reserve_instance_memory(limits(30, 3, 32, 32));
    let new_gen = new.generation();
    assert!(new_gen > old_gen);
    old.close();
    drop(old);
    assert_eq!(new.snapshot().aggregate.reservations, 1);
    assert_eq!(new.snapshot().aggregate.conn_soft_limit, 30);
    assert_eq!(new.snapshot().aggregate.handshake_budget_permits, 3 * 32);

    // Failed-start rollback: drop reservation removes it exactly once.
    let failed = reserve_instance_memory(limits(9, 1, 4, 4));
    assert_eq!(failed.snapshot().aggregate.reservations, 2);
    drop(failed);
    assert_eq!(new.snapshot().aggregate.reservations, 1);
    assert_eq!(new.snapshot().aggregate.conn_soft_limit, 30);
    new.close();
    assert_eq!(aggregate_snapshot().reservations, 0);
    assert_eq!(aggregate_conn_soft_limit(), None);
}
