//! GH #597：listener 闸上限的任务作用域覆盖与隔离。

use xray_transport::handshake_gate::{
    ConnectionGate, HandshakeGate, effective_established_limit, effective_inflight_limit,
    with_listener_limits,
};

#[allow(
    clippy::disallowed_methods,
    reason = "test harness: spawn isolated tasks to verify listener task-local limits do not leak across tasks"
)]
#[tokio::test]
async fn listener_limit_scope_overrides_gates_without_global_leak_or_cross_task_bleed() {
    let base_handshake = effective_inflight_limit();
    let base_established = effective_established_limit();

    with_listener_limits(7, 9, async {
        assert_eq!(effective_inflight_limit(), 7);
        assert_eq!(effective_established_limit(), 9);

        let handshake_gate = HandshakeGate::new(effective_inflight_limit());
        assert_eq!(handshake_gate.limit(), 7);
        let mut permits = Vec::new();
        for _ in 0..7 {
            permits.push(handshake_gate.try_admit().expect("permit within scoped limit"));
        }
        assert!(handshake_gate.try_admit().is_none(), "8th handshake must fail fast");
        drop(permits.pop());
        assert!(handshake_gate.try_admit().is_some(), "permit returns after task drop");

        let conn_gate = ConnectionGate::new(effective_established_limit());
        assert_eq!(conn_gate.limit(), 9);
        let mut conn_permits = Vec::new();
        for _ in 0..9 {
            conn_permits.push(conn_gate.try_admit().expect("permit within scoped limit"));
        }
        assert!(conn_gate.try_admit().is_none(), "10th established conn must fail fast");
        conn_permits.pop();
        assert!(conn_gate.try_admit().is_some());
    })
    .await;

    assert_eq!(effective_inflight_limit(), base_handshake, "scope must not mutate global");
    assert_eq!(effective_established_limit(), base_established, "scope must not mutate global");

    // Spawned child tasks do not inherit task-local scope (global fallback)...
    with_listener_limits(3, 4, async {
        let child =
            tokio::spawn(async { (effective_inflight_limit(), effective_established_limit()) });
        assert_eq!(
            child.await.expect("child"),
            (base_handshake, base_established),
            "task-local scope must not leak into spawned task"
        );
    })
    .await;

    // ...and concurrent listener tasks keep independent limits across yields.
    let a = tokio::spawn(with_listener_limits(3, 4, async {
        for _ in 0..8 {
            tokio::task::yield_now().await;
            assert_eq!((effective_inflight_limit(), effective_established_limit()), (3, 4));
        }
    }));
    let b = tokio::spawn(with_listener_limits(5, 6, async {
        for _ in 0..8 {
            tokio::task::yield_now().await;
            assert_eq!((effective_inflight_limit(), effective_established_limit()), (5, 6));
        }
    }));
    a.await.expect("listener A");
    b.await.expect("listener B");
}
