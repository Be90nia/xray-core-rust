//! GH #597 端到端：真实 `start_full` 两 Instance（heavy/light）在两种启动顺序下
//! 的 UDP 会话预留一致、close A 只释放 A 的预留且不改 B 的实例额度。

use xray_conf::{BuiltConfig, BuiltEntry};
use xray_core::{Instance, start_full};

fn built_with_buffer_size_kb(buffer_size: Option<u32>) -> BuiltConfig {
    let mut built = BuiltConfig::default();
    let mut level = serde_json::Map::new();
    if let Some(kb) = buffer_size {
        level.insert("bufferSize".to_string(), serde_json::json!(kb));
    }
    let data = serde_json::json!({"levels": {"0": serde_json::Value::Object(level)}});
    built.apps.push(BuiltEntry {
        kind: "policy".to_string(),
        data: serde_json::to_vec(&data).expect("policy json"),
    });
    built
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

#[tokio::test]
async fn two_instances_keep_udp_session_caps_order_independent_and_release_on_close() {
    // heavy：4096KiB/方向大的 per-conn pipe；light：512KiB 缺省。
    let heavy = built_with_buffer_size_kb(Some(4096));
    let light = built_with_buffer_size_kb(Some(512));

    // Order 1: heavy A → light B。
    let (mut a, _oa, ha) = start_full(&heavy).await.expect("start heavy A");
    let a_only = a.udp_session_admission_snapshot().expect("A must own a UDP session reservation");
    assert_eq!(a_only.instance_live, 0);
    assert_eq!(a_only.reservations, 1);
    let (mut b, _ob, hb) = start_full(&light).await.expect("start light B");
    let a_with_b = a.udp_session_admission_snapshot().expect("A snapshot");
    let b_with_a = b.udp_session_admission_snapshot().expect("B snapshot");
    assert_eq!(a_with_b.generation, a_only.generation, "B start must not replace A generation");
    assert_eq!(a_with_b.reservations, 2);
    assert_eq!(b_with_a.reservations, 2);
    assert_eq!(a_with_b.process_cap, b_with_a.process_cap, "shared process cap");
    assert_eq!(a_with_b.process_live, 0);
    assert_eq!(b_with_a.process_live, 0);
    assert!(
        a_with_b.instance_cap <= b_with_a.instance_cap,
        "heavy instance cap must not exceed light cap: heavy={} light={}",
        a_with_b.instance_cap,
        b_with_a.instance_cap
    );

    // Close A while B stays live: B's cap unchanged, A's reservation released.
    std::sync::Arc::get_mut(&mut a).expect("sole A").close().expect("close A");
    let a_closed = a.udp_session_admission_snapshot().expect("A snapshot after close");
    let b_after_close = b.udp_session_admission_snapshot().expect("B snapshot after A close");
    assert_eq!(a_closed.reservations, 1, "A close must release exactly A's reservation");
    assert_eq!(a_closed.instance_live, 0);
    assert_eq!(b_after_close.reservations, 1);
    assert_eq!(
        b_after_close.instance_cap, b_with_a.instance_cap,
        "B cap must not change on A close"
    );
    assert_eq!(b_after_close.process_live, 0);
    std::sync::Arc::get_mut(&mut b).expect("sole B").close().expect("close B");
    let b_closed = b.udp_session_admission_snapshot().expect("B snapshot after close");
    assert_eq!(b_closed.reservations, 0, "no reservations left after both instances close");
    for handle in ha.into_iter().chain(hb) {
        handle.abort();
    }

    // Order 2: light B → heavy A；caps must match order 1 exactly.
    let (b2, _ob2, hb2) = start_full(&light).await.expect("start light B first");
    let b2_only = b2.udp_session_admission_snapshot().expect("B reservation");
    let (a2, _oa2, ha2) = start_full(&heavy).await.expect("start heavy A second");
    let b2_with_a = b2.udp_session_admission_snapshot().expect("B snapshot");
    let a2_with_b = a2.udp_session_admission_snapshot().expect("A snapshot");
    assert_eq!(b2_with_a.reservations, 2);
    assert_eq!(a2_with_b.reservations, 2);
    assert_eq!(b2_only.instance_cap, b_with_a.instance_cap, "light cap order-independent");
    assert_eq!(b2_with_a.instance_cap, b_with_a.instance_cap);
    assert_eq!(a2_with_b.instance_cap, a_with_b.instance_cap, "heavy cap order-independent");
    assert_eq!(a2_with_b.process_cap, a_with_b.process_cap, "aggregate cap order-independent");
    assert_eq!(b2_with_a.process_cap, a_with_b.process_cap);
    close_instance(b2, hb2).await;
    close_instance(a2, ha2).await;
}
