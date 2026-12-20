//! GH #597：UDP dispatch 会话的两级预算准入回归。
//!
//! 进程级协调器把每 Instance 的会话上限与进程聚合上限分开记账：单测独占进程
//! （本文件只有一个测试），验证 heavy/light 两实例启动顺序无关、两级 cap 拒绝、
//! close/restart 精确释放、stale close 不摘新代预留、会话/task 计数回基线。

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use xray_app_dispatcher::{
    DispatchHandler,
    default::PinFuture,
    udp_session::{
        MAX_UDP_SESSIONS, UDP_SESSION_RESIDENT_BYTES, UdpDispatchSession,
        UdpSessionAdmissionSnapshot, UdpSessionOwner, reserve_udp_sessions,
    },
};
use xray_common::net::{address::Address, destination::Destination, port::Port};
use xray_transport::link::Link;

#[derive(Debug)]
struct TrackedHandler {
    owner: Arc<UdpSessionOwner>,
    active: Arc<AtomicUsize>,
}

impl TrackedHandler {
    fn handler(owner: Arc<UdpSessionOwner>, active: &Arc<AtomicUsize>) -> Arc<dyn DispatchHandler> {
        Arc::new(Self { owner, active: Arc::clone(active) })
    }
}

impl DispatchHandler for TrackedHandler {
    fn tag(&self) -> &str {
        "tracked"
    }

    fn udp_session_owner(&self) -> Option<Arc<UdpSessionOwner>> {
        Some(Arc::clone(&self.owner))
    }

    fn dispatch(&self, _dest: &Destination, link: Link) -> PinFuture<()> {
        let active = Arc::clone(&self.active);
        Box::pin(async move {
            let _guard = ActiveGuard::new(active);
            use xray_buf::io::{Reader as _, Writer as _};
            let mut reader = link.reader;
            let mut writer = link.writer;
            loop {
                match reader.read_multi_buffer().await {
                    Ok(mb) if !mb.is_empty() => {
                        if writer.write_multi_buffer(mb).await.is_err() {
                            break;
                        }
                    },
                    _ => break,
                }
            }
        })
    }
}

struct ActiveGuard(Arc<AtomicUsize>);

impl ActiveGuard {
    fn new(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self(counter)
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn udp_dest() -> Destination {
    Destination::udp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(53))
}

async fn open_session(handler: Arc<dyn DispatchHandler>) -> Result<UdpDispatchSession, String> {
    let mut session = UdpDispatchSession::new(handler);
    session.send_packet(&udp_dest(), b"probe").await.map_err(|e| e.to_string())?;
    Ok(session)
}

async fn wait_active_zero(active: &Arc<AtomicUsize>) {
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while active.load(Ordering::SeqCst) != 0 {
            tokio::task::yield_now().await;
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("dispatch tasks must clean up to baseline");
    assert_eq!(active.load(Ordering::SeqCst), 0, "dispatch tasks must clean up to baseline");
}

fn assert_caps(
    snap: UdpSessionAdmissionSnapshot,
    instance_cap: usize,
    process_cap: usize,
    reservations: usize,
) {
    assert_eq!(snap.instance_cap, instance_cap, "instance cap: {snap:?}");
    assert_eq!(snap.process_cap, process_cap, "process cap: {snap:?}");
    assert_eq!(snap.reservations, reservations, "reservations: {snap:?}");
}

#[tokio::test]
async fn udp_session_caps_are_two_level_order_independent_and_release_exactly_once() {
    assert_eq!(UDP_SESSION_RESIDENT_BYTES, 8 * 1024);
    let active = Arc::new(AtomicUsize::new(0));

    // ── Order 1: heavy A then light B ──────────────────────────────────────
    // budget 10_000 / session 1_000；A base 6_000 cap 2，B base 1_000 cap 5
    // ⇒ 聚合 cap = (10_000 − 7_000) / 1_000 = 3。
    let mut a_guard = reserve_udp_sessions(2, 6_000, 10_000, 1_000, 100);
    let a_owner = a_guard.owner();
    let a_handler = TrackedHandler::handler(Arc::clone(&a_owner), &active);
    assert_caps(a_guard.snapshot(), 2, 4, 1);

    let mut b_guard = reserve_udp_sessions(5, 1_000, 10_000, 1_000, 100);
    let b_owner = b_guard.owner();
    let b_handler = TrackedHandler::handler(Arc::clone(&b_owner), &active);
    let order1 = (a_guard.snapshot(), b_guard.snapshot());
    assert_caps(order1.0, 2, 3, 2);
    assert_caps(order1.1, 5, 3, 2);

    // A 的前两条会话占满实例 cap；第 3 条被实例 cap 拒（即使进程聚合尚有 1 额）。
    let a_s1 = open_session(Arc::clone(&a_handler)).await.expect("A session 1");
    let a_s2 = open_session(Arc::clone(&a_handler)).await.expect("A session 2");
    let err = open_session(Arc::clone(&a_handler)).await.err().expect("A session 3 rejected");
    assert!(err.contains("instance cap 2"), "must reject at instance cap: {err}");
    assert_eq!(a_guard.snapshot().instance_live, 2);
    assert_eq!(a_guard.snapshot().process_live, 2);

    // B 第一条补满进程聚合 cap 3；第二条被进程聚合 cap 拒（B 实例 cap 未满）。
    let b_s1 = open_session(Arc::clone(&b_handler)).await.expect("B session 1");
    let err = open_session(Arc::clone(&b_handler)).await.err().expect("B session 2 rejected");
    assert!(err.contains("process cap 3"), "must reject at process cap: {err}");
    assert_eq!(b_guard.snapshot().instance_live, 1);
    assert_eq!(b_guard.snapshot().process_live, 3);

    // 归还一条 A 会话 ⇒ B 立刻获得一个进程聚合槽位。
    drop(a_s1);
    assert_eq!(a_guard.snapshot().process_live, 2);
    let b_s2 = open_session(Arc::clone(&b_handler)).await.expect("B session 2 after A release");
    assert_eq!(b_guard.snapshot().process_live, 3);
    let err = open_session(Arc::clone(&b_handler)).await.err().expect("process cap again");
    assert!(err.contains("process cap 3"), "{err}");

    // 全部会话归还 ⇒ 计数与 task 回基线。
    drop((a_s2, b_s1, b_s2));
    wait_active_zero(&active).await;
    assert_eq!(a_guard.snapshot().instance_live, 0);
    assert_eq!(a_guard.snapshot().process_live, 0);
    assert_eq!(b_guard.snapshot().instance_live, 0);
    assert_eq!(b_guard.snapshot().process_live, 0);

    // close A ⇒ 只释放 A 的预留；B 的实例 cap 不变、进程聚合 cap 重算到 B 单实例。
    a_guard.close();
    let b_after_a_close = b_guard.snapshot();
    assert_caps(b_after_a_close, 5, 9, 1);
    assert_caps(a_guard.snapshot(), 2, 9, 1);
    assert_eq!(a_guard.snapshot().generation, a_owner.generation());

    // B 在自己的 cap 5 内继续可建会话，第 6 条被实例 cap 拒。
    let mut b_live = Vec::new();
    for i in 0..5 {
        b_live.push(open_session(Arc::clone(&b_handler)).await.unwrap_or_else(|e| {
            panic!("B session {i} must fit its own cap: {e}");
        }));
    }
    let err = open_session(Arc::clone(&b_handler)).await.err().expect("B session 6 rejected");
    assert!(err.contains("instance cap 5"), "B remains bounded by own cap: {err}");
    drop(b_live);
    wait_active_zero(&active).await;
    b_guard.close();

    // ── Order 2: light B then heavy A ──────────────────────────────────────
    let mut b2_guard = reserve_udp_sessions(5, 1_000, 10_000, 1_000, 100);
    let mut a2_guard = reserve_udp_sessions(2, 6_000, 10_000, 1_000, 100);
    let order2 = (a2_guard.snapshot(), b2_guard.snapshot());
    assert_eq!(
        (order1.0.instance_cap, order1.0.process_cap, order1.1.instance_cap),
        (order2.0.instance_cap, order2.0.process_cap, order2.1.instance_cap),
        "instance/aggregate caps must not depend on start order (order1={order1:?}, order2={order2:?})"
    );
    assert_caps(order2.0, 2, 3, 2);
    assert_caps(order2.1, 5, 3, 2);
    b2_guard.close();
    a2_guard.close();

    // ── Overlapping reload generations: stale close cannot release new gen ─
    // budget 10_000；old base 3_000 cap 2；new base 3_000 cap 5。
    let mut old_guard = reserve_udp_sessions(2, 3_000, 10_000, 1_000, 100);
    let old_owner = old_guard.owner();
    let old_handler = TrackedHandler::handler(Arc::clone(&old_owner), &active);
    let old_session = open_session(old_handler).await.expect("old generation session");
    assert_eq!(old_owner.snapshot().instance_live, 1);

    let mut new_guard = reserve_udp_sessions(5, 3_000, 10_000, 1_000, 100);
    let new_owner = new_guard.owner();
    let new_handler = TrackedHandler::handler(Arc::clone(&new_owner), &active);
    assert_eq!(new_owner.snapshot().reservations, 2);

    // Stale old close while old session still live: new reservation untouched.
    old_guard.close();
    assert_eq!(new_owner.snapshot().reservations, 2, "old close with live session keeps its entry");
    assert_eq!(new_owner.snapshot().instance_cap, 5);

    // Last old session returns ⇒ old entry removed exactly once; new gen intact.
    drop(old_session);
    wait_active_zero(&active).await;
    let new_snap = new_guard.snapshot();
    assert_caps(new_snap, 5, 7, 1);
    assert_eq!(new_snap.process_live, 0);
    assert_eq!(old_owner.snapshot().instance_live, 0);
    assert_eq!(old_owner.snapshot().reservations, 1);

    // Stale close again after replacement exists must still be a no-op for new gen.
    // (old owner snapshot's reservations counts the new reservation only.)
    assert!(new_owner.snapshot().generation > old_owner.generation());

    // new generation still usable and capped by its own instance limit.
    let mut new_live = Vec::new();
    for i in 0..5 {
        new_live.push(open_session(Arc::clone(&new_handler)).await.unwrap_or_else(|e| {
            panic!("new session {i} must fit: {e}");
        }));
    }
    let err = open_session(Arc::clone(&new_handler)).await.err().expect("new session 6 rejected");
    assert!(err.contains("instance cap 5"), "{err}");
    drop(new_live);
    wait_active_zero(&active).await;
    new_guard.close();
    assert_eq!(new_owner.snapshot().reservations, 0);
    assert_eq!(new_owner.snapshot().process_cap, MAX_UDP_SESSIONS);

    // Dropping the Instance-side reservation handle while owner Arc still lives
    // (Dispatcher/handler chain holds it) must keep the reservation active; the
    // last owner Arc drop releases it.
    let temp_guard = reserve_udp_sessions(1, 0, 10_000, 1_000, 100);
    let temp_owner = temp_guard.owner();
    assert_eq!(temp_owner.snapshot().reservations, 1);
    drop(temp_guard);
    assert_eq!(
        temp_owner.snapshot().reservations,
        1,
        "guard drop with live owner must not release like Instance close"
    );
    drop(temp_owner);
    assert_eq!(new_owner.snapshot().reservations, 0, "last owner Arc drop releases reservation");
}
