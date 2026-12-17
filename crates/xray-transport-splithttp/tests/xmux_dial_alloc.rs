//! pooled dial 选路段零堆分配 + 同机微基准（GH #207 / bd ti1ny）。
//!
//! 集成测试二进制独占一个全局分配器，不影响 crate 内单测；计数**按线程归属**
//! （bd orbq6 同款治法）：分配事件记到发起线程头上，libtest 并行下其它线程的
//! 分配不落进本线程计数窗。
//!
//! # RED→GREEN 与 A/B 口径（CLAUDE.md §5）
//!
//! - 分配面：[`pooled_dial_selection_does_not_allocate`] 直接断言 0 alloc/dial。
//!   改动前（collect-to-Vec + 全候选 Arc clone）每次取用 ≥1 次堆分配 ⇒ RED； 改动后（单遍计数 +
//!   随机命中第 k 个合格者，只对胜者 clone 一次 Arc）= 0 ⇒ GREEN。
//! - 耗时面：[`dial_selection_latency`] 在改动前/后**同一工作树**分别跑 （`cargo test -j2 -p
//!   xray-transport-splithttp --test xmux_dial_alloc -- dial_selection_latency -- --nocapture
//!   --test-threads=1`），同机同拓扑对比 ns/dial（池 1/8/32 三档）。性能值只打印不断言（微基准仅供
//!   A/B 取数）。

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    hint::black_box,
    sync::Arc,
    time::Instant,
};

use xray_transport_splithttp::{
    RangeConfig, XmuxConfig,
    mux::{CapacityProvider, XmuxConn, XmuxManager},
};

struct Counting;

// 本线程的分配事件计数（const 初始化：分配器内读取无惰性分配、无析构注册）。
thread_local! {
    static EVENTS: Cell<usize> = const { Cell::new(0) };
}

// SAFETY: 全部方法逐字转发 System 分配器，分配契约不变。
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // try_with: TLS 析构期 `with` 会 panic（分配器内 panic=abort），
        // 取不到就跳过本次记账（本线程此时已不可测）。
        let _ = EVENTS.try_with(|c| c.set(c.get() + 1));
        // SAFETY: 调用方满足 Alloc 契约，System 保证返回值语义
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: ptr 由本分配器 alloc 产出，layout 与之一致
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

/// 本线程累计分配事件数。
fn events() -> usize {
    EVENTS.with(Cell::get)
}

/// 最简 [`XmuxConn`] 实现（永不 closed、无回调面）。
struct NoopConn;

impl XmuxConn for NoopConn {
    fn is_closed(&self) -> bool {
        false
    }
}

/// `maxConcurrency=1`（缺省预设同构）+ 池内恰好 `pool_size` 条**合格**（占用 0 < M=1）
/// client 的 manager。
///
/// 构造：M=1 下每次取用即占满 ⇒ 每次新建一条（池 cap = `pool_size`）；建满后逐条
/// 归还预约 ⇒ 全部回到合格态。之后的取用只走选路段（不再新建）。
fn manager_with_eligible_pool(pool_size: usize) -> XmuxManager<NoopConn> {
    let config = XmuxConfig { max_concurrency: Some(RangeConfig::new(1, 1)), ..Default::default() };
    let cap: CapacityProvider = Some(Arc::new(move || pool_size));
    let manager = XmuxManager::new_with_capacity(config, || NoopConn, cap);

    let mut clients = Vec::with_capacity(pool_size);
    for _ in 0..pool_size {
        clients.push(manager.get_xmux_client());
    }
    for c in &clients {
        c.dec_reserved();
    }
    manager
}

/// 仪器自检：分配事件必须被计到——防「分配器没挂上 ⇒ 恒零 ⇒ 零分配断言假绿」。
#[test]
fn alloc_counter_sees_allocations() {
    let before = events();
    let buf: Vec<u8> = Vec::with_capacity(32);
    black_box(&buf);
    assert!(events() > before, "窗内分配必须被计数（仪器在位）");
}

/// pooled dial 选路段**零堆分配**（GH #207 验收）。
///
/// 池 1 / 8 两条合格 client 各测一个计数窗：改动前 collect-to-Vec 每次
/// `get_xmux_client` 至少 1 次堆分配（池 8 时 Vec 增长再分配 3-4 次）+ O(池) 次
/// Arc refcount ⇒ RED；改动后水塘抽样单遍 = 0 分配 ⇒ GREEN。
#[test]
fn pooled_dial_selection_does_not_allocate() {
    for pool_size in [1usize, 8] {
        let manager = manager_with_eligible_pool(pool_size);

        // 预热：rng 线程局部初始化、锁缓存都在计数窗外完成。
        for _ in 0..64 {
            let c = manager.get_xmux_client();
            c.dec_reserved();
        }

        let before = events();
        for _ in 0..1000 {
            let c = manager.get_xmux_client();
            black_box(&c);
            c.dec_reserved();
        }
        assert_eq!(
            events() - before,
            0,
            "pool={pool_size}: pooled dial 选路段不得堆分配（GH #207）"
        );
        assert_eq!(manager.pool_size(), pool_size, "选路段不得改变池拓扑");
    }
}

/// 选路段耗时微基准（同机同窗 A/B 取数用，只打印不断言性能值）。
///
/// 池 1/8/32 × 5 轮 × 10 万次取用（每次取用后归还预约，池拓扑恒定），输出
/// ns/dial。改动前 = collect+clone 基线；改动后 = 水塘抽样。
#[test]
fn dial_selection_latency() {
    const ITERS: usize = 100_000;
    const ROUNDS: usize = 5;

    for pool_size in [1usize, 8, 32] {
        let manager = manager_with_eligible_pool(pool_size);
        // 预热（窗前完成缓存热身）。
        for _ in 0..1000 {
            let c = manager.get_xmux_client();
            c.dec_reserved();
        }

        let mut samples = Vec::with_capacity(ROUNDS);
        for _ in 0..ROUNDS {
            #[allow(
                clippy::disallowed_methods,
                reason = "微基准只取改动前/后同口径的相对耗时（同机同窗对比），非生产时钟语义；基准仅打印不断言"
            )]
            let start = Instant::now();
            for _ in 0..ITERS {
                let c = manager.get_xmux_client();
                black_box(&c);
                c.dec_reserved();
            }
            samples.push(start.elapsed());
        }
        for (i, d) in samples.iter().enumerate() {
            println!(
                "pool={pool_size} round={i} {d:?} ({:.0} ns/dial)",
                d.as_nanos() as f64 / ITERS as f64
            );
        }
        assert_eq!(manager.pool_size(), pool_size, "基准窗内不得改变池拓扑");
    }
}
