//! S1 实证 + 回归（XbufDeepAuditM4 §S1）：split 派生块入池 ⇒ 账本低估真实驻留。
//!
//! 机理（全部实读）：
//! - `Buffer::split_to` / `split_off` 对 `Inner::Pooled` 走 `BytesMut::split_to` ⇒ 前段 `cap =
//!   n`、与兄弟段**共享同一父分配**（bytes 引用计数）。
//! - `alloc::release` 只按 `capacity == TIER_SIZES[tier]` 过滤 ⇒ `n` 恰为档位时 前段入池、按 `n`
//!   记账，却钉住整块父分配（兄弟段丢弃也不释放内存）。
//!
//! 本文件用**计数全局分配器**对拍「账面（`stats()`）」与「物理（存活堆字节）」。
//! 两条用例：
//! - `raw_split_release_pins_parent_allocation`：**spike**，直接走 `alloc::alloc` / 裸
//!   `BytesMut::split_to` / `alloc::release`，**不受 `Buffer` 侧修复影响**，永远复现「账面 8192 vs
//!   物理 65536」。
//! - `buffer_split_halves_never_return_to_pool`：**回归**，未修版本红、修复后绿。
//! - `whole_block_split_still_returns_to_pool`：**回归**，整块摘出仍回池（快速路径不丢）。
//!
//! 运行：`cargo test -p xray-buf --test split_to_ledger -- --nocapture --test-threads=1`
//!
//! 物理断言用 `PARENT / 2` 档而非精确值：默认 `--test-threads` 下测试分属不同
//! 线程，harness 的 `println!`/结果上报会在别的线程上借还几百字节，污染进程级
//! `LIVE_BYTES` 增量（实测 ±0.7 KB）。「钉住」与「已释放」之间隔一个 64 KiB 父块，
//! 半块档远超噪声、判别力不减。

#![allow(clippy::print_stdout)]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::{
        Mutex,
        atomic::{AtomicIsize, Ordering},
    },
};

use xray_buf::{alloc, buffer::Buffer};

struct Counting;

static LIVE_BYTES: AtomicIsize = AtomicIsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LIVE_BYTES.fetch_add(layout.size() as isize, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE_BYTES.fetch_sub(layout.size() as isize, Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        LIVE_BYTES.fetch_add(new_size as isize - layout.size() as isize, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// 计数分配器是进程级的：两条用例串行，避免彼此的借还互相污染 `LIVE_BYTES`。
static SERIAL: Mutex<()> = Mutex::new(());

/// 父块 = 64 KiB 精确档（`TIER_SIZES[4]`）。
const PARENT: usize = 64 * 1024;
/// 切点 = 8 KiB 精确档（`TIER_SIZES[1]`）——生产 `xray-crypto::chunk` 的
/// `SLICE_SIZE` 就是这个值。
const AT: usize = 8 * 1024;

fn live() -> isize {
    LIVE_BYTES.load(Ordering::Relaxed)
}

fn ledger() -> u64 {
    let s = alloc::stats();
    s.shard_bytes + s.tls_bytes
}

/// spike：`alloc` 层只看 `capacity`、看不见共享父分配 ⇒ 账面按切点记、物理按父块留。
///
/// 本用例**不经过 `Buffer`**，因此 `Buffer::split_to` 的修复不会让它变绿——
/// 它钉住的是「为什么 `Buffer` 绝不能把切分产物交给 `alloc::release`」这一事实。
#[test]
fn raw_split_release_pins_parent_allocation() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    alloc::clear();

    let base = live();
    let mut parent = alloc::alloc(PARENT);
    assert_eq!(parent.capacity(), PARENT, "64 KiB 请求必须落 64 KiB 精确档");
    parent.extend_from_slice(&[0u8; PARENT]);

    let front = parent.split_to(AT);
    assert_eq!(front.capacity(), AT, "前段 capacity 被 bytes 钳到切点");
    drop(parent); // 兄弟段 cap = 57344（非档位）⇒ 静默丢弃，但内存被前段钉住

    alloc::release(front); // cap 8192 == TIER_SIZES[1] ⇒ 入池、记 8192

    let physical = (live() - base).max(0) as u64;
    let book = ledger();
    println!("[spike] 账面 {book} vs 物理 {physical}（父分配 {PARENT}）");

    assert_eq!(book, AT as u64, "alloc 层按切点记账");
    assert!(
        physical >= PARENT as u64 / 2,
        "前段入池即钉住整块父分配（物理 {physical} ≪ 父块 {PARENT}）"
    );
    alloc::clear();
}

/// 回归：切分产生的两半**永不回池**——回池即「按半块记账、钉住整块父分配」。
///
/// 未修版本：账面 8192 / 物理 65536 ⇒ 本用例红。修复后：账面 0 / 物理 ~0 ⇒ 绿。
#[test]
fn buffer_split_halves_never_return_to_pool() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    alloc::clear();

    let data = vec![0u8; PARENT];
    let base = live();

    let mut parent = Buffer::new_pooled(PARENT);
    assert_eq!(parent.capacity(), PARENT);
    assert_eq!(parent.write_from(&data), PARENT);

    let mut front = parent.split_to(AT);
    assert_eq!(front.capacity(), AT, "前段 capacity 被钳到切点");
    drop(parent); // 兄弟段 cap = 57344（非档位）⇒ 丢弃

    front.release();
    drop(front);

    let physical = (live() - base).max(0) as u64;
    let book = ledger();
    println!("[regression] 账面 {book} vs 物理 {physical}（父分配 {PARENT}）");

    assert_eq!(book, 0, "切分产物不得回池：入池即按半块记账、却钉住整块父分配");
    assert!(
        physical < (PARENT / 2) as u64,
        "父分配必须随两半释放（物理 {physical} 仍 >= {PARENT}/2）"
    );
    alloc::clear();
}

/// 回归：切点吃满整块分配（无已读前缀、父半容量归零）时前段独占父分配，
/// 回池账本与物理一致 ⇒ 这条快速路径必须保留（`BufferedReader` 的整块摘出）。
#[test]
fn whole_block_split_still_returns_to_pool() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    alloc::clear();

    let data = vec![0u8; PARENT];
    let base = live();

    let mut parent = Buffer::new_pooled(PARENT);
    assert_eq!(parent.write_from(&data), PARENT);

    let mut front = parent.split_to(PARENT);
    assert_eq!(front.capacity(), PARENT, "整块摘出：前段独占父分配");
    drop(parent); // 父半 cap 归零 ⇒ 不入池

    front.release();
    drop(front);

    let physical = (live() - base).max(0) as u64;
    let book = ledger();
    println!("[whole-block] 账面 {book} vs 物理 {physical}（父分配 {PARENT}）");

    assert_eq!(book, PARENT as u64, "整块摘出的前段仍应回池（账本 = 物理）");
    assert!(physical >= PARENT as u64 / 2, "入池块钉住父分配（物理 {physical} ≪ 父块 {PARENT}）");
    alloc::clear();
}
