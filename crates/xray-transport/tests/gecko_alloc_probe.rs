//! 分配探针（bd #232）：Gecko 收发每包分配量，验证 scratch 复用后稳态零分配。
//!
//! 口径：`COUNTING` 门只在被测循环内打开，单线程 runtime，全部测量在同一个测试里
//! 串行执行（计数是进程级全局量，并行测试会互相污染）——测得的就是 `GeckoConn`
//! 收/发路径本身的分配。
//!
//! 注意：`UdpIo` 是 `#[async_trait]`，每次调用会 box 一个 future（固定分配，与
//! scratch 无关）；因此断言的上界是「fn 自身 box + 内部一跳 box」。
//!
//! 复现：
//! ```text
//! cargo test -p xray-transport --test gecko_alloc_probe -- --nocapture
//! ```

use std::{
    alloc::{GlobalAlloc, Layout, System},
    io,
    net::SocketAddr,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};

use async_trait::async_trait;
use xray_transport::finalmask::{
    UDP_SIZE, UdpIo, Udpmask, salamander::SalamanderObfuscator, salamander_gecko::GeckoConfig,
};

/// 计数分配器：只统计次数与字节，直通系统分配器。
struct Counting;

static COUNTING: AtomicBool = AtomicBool::new(false);
static ALLOC_N: AtomicU64 = AtomicU64::new(0);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) {
            ALLOC_N.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) {
            ALLOC_N.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(new_size as u64, Ordering::Relaxed);
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

fn take_stats() -> (u64, u64) {
    (ALLOC_N.swap(0, Ordering::Relaxed), ALLOC_BYTES.swap(0, Ordering::Relaxed))
}

/// 在计数门下跑 `f`，返回 `(allocs, bytes)`。
fn measure<T>(f: impl FnOnce() -> T) -> ((u64, u64), T) {
    let _ = take_stats();
    COUNTING.store(true, Ordering::Relaxed);
    let out = f();
    COUNTING.store(false, Ordering::Relaxed);
    (take_stats(), out)
}

const PSK: &str = "alloc-probe-psk";

/// 无内部处理的 mock：`recv_from` 每次交付同一个预置 wire 包，`send_to` 直接成功。
struct MockIo {
    wire: Vec<u8>,
    addr: SocketAddr,
}

#[async_trait]
impl UdpIo for MockIo {
    async fn send_to(&self, buf: &[u8], _addr: SocketAddr) -> io::Result<usize> {
        Ok(buf.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let n = self.wire.len().min(buf.len());
        buf[..n].copy_from_slice(&self.wire[..n]);
        Ok((n, self.addr))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.addr)
    }
}

fn mock_conn(plain: &[u8]) -> Box<dyn UdpIo> {
    let obfs = SalamanderObfuscator::new(PSK.as_bytes()).expect("psk");
    let mut wire = vec![0u8; plain.len() + 8];
    let n = obfs.obfuscate(plain, &mut wire);
    wire.truncate(n);
    let cfg = GeckoConfig { password: PSK.into(), ..Default::default() };
    let addr: SocketAddr = "127.0.0.1:4433".parse().expect("addr");
    cfg.wrap_packet_conn_client(Box::new(MockIo { wire, addr }), 0, 0).expect("wrap")
}

#[tokio::test(flavor = "current_thread")]
async fn gecko_scratch_allocation_probe() {
    const ITERS: u64 = 1000;

    // ---- 收向（短头透传路径）：稳态不得再分配 scratch ----
    let plain = [0x40u8, 1, 2, 3, 4, 5, 6, 7]; // 顶位 0 = QUIC 短头
    let conn = mock_conn(&plain);
    let mut out = [0u8; 64];
    for _ in 0..3 {
        // 预热：首次调用把两块 scratch 收进池，并走一遍 lazy 初始化
        let (n, _) = conn.recv_from(&mut out).await.expect("recv");
        assert_eq!(n, plain.len());
    }
    let _ = take_stats();

    COUNTING.store(true, Ordering::Relaxed);
    for _ in 0..ITERS {
        let (n, _) = conn.recv_from(&mut out).await.expect("recv");
        assert_eq!(n, plain.len());
    }
    COUNTING.store(false, Ordering::Relaxed);
    let (allocs, bytes) = take_stats();
    println!("gecko recv: {allocs} allocs / {bytes} B over {ITERS} datagrams");
    // 2 = 外层 fn box + read_obfs→inner.recv_from 的 box；scratch 本身零分配。
    assert_eq!(allocs, 2 * ITERS, "稳态 recv 除 async_trait box 外必须零分配");
    assert!(bytes < 1024 * ITERS, "每包分配字节不得含 scratch（实际 {bytes} B）");

    // ---- 发向（长头分片路径）：分配只随 box 走，不随分片数分配整包 scratch ----
    let mut long = vec![0u8; 1200];
    long[0] = 0xC3; // QUIC 长头 ⇒ 分片
    let sender = mock_conn(&long);
    let addr: SocketAddr = "127.0.0.1:4433".parse().expect("addr");
    for _ in 0..3 {
        sender.send_to(&long, addr).await.expect("send");
    }
    let _ = take_stats();

    COUNTING.store(true, Ordering::Relaxed);
    for _ in 0..ITERS {
        let n = sender.send_to(&long, addr).await.expect("send");
        assert_eq!(n, long.len());
    }
    COUNTING.store(false, Ordering::Relaxed);
    let (allocs, bytes) = take_stats();
    println!("gecko send(fragmented): {allocs} allocs / {bytes} B over {ITERS} packets");
    // 分片数 ∈ [2,8] ⇒ 每包框数 ≤ 1 外层 + 8 分片；旧实现另加每分片 frame/wire 各一块。
    assert!(allocs <= 9 * ITERS, "每包分配次数必须只随 async_trait box 走（实际 {allocs}）");
    assert!(
        bytes / ITERS <= 9 * UDP_SIZE as u64,
        "每包分配字节不得含整包 scratch（实际 {} B/包）",
        bytes / ITERS
    );

    // ---- 旧实现（基线 227b7869）每收一个 datagram 的分配形态复现 ----
    let ((legacy_allocs, legacy_bytes), ()) = measure(|| {
        for _ in 0..ITERS {
            let plain = vec![0u8; UDP_SIZE];
            let wire = vec![0u8; UDP_SIZE + 8];
            std::hint::black_box(&plain);
            std::hint::black_box(&wire);
        }
    });
    println!(
        "legacy recv pattern: {legacy_allocs} allocs / {legacy_bytes} B over {ITERS} datagrams"
    );
    assert_eq!(legacy_allocs, 2 * ITERS, "旧形态 = 每包 2 次分配");
    assert_eq!(legacy_bytes, ITERS * (UDP_SIZE as u64 * 2 + 8), "旧形态字节 = 2×UDP_SIZE + salt");
}
