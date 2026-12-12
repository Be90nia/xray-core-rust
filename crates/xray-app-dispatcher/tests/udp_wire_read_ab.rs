//! GH #473 A/B：`XudpWireConn` 下行读路径——游标交付 vs 逐次 front-drain。
//!
//! 同一 workload 在修复前后源码上各跑一次（本文件不随修复删除，可用
//! `git stash push -- src/udp_session.rs` 后复用同一二进制口径对比）：
//! - wire 上 N 帧预先拼好，载体是内存 feeder（无真实 IO 噪声）；
//! - 调用方 ReadBuf 固定 64B（部分读：每帧分多次交付）；
//! - 计量：整段交付耗时中位、每帧分配次数、有效载荷吞吐。
//!
//! 改前每交付一段都要 `rbuf.drain(..n)` 把未读尾部整段前移（帧内 O(n²) 搬移）；
//! 改后只推进游标，搬移只发生在补读（帧边界）时。

// 取证数字须打印；计时/扁平化是 bench 本体，按仓规显式 allow + 理由。
#![allow(clippy::disallowed_methods, clippy::print_stdout)]

use std::{
    alloc::System,
    cell::Cell,
    task::Poll,
    time::{Duration, Instant},
};

use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};
use xray_app_dispatcher::udp_session::XudpWireConn;
use xray_common::net::{address::Address, destination::Destination, port::Port};

// 线程归属计数分配器：libtest 多线程下他线程分配不串扰（同 udp_session 单测口径）。
thread_local! {
    static ALLOCS: Cell<usize> = const { Cell::new(0) };
}

struct CountingAlloc;

// SAFETY: 全路径透传 System，分配契约不变；只在 alloc 处记账。
unsafe impl std::alloc::GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        let _ = ALLOCS.try_with(|c| c.set(c.get() + 1));
        // SAFETY: 透传 System，布局合法性由 GlobalAlloc 契约保证
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        // SAFETY: 指针/布局配对由 GlobalAlloc 契约保证
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

/// 预置 wire 字节的内存载体：一次 poll 最多交给 conn 它的读块上限。
struct WireFeed {
    bytes: Vec<u8>,
    off: usize,
}

impl AsyncRead for WireFeed {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.off >= self.bytes.len() {
            return Poll::Ready(Ok(())); // EOF
        }
        let n = buf.remaining().min(self.bytes.len() - self.off);
        buf.put_slice(&self.bytes[self.off..self.off + n]);
        self.off += n;
        Poll::Ready(Ok(()))
    }
}

fn wire_stream(frames: usize, payload_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(frames * (payload_len + 2));
    for i in 0..frames {
        out.extend_from_slice(&(payload_len as u16).to_be_bytes());
        out.extend(std::iter::repeat_n((i as u8).wrapping_add(1), payload_len));
    }
    out
}

fn median(mut xs: Vec<Duration>) -> Duration {
    xs.sort();
    xs[xs.len() / 2]
}

/// 单 case 的交付成本（中位 + 离散度 + 每帧分配）。
///
/// `caller_buf` = 调用方 ReadBuf 容量（生产 link 读器批 = 8KiB，见 `new_reader`）。
async fn run_case(frames: usize, payload_len: usize, caller_buf: usize) {
    const ROUNDS: usize = 7;
    let wire = wire_stream(frames, payload_len);
    let dest = Destination::udp(Address::IPv4(std::net::Ipv4Addr::new(8, 8, 8, 8)), Port::new(53));

    let mut times = Vec::with_capacity(ROUNDS);
    let mut allocs = 0usize;
    for _ in 0..ROUNDS {
        let feed = WireFeed { bytes: wire.clone(), off: 0 };
        let mut conn = XudpWireConn::new(feed, dest.clone());
        let mut read_buf = vec![0u8; caller_buf];
        let before = ALLOCS.with(Cell::get);
        let started = Instant::now();
        loop {
            let n = conn.read(&mut read_buf).await.expect("read");
            if n == 0 {
                break;
            }
        }
        times.push(started.elapsed());
        allocs += ALLOCS.with(Cell::get) - before;
    }

    let med = median(times.clone());
    let lo = *times.iter().min().expect("rounds > 0");
    let hi = *times.iter().max().expect("rounds > 0");
    let spread = (hi - lo).as_secs_f64() / med.as_secs_f64();
    let payload_bytes = (frames * payload_len * ROUNDS) as f64;
    let mib_s = payload_bytes / med.as_secs_f64() / (1024.0 * 1024.0);
    println!(
        "[#473 read] frames={frames} payload={payload_len} caller_buf={caller_buf}B \
         median={:.3}ms spread={:.1}% per_frame={:.1}us payload={:.1} MiB/s allocs/frame={:.3}",
        med.as_secs_f64() * 1000.0,
        spread * 100.0,
        med.as_secs_f64() * 1e6 / frames as f64,
        mib_s,
        allocs as f64 / (frames * ROUNDS) as f64,
    );
}

#[tokio::test(flavor = "current_thread")]
async fn xudp_wire_read_delivery_cost() {
    // 生产口径：link 读器 8KiB 批。64KiB 上限帧 → 每帧 8 次部分交付；
    // 改前每次都把剩余尾部整段前移（帧内 O(n²) 搬移）。
    run_case(64, usize::from(u16::MAX), 8 * 1024).await;
    // 对照组：MTU 级小包在 8KiB 批下一次交付完 → 两版都不发生前端搬移。
    run_case(4096, 1200, 8 * 1024).await;
    // 碎片化读（下游小块消费）：每帧 256 次部分交付，搬移量被放大。
    run_case(16, usize::from(u16::MAX), 256).await;
}

/// 全收写端（只为压写路径，不当真交付）。
struct SinkSink;

impl tokio::io::AsyncWrite for SinkSink {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// 单帧 XUDP（New）帧的 link 侧线格式（本 crate 生产测试同款手拼）。
fn udp_frame(payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0u16.to_be_bytes()); // session id
    body.push(1); // status = New
    body.push(1); // opt = Data
    body.push(2); // network = UDP
    body.extend_from_slice(&53u16.to_be_bytes()); // port
    body.push(1); // atyp = IPv4
    body.extend_from_slice(&[8, 8, 8, 8]);
    body.extend_from_slice(&[3u8; 8]); // GlobalID
    let mut f = Vec::with_capacity(body.len() + payload.len() + 4);
    f.extend_from_slice(&(body.len() as u16).to_be_bytes());
    f.extend_from_slice(&body);
    f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// GH #473 写侧：每数据报 `poll_write` 的堆分配次数（改前 98c8a360 起已用
/// `mem::take` 复用同一 pending 缓冲，本 case 取证 0 次）。
#[tokio::test(flavor = "current_thread")]
async fn xudp_wire_write_allocs_per_datagram() {
    use tokio::io::AsyncWriteExt as _;
    const FRAMES: usize = 512;
    let conn = XudpWireConn::new(
        SinkSink,
        Destination::udp(Address::IPv4(std::net::Ipv4Addr::new(8, 8, 8, 8)), Port::new(53)),
    );
    let mut conn = conn;
    let frame = udp_frame(&[7u8; 1200]);
    // 首个包：建缓冲（一次性容量获取），不进测量窗。
    conn.write_all(&frame).await.expect("write");

    let before = ALLOCS.with(Cell::get);
    for _ in 0..FRAMES {
        conn.write_all(&frame).await.expect("write");
    }
    let allocs = ALLOCS.with(Cell::get) - before;
    println!(
        "[#473 write] datagrams={FRAMES} allocs={allocs} allocs/datagram={:.3}",
        allocs as f64 / FRAMES as f64
    );
}
