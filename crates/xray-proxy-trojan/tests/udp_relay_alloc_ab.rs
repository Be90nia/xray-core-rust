//! GH #455 A/B：trojan 入站 UDP relay 响应帧——每包新建 `Vec`（改前）vs 会话
//! 复用（改后）。
//!
//! 同一 workload 在修复前后源码上各跑一次（本文件不随修复删除，可用
//! `git stash push -- src/server.rs` 后复用同一二进制口径对比）：
//! 起一条真实 `serve_trojan_conn` 会话（duplex 载体），dispatch 侧把收到的
//! XUDP 帧原样回灌 → relay 每收一包就必须回写一帧 wire 帧。
//!
//! 计量：稳态 K 个响应的**线程归属堆分配次数**（改前每响应 1 次 `Vec` 新建，
//! 改后 0 次）。

// 取证数字须打印；计时是 bench 本体，按仓规显式 allow + 理由。
#![allow(clippy::disallowed_methods, clippy::disallowed_macros, clippy::print_stdout)]

use std::{alloc::System, cell::Cell, net::Ipv4Addr, sync::Arc, time::Duration};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use xray_app_dispatcher::{DispatchHandler, default::PinFuture};
use xray_common::net::{address::Address, destination::Destination};
use xray_proxy_trojan::{
    MemoryAccount, MemoryUser, Network, Validator, parse_udp_packet, serve_trojan_conn,
    write_request_header, write_udp_packet,
};
use xray_transport::link::Link;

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

/// dispatch 侧回灌：读到什么 XUDP 帧就原样写回（响应帧来源 = 请求目标）。
#[derive(Debug)]
struct EchoLink;

impl DispatchHandler for EchoLink {
    fn tag(&self) -> &str {
        "ab-echo"
    }

    fn dispatch(&self, _dest: &Destination, mut link: Link) -> PinFuture<()> {
        Box::pin(async move {
            use xray_buf::io::{Reader, Writer};
            loop {
                let mb = match link.reader.read_multi_buffer().await {
                    Ok(mb) => mb,
                    Err(_) => break,
                };
                if mb.is_empty() {
                    continue;
                }
                if link.writer.write_multi_buffer(mb).await.is_err() {
                    break;
                }
            }
        })
    }
}

const RESPONSES: usize = 64;

#[tokio::test(flavor = "current_thread")]
async fn trojan_udp_response_frame_allocs() {
    let (mut client, server_io) = tokio::io::duplex(256 * 1024);

    let account = MemoryAccount::new("password");
    let validator = Arc::new(Validator::new());
    validator.add(MemoryUser::new("ab@example.com", 0, account.clone())).unwrap();

    let handler: Arc<dyn DispatchHandler> = Arc::new(EchoLink);
    let relay = serve_trojan_conn(
        server_io,
        validator,
        handler,
        None,
        "127.0.0.1:1".parse().unwrap(),
        "127.0.0.1:2".parse().unwrap(),
        String::new(),
        String::new(),
        xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT,
        None,
        0,
    );

    let flow = async {
        let dest = Address::IPv4(Ipv4Addr::new(1, 2, 3, 4));
        let payload = b"response-payload";
        // 请求帧与回读缓冲都在测量窗外预分配，稳态窗口内只剩会话本身的分配。
        // 握手头只随首包发一次；后续每轮只发一帧数据报（relay 不再解析头）。
        let mut header = Vec::with_capacity(64);
        write_request_header(&mut header, &account, Network::Udp, &dest, 53).unwrap();
        let mut frame = Vec::with_capacity(payload.len() + 32);
        write_udp_packet(&mut frame, &dest, 53, payload).unwrap();
        let mut pending: Vec<u8> = Vec::with_capacity(4096);

        async fn read_one(
            client: &mut tokio::io::DuplexStream,
            pending: &mut Vec<u8>,
            want: &[u8],
        ) {
            let mut tmp = [0u8; 4096];
            let mut got: Vec<u8> = Vec::with_capacity(want.len());
            while got.len() < want.len() {
                if let Ok((_addr, _port, payload, used)) = parse_udp_packet(pending) {
                    let payload = payload.to_vec();
                    pending.drain(..used);
                    got.extend_from_slice(&payload);
                    continue;
                }
                let n = client.read(&mut tmp).await.expect("client read");
                assert!(n > 0, "client stream closed before response");
                pending.extend_from_slice(&tmp[..n]);
            }
            assert_eq!(&got[..], want, "响应载荷必须逐字节还原");
        }

        // 首包：握手头 + 一帧数据报 → 建立 dispatch link 并消化一次性建链分配
        // （不进测量窗）。
        client.write_all(&header).await.unwrap();
        client.write_all(&frame).await.unwrap();
        read_one(&mut client, &mut pending, payload).await;

        let before = ALLOCS.with(Cell::get);
        for _ in 0..RESPONSES {
            client.write_all(&frame).await.unwrap();
            read_one(&mut client, &mut pending, payload).await;
        }
        let allocs = ALLOCS.with(Cell::get) - before;

        println!(
            "[#455 relay] responses={RESPONSES} allocs={allocs} allocs/response={:.3}",
            allocs as f64 / RESPONSES as f64
        );

        drop(client); // 关客户端 → relay 读到 EOF 收尾
    };

    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(relay, flow);
    })
    .await
    .expect("relay A/B 未在 20s 内结束");
}
