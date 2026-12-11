//! # Gecko UDP 混淆 socket 包装（bd a9r8）
//!
//! 对应 Go `transport/internet/hysteria/dialer.go:170-179` + `hub.go:324-331`：
//! QUIC 的 UDP socket 在交给 `quic.Transport` 前用 `udpmaskManager` 包 Gecko——
//! 在 Salamander BLAKE2b-256 XOR（`[8B salt][XOR(payload, BLAKE2b-256(PSK||salt))]`）
//! 之上，把 QUIC 长头包（首字节顶位 set）拆成 2-8 个带 5B frame header 的分片，
//! 接收端按 `(src, msgID)` 重组；短头包只过 XOR 透传。
//!
//! 变换本体（分片/重组/上限/GC）全部复用 `xray_transport::finalmask::salamander_gecko`
//! 的 [`GeckoConn`]（rpn-B 已落地并测试），本模块只做异步 `UdpIo` → quinn
//! poll 式 [`AsyncUdpSocket`] 的桥接：
//!
//! - 发送 `try_send`：把 datagram 推给发送 driver task（有界队列，满载即丢—— QUIC 按 UDP
//!   语义容忍丢包，对齐 `PacketIoConn` fire-and-forget 先例）， driver 经 `GeckoConn::send_to`
//!   变换后写底层 socket。
//! - 接收 `poll_recv`：driver 持续 `GeckoConn::recv_from`（内部分片重组直到 凑齐一包），完整包经
//!   有界 channel 交给 poll_recv 零阻塞取出；WouldBlock 继续等，其余 socket 错误经 channel
//!   原样上抛给 quinn（不自旋、不静默）。
//! - 生命周期：两个 driver task 都持有 `Arc<GeckoConn>`；`GeckoSocket` drop 时 发送队列关闭 + watch
//!   信号触发，driver 退出 → `GeckoConn` 归还 → GC task 被 abort，底层 socket 引用归零自动关闭。
//!
//! GSO/GRO/ECN 不透传（同 `crate::salamander_socket::SalamanderSocket`）：
//! `may_fragment()` 保持默认 true，quinn 关闭路径 MTU 探测（Gecko 分片每包
//! 带 salt+header 开销，不探测更稳妥）。

use std::{
    io,
    io::IoSliceMut,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
};

use bytes::Bytes;
use parking_lot::Mutex;
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
};
use xray_transport::finalmask::{
    UDP_SIZE, UdpIo,
    salamander_gecko::{GeckoConfig, GeckoConn},
};

// hot-log 归口（能力收敛方案 §2 面 4）: gecko 每包收发队列满记录
// —— 经 crate::HOT_LOG 栈缓冲门面（先过滤后格式化，级别未命中零格式化零分配）
/// 发送队列容量：driver 消费不及时丢新包（QUIC 容忍），杜绝无界增长。
/// 对齐 `finalmask::PACKET_QUEUE_CAP` 的 UDP 语义先例。
pub(crate) const SEND_QUEUE_CAP: usize = 128;

/// 每端点收/发两条有界队列的**滞留上界**（字节/端点；GH #230 账面口径）。
///
/// 发送队列条目 ≤ 单 wire datagram 上限（quinn `transmit.contents`），接收队列条目
/// 来自 [`UDP_SIZE`] 读缓冲；两条队列各 [`SEND_QUEUE_CAP`] 深度。
///
/// **不含** `GeckoConn` 重组表：该表的分片载荷上限尚未强制（GH #237），账面只记
/// 有界队列——预算门把该面上报为「未强制」而非当 8 MiB 预约。
pub(crate) const ENDPOINT_QUEUE_BOOKED_BYTES: usize =
    SEND_QUEUE_CAP * (crate::config::MAX_WIRE_DATAGRAM_BYTES + UDP_SIZE);

/// 包 Gecko 变换的 quinn UDP socket。
///
/// 经 [`quinn::Endpoint::new_with_abstract_socket`] 注入；构造用 [`GeckoSocket::bind`]。
pub struct GeckoSocket {
    io: Arc<UdpSocket>,
    send_tx: mpsc::Sender<(Bytes, SocketAddr)>,
    recv_rx: Mutex<mpsc::Receiver<io::Result<(Bytes, SocketAddr)>>>,
    /// 收/发两方向队列满载丢弃累计包数（对齐 finalmask PacketIoConn 先例）。
    dropped: Arc<AtomicU64>,
    /// drop 时唤醒接收 driver 退出（sender 归零 → `changed()` 返回 Err）。
    _closed_tx: watch::Sender<()>,
}

impl std::fmt::Debug for GeckoSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeckoSocket")
            .field("local", &self.io.local_addr().ok())
            .finish_non_exhaustive()
    }
}

impl GeckoSocket {
    /// bind UDP socket 并包 Gecko 混淆。
    ///
    /// 必须在 tokio runtime 上下文内调用（socket 经
    /// [`xray_transport::sockopt::bind_udp_endpoint`] 创建后转 tokio + driver task
    /// spawn）。PSK/分片参数校验在 [`GeckoConn::new`]（同 Go `NewGeckoConnClient`）。
    pub async fn bind(
        config: &GeckoConfig,
        bind_addr: SocketAddr,
        sockopt: &xray_transport::sockopt::SocketOptions,
    ) -> io::Result<Arc<Self>> {
        let std_sock = xray_transport::sockopt::bind_udp_endpoint(bind_addr, sockopt)?;
        let io = Arc::new(UdpSocket::from_std(std_sock)?);
        let conn = Arc::new(GeckoConn::new(config, Box::new(io.clone()))?);

        let (send_tx, send_rx) = mpsc::channel::<(Bytes, SocketAddr)>(SEND_QUEUE_CAP);
        // 收向同样有界：读端消费不过来时丢新包（内核 UDP 缓冲满即丢的同语义），
        // 计数可观测，杜绝 unbounded 无背压增长（bd cf0r）。
        let (recv_tx, recv_rx) = mpsc::channel::<io::Result<(Bytes, SocketAddr)>>(SEND_QUEUE_CAP);
        let (closed_tx, closed_rx) = watch::channel(());
        let dropped = Arc::new(AtomicU64::new(0));

        spawn_send_driver(conn.clone(), send_rx, closed_rx.clone());
        spawn_recv_driver(conn, recv_tx, closed_rx, Arc::clone(&dropped));

        Ok(Arc::new(Self {
            io,
            send_tx,
            recv_rx: Mutex::new(recv_rx),
            dropped,
            _closed_tx: closed_tx,
        }))
    }

    /// 构造注入 quinn 用的 endpoint（client 侧，`server_config = None`）。
    pub fn client_endpoint(self: &Arc<Self>) -> io::Result<quinn::Endpoint> {
        crate::salamander_socket::endpoint_with_socket(None, self.clone())
    }

    /// 构造注入 quinn 用的 endpoint（server 侧）。
    pub fn server_endpoint(
        self: &Arc<Self>,
        server_config: quinn::ServerConfig,
    ) -> io::Result<quinn::Endpoint> {
        crate::salamander_socket::endpoint_with_socket(Some(server_config), self.clone())
    }
}

/// 发送 driver：GeckoConn::send_to 变换（长头分片/短头透传 + XOR）后写 socket。
///
/// 退出条件：所有 `GeckoSocket` clone drop → send_tx 归零 → `recv()` 返回 None
/// （正常 drain 完）；或 socket owner drop 的 watch 信号（GH #235）——后者立即
/// 中止在途 `send_to`，不让阻塞的发送拖住 `GeckoConn`/底层 socket。
fn spawn_send_driver(
    conn: Arc<GeckoConn>,
    send_rx: mpsc::Receiver<(Bytes, SocketAddr)>,
    mut closed_rx: watch::Receiver<()>,
) {
    #[allow(
        clippy::disallowed_methods,
        reason = "②豁免（bd kwevg · §3.5.6）：数据面逐包泵（坑约束⑫零改动红线）——Gecko 发送 driver（send_rx 循环）；寿命随所属 UDP 会话/socket 关闭自终，停机不拆在途泵（Go 同构 goroutine），不迁托管口"
    )]
    tokio::spawn(async move {
        send_loop(&*conn, send_rx, &mut closed_rx).await;
        // conn 在此 drop（最后一个 Arc，若接收 driver 已先退出）
    });
}

/// 发包 sink：生产是 [`GeckoConn`]（async [`UdpIo`]），测试注入可脚本化错误的假源。
trait SendSink {
    async fn send_datagram(&self, buf: &[u8], addr: SocketAddr) -> io::Result<usize>;
}

impl SendSink for GeckoConn {
    async fn send_datagram(&self, buf: &[u8], addr: SocketAddr) -> io::Result<usize> {
        <Self as UdpIo>::send_to(self, buf, addr).await
    }
}

/// [`spawn_send_driver`] 的循环体（抽出以便注入错误的单测）。
///
/// `closed_rx` 与接收 driver 同源（GH #235）：socket owner 全 drop 时立即中止
/// 在途 `send_to` 并退出——修前只等队列 drain，阻塞在 socket 写入上的 driver
/// 会拖着 `GeckoConn`/底层 socket 无限期活着。关停策略 = **不 drain**：排队包
/// 直接丢弃（QUIC 按 UDP 语义容忍丢包）并留痕丢弃数。
async fn send_loop<S: SendSink + ?Sized>(
    sink: &S,
    mut send_rx: mpsc::Receiver<(Bytes, SocketAddr)>,
    closed_rx: &mut watch::Receiver<()>,
) {
    // 本 driver 的累计发送失败数（单任务访问，无需原子量）。
    let mut send_failures: u64 = 0;
    // 关停时仍未发出的包数（含被中止的在途发送）；0 = 正常 drain 完毕。
    let unsent = 'driver: loop {
        tokio::select! {
            biased;
            _ = closed_rx.changed() => break 'driver send_rx.len() as u64,
            queued = send_rx.recv() => {
                let Some((buf, addr)) = queued else {
                    break 'driver 0;
                };
                tokio::select! {
                    biased;
                    _ = closed_rx.changed() => break 'driver 1 + send_rx.len() as u64,
                    res = sink.send_datagram(&buf, addr) => {
                        // 发送失败（socket 已坏）：只丢当前包、不中止 driver——QUIC 按 UDP 丢包语义
                        // 容忍（quinn 自己的 `try_send` 同样丢弃发送错误）。失败必须 WARN 留痕带
                        // kind/原因（静默丢弃时连接只会停等到 idle 超时，现场无从追溯）；socket 坏死
                        // 后每包都失败，故按 2 的幂次限频——首次与第 2、4、8… 次失败各留一条
                        // （同 `UdpSessionManager` 会话表满的先例，洪水下不刷屏）。
                        if let Err(e) = res {
                            send_failures = send_failures.saturating_add(1);
                            if send_failures.is_power_of_two() {
                                crate::hot_log!(
                                    tracing::Level::WARN,
                                    "error={e} kind={:?} failures={send_failures} gecko send failed, packet dropped",
                                    e.kind()
                                );
                            }
                        }
                    }
                }
            }
        }
    };
    if unsent > 0 {
        crate::hot_log!(
            DEBUG,
            "dropped={unsent} gecko send driver closed, queued packets discarded"
        );
    }
}

/// 接收 driver：持续 GeckoConn::recv_datagram（内联重组循环），完整包交 poll_recv。
///
/// 退出条件：`GeckoSocket` drop（watch sender 归零）、socket 错误、或
/// 接收端归零（channel send 失败）。
fn spawn_recv_driver(
    conn: Arc<GeckoConn>,
    recv_tx: mpsc::Sender<io::Result<(Bytes, SocketAddr)>>,
    mut closed_rx: watch::Receiver<()>,
    dropped: Arc<AtomicU64>,
) {
    #[allow(
        clippy::disallowed_methods,
        reason = "②豁免（bd kwevg · §3.5.6）：数据面逐包泵（坑约束⑫零改动红线）——Gecko 接收 driver（recv 循环）；寿命随所属 UDP 会话/socket 关闭自终，停机不拆在途泵（Go 同构 goroutine），不迁托管口"
    )]
    tokio::spawn(async move {
        recv_loop(&*conn, &recv_tx, &mut closed_rx, &dropped).await;
    });
}

/// 收包源：生产是 [`GeckoConn`]（async [`UdpIo`]），测试注入可脚本化错误的假源。
trait RecvSource {
    async fn recv_datagram(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)>;
}

impl RecvSource for GeckoConn {
    async fn recv_datagram(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        <Self as UdpIo>::recv_from(self, buf).await
    }
}

/// [`spawn_recv_driver`] 的循环体（抽出以便注入错误的单测）。
async fn recv_loop<S: RecvSource + ?Sized>(
    src: &S,
    recv_tx: &mpsc::Sender<io::Result<(Bytes, SocketAddr)>>,
    closed_rx: &mut watch::Receiver<()>,
    dropped: &AtomicU64,
) {
    let mut buf = vec![0u8; UDP_SIZE];
    loop {
        tokio::select! {
            biased;
            _ = closed_rx.changed() => break,
            res = src.recv_datagram(&mut buf) => match res {
                Ok((n, addr)) => {
                    // 先占队列位再复制：队列满即丢，不为注定丢弃的包付 Bytes 分配
                    // + 整包拷贝（bd #232 队列满热路径）。
                    match recv_tx.try_reserve() {
                        Ok(permit) => {
                            permit.send(Ok((Bytes::copy_from_slice(&buf[..n]), addr)))
                        },
                        // 读端消费不过来：丢新包（UDP 语义）+ 计数（cf0r 对齐
                        // finalmask PacketIoConn 有界+丢弃先例）
                        Err(mpsc::error::TrySendError::Full(())) => {
                            let total = dropped.fetch_add(1, Ordering::Relaxed) + 1;
                            crate::hot_log!(DEBUG, "dropped={total} gecko recv queue full, packet dropped");
                        },
                        Err(mpsc::error::TrySendError::Closed(())) => break,
                    }
                },
                // WouldBlock 不是终态：继续等下一包（tokio 收包内部挂 waker，不自旋）。
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                // 其余是终态 socket 错误：经 channel 交 poll_recv 原样上抛（kind 保留），
                // 对齐 Salamander poll_recv / Go geckoConn.ReadFrom 的全错误传播。
                // send 只在队列满时等位——接收端 drop 即返回 Closed，不会挂死。
                Err(e) => {
                    let _ = recv_tx.send(Err(e)).await;
                    break;
                },
            },
        }
    }
}

impl AsyncUdpSocket for GeckoSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        // 写就绪语义跟底层 socket（driver 消费速度受 socket 制约），
        // 给 quinn 自然背压；队列满载时 try_send 丢包不阻塞。
        Box::pin(crate::salamander_socket::WritablePoller::new(self.io.clone()))
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if transmit.segment_size.is_some() {
            // max_transmit_segments()==1 时 quinn 不应构造多段 Transmit
            return Err(io::Error::other("gecko socket: multi-segment (GSO) transmit unsupported"));
        }
        // 先占队列位再复制：队列满即丢（UDP 语义），不为注定丢弃的包付
        // Bytes 分配 + 整包拷贝（bd #232 队列满热路径）。
        match self.send_tx.try_reserve() {
            Ok(permit) => {
                permit.send((Bytes::copy_from_slice(transmit.contents), transmit.destination));
                Ok(())
            },
            // 队列满：丢包（UDP 缓冲满即丢的内核语义；QUIC 重传兜底）+ 计数
            Err(mpsc::error::TrySendError::Full(())) => {
                let total = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
                crate::hot_log!(DEBUG, "dropped={total} gecko send queue full, packet dropped");
                Ok(())
            },
            Err(mpsc::error::TrySendError::Closed(())) => {
                Err(io::Error::other("gecko socket: send driver stopped"))
            },
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut rx = self.recv_rx.lock();
        match rx.poll_recv(cx) {
            Poll::Ready(Some(Ok((data, addr)))) => {
                let len = data.len().min(bufs[0].len());
                bufs[0][..len].copy_from_slice(&data[..len]);
                meta[0] = RecvMeta { addr, len, stride: len, ecn: None, dst_ip: None };
                Poll::Ready(Ok(1))
            },
            // driver 收到终态 socket 错误：原样上抛（kind 保留），由 quinn 判致命
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(e)),
            // 所有 GeckoSocket 已 drop
            Poll::Ready(None) => Poll::Ready(Err(io::Error::other("gecko socket closed"))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque, sync::atomic::AtomicUsize};

    use super::*;

    fn noop_cx() -> Context<'static> {
        Context::from_waker(std::task::Waker::noop())
    }

    fn gecko_cfg(psk: &str, min: u32, max: u32) -> GeckoConfig {
        GeckoConfig { password: psk.into(), min_packet_size: min, max_packet_size: max }
    }

    /// 从 quinn 缓冲轮询收一包（500ms 预算）。
    async fn poll_one(sock: &Arc<GeckoSocket>, buf: &mut [u8]) -> Option<(usize, SocketAddr)> {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(500);
        loop {
            let mut iovs = [IoSliceMut::new(buf)];
            let mut metas = [RecvMeta::default()];
            let mut cx = noop_cx();
            if let Poll::Ready(r) = sock.poll_recv(&mut cx, &mut iovs, &mut metas) {
                r.unwrap();
                return Some((metas[0].len, metas[0].addr));
            }
            if tokio::time::Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
    }

    /// 先经 poller 等写就绪（生产路径 quinn 同样先 poll_writable 再 try_send）。
    async fn wait_writable(sock: &Arc<GeckoSocket>) {
        let mut poller = sock.clone().create_io_poller();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(500);
        loop {
            let mut cx = noop_cx();
            if let Poll::Ready(r) = poller.as_mut().poll_writable(&mut cx) {
                r.unwrap();
                return;
            }
            assert!(tokio::time::Instant::now() < deadline, "socket never writable");
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
    }

    async fn try_send_to(sock: &Arc<GeckoSocket>, plain: &[u8], dest: SocketAddr) {
        wait_writable(sock).await;
        sock.try_send(&Transmit {
            destination: dest,
            ecn: None,
            contents: plain,
            segment_size: None,
            src_ip: None,
        })
        .unwrap();
    }

    #[tokio::test]
    async fn long_header_fragments_and_reassembles_roundtrip() {
        let a = GeckoSocket::bind(
            &gecko_cfg("shared-psk-1", 512, 1200),
            "127.0.0.1:0".parse().unwrap(),
            &Default::default(),
        )
        .await
        .unwrap();
        let b = GeckoSocket::bind(
            &gecko_cfg("shared-psk-1", 512, 1200),
            "127.0.0.1:0".parse().unwrap(),
            &Default::default(),
        )
        .await
        .unwrap();

        // QUIC 长头形态：顶位 set；1200B（> 默认 max_pkt=1200 分片阈值形态）
        let mut plain = vec![0u8; 1200];
        plain[0] = 0xC3;
        for (i, byte) in plain.iter_mut().enumerate().skip(1) {
            *byte = (i % 251) as u8;
        }
        try_send_to(&a, &plain, b.local_addr().unwrap()).await;

        let mut buf = vec![0u8; 64 * 1024];
        let (n, addr) = poll_one(&b, &mut buf).await.expect("reassembled packet not delivered");
        assert_eq!(addr, a.local_addr().unwrap());
        assert_eq!(n, plain.len(), "reassembled length must match original");
        assert_eq!(&buf[..n], &plain, "wrap/unwrap must be symmetric");

        // 短头包同链路透传
        let short = b"\x45short-header-packet";
        try_send_to(&a, short, b.local_addr().unwrap()).await;
        let mut buf2 = vec![0u8; 64 * 1024];
        let (n2, _) = poll_one(&b, &mut buf2).await.expect("short packet not delivered");
        assert_eq!(&buf2[..n2], short);
    }

    #[tokio::test]
    async fn long_header_writes_multiple_wire_datagrams() {
        let sock = GeckoSocket::bind(
            &gecko_cfg("unit-test-psk", 512, 1200),
            "127.0.0.1:0".parse().unwrap(),
            &Default::default(),
        )
        .await
        .unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap()).await.unwrap();

        let mut plain = vec![0u8; 1200];
        plain[0] = 0xC3;
        try_send_to(&sock, &plain, peer.local_addr().unwrap()).await;

        // 读 wire：分片数随机 [2,8]，逐帧剥 salt+XOR 后按 decode_frame 校验并重组。
        // 这是与 xray_transport::finalmask::salamander_gecko 帧 primitives 的字节级对拍：
        // GeckoSocket 发出的 wire 包必须能被同一套 Go 对齐的 encode/decode 原语解开。
        let obfs =
            xray_transport::finalmask::salamander::SalamanderObfuscator::new(b"unit-test-psk")
                .unwrap();
        let mut wire = vec![0u8; 64 * 1024];
        let mut frames: Vec<(u8, u8, Vec<u8>)> = Vec::new(); // (chunk_idx, total, payload)
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(300);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(std::time::Duration::from_millis(30), peer.recv(&mut wire))
                .await
            {
                Ok(Ok(n)) => {
                    let mut plain_buf = vec![0u8; n];
                    let payload_len = obfs.deobfuscate(&wire[..n], &mut plain_buf);
                    assert!(payload_len > 0, "wire packet must deobfuscate");
                    let (h, start, end) =
                        xray_transport::finalmask::salamander_gecko::decode_frame(
                            &plain_buf[..payload_len],
                        )
                        .expect("wire packet must be a valid gecko frame");
                    frames.push((h.chunk_idx, h.total_chunks, plain_buf[start..end].to_vec()));
                },
                _ => break,
            }
        }
        assert!(frames.len() >= 2, "long-header packet must be split into ≥2 wire datagrams");
        let total = frames[0].1;
        assert!(frames.iter().all(|(_, t, _)| *t == total), "all frames must share total_chunks");
        let mut idxs: Vec<u8> = frames.iter().map(|(i, _, _)| *i).collect();
        idxs.sort_unstable();
        assert_eq!(idxs, (0..total).collect::<Vec<u8>>(), "chunks must cover [0, total)");
        let mut reassembled = Vec::new();
        frames.sort_by_key(|(i, _, _)| *i);
        for (_, _, chunk) in &frames {
            reassembled.extend_from_slice(chunk);
        }
        assert_eq!(reassembled, plain, "frame-level reassembly must match original packet");

        // 短头：单 wire 包透传
        let short = b"\x40short-header".to_vec();
        try_send_to(&sock, &short, peer.local_addr().unwrap()).await;
        let n = tokio::time::timeout(std::time::Duration::from_millis(300), peer.recv(&mut wire))
            .await
            .expect("short packet not received")
            .unwrap();
        // wire = salt + XOR(plain)，长度只多 salt
        assert_eq!(n, short.len() + 8, "short header must stay a single datagram (+salt)");
    }

    #[tokio::test]
    async fn psk_mismatch_never_yields_plaintext() {
        let a = GeckoSocket::bind(
            &gecko_cfg("psk-client-side", 512, 1200),
            "127.0.0.1:0".parse().unwrap(),
            &Default::default(),
        )
        .await
        .unwrap();
        let b = GeckoSocket::bind(
            &gecko_cfg("psk-server-side", 512, 1200),
            "127.0.0.1:0".parse().unwrap(),
            &Default::default(),
        )
        .await
        .unwrap();

        let plain = b"\x40top-secret-payload-must-not-leak";
        try_send_to(&a, plain, b.local_addr().unwrap()).await;

        let mut buf = vec![0u8; 64 * 1024];
        // 错 PSK：解出的垃圾可能透传（短头形态）或被当分片丢弃——都不应还原明文
        if let Some((n, _)) = poll_one(&b, &mut buf).await {
            assert_ne!(&buf[..n], &plain[..], "mismatched PSK must not yield plaintext");
        }
    }

    /// 按脚本返结果的假收包源；脚本耗尽后返终态错误让 `recv_loop` 退出。
    struct ScriptedSource {
        script: Mutex<VecDeque<io::Result<(usize, SocketAddr)>>>,
        calls: AtomicUsize,
    }

    impl ScriptedSource {
        fn new(script: Vec<io::Result<(usize, SocketAddr)>>) -> Self {
            Self { script: Mutex::new(script.into()), calls: AtomicUsize::new(0) }
        }
    }

    impl RecvSource for ScriptedSource {
        async fn recv_datagram(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            match self.script.lock().pop_front() {
                Some(Ok((n, addr))) => {
                    buf[..n].fill(0xAB);
                    Ok((n, addr))
                },
                Some(other) => other,
                None => Err(io::Error::from(io::ErrorKind::NotConnected)),
            }
        }
    }

    /// WouldBlock 不是终态：继续收下一包，包照常送达（修前 `Err(_) => break` 直接退 driver）。
    #[tokio::test]
    async fn recv_loop_retries_would_block() {
        let addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let src = ScriptedSource::new(vec![
            Err(io::Error::from(io::ErrorKind::WouldBlock)),
            Ok((4, addr)),
        ]);
        let (tx, mut rx) = mpsc::channel::<io::Result<(Bytes, SocketAddr)>>(8);
        let (_closed_tx, mut closed_rx) = watch::channel(());
        let dropped = AtomicU64::new(0);

        recv_loop(&src, &tx, &mut closed_rx, &dropped).await;

        let (pkt, got_addr) = rx.try_recv().expect("WouldBlock 后仍须继续收包").unwrap();
        assert_eq!(got_addr, addr);
        assert_eq!(pkt.as_ref(), &[0xAB; 4]);
        assert_eq!(src.calls.load(Ordering::SeqCst), 3, "WouldBlock 后必须再读一次");
    }

    /// 终态 socket 错误经 channel 原样交给 poll_recv（kind 保留），且只读一次不自旋。
    #[tokio::test]
    async fn recv_loop_propagates_terminal_error() {
        let src = ScriptedSource::new(vec![Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "injected",
        ))]);
        let (tx, mut rx) = mpsc::channel::<io::Result<(Bytes, SocketAddr)>>(8);
        let (_closed_tx, mut closed_rx) = watch::channel(());
        let dropped = AtomicU64::new(0);

        recv_loop(&src, &tx, &mut closed_rx, &dropped).await;

        let err = rx.try_recv().expect("终态错误必须交给 poll_recv").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset, "错误 kind 必须保留");
        assert_eq!(src.calls.load(Ordering::SeqCst), 1, "终态错误不得重试");
    }

    /// poll_recv 把 driver 上报的 socket 错误原样上抛（不折成"closed"）。
    #[tokio::test]
    async fn poll_recv_propagates_driver_error() {
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (send_tx, _send_rx) = mpsc::channel(1);
        let (recv_tx, recv_rx) = mpsc::channel::<io::Result<(Bytes, SocketAddr)>>(1);
        recv_tx.try_send(Err(io::Error::new(io::ErrorKind::ConnectionReset, "injected"))).unwrap();
        let (_closed_tx, _closed_rx) = watch::channel(());
        let sock = GeckoSocket {
            io: udp,
            send_tx,
            recv_rx: Mutex::new(recv_rx),
            dropped: Arc::new(AtomicU64::new(0)),
            _closed_tx,
        };

        let mut buf = vec![0u8; 1500];
        let mut iovs = [IoSliceMut::new(&mut buf)];
        let mut metas = [RecvMeta::default()];
        let mut cx = noop_cx();
        match sock.poll_recv(&mut cx, &mut iovs, &mut metas) {
            Poll::Ready(Err(e)) => {
                assert_eq!(e.kind(), io::ErrorKind::ConnectionReset, "错误 kind 必须保留")
            },
            other => panic!("期望 Ready(Err)，实际 {other:?}"),
        }
    }

    /// 按脚本返结果的假发包 sink；脚本耗尽后返 Ok（循环由队列关闭退出）。
    struct ScriptedSink {
        script: Mutex<VecDeque<io::Result<usize>>>,
        calls: AtomicUsize,
    }

    impl ScriptedSink {
        fn new(script: Vec<io::Result<usize>>) -> Self {
            Self { script: Mutex::new(script.into()), calls: AtomicUsize::new(0) }
        }
    }

    impl SendSink for ScriptedSink {
        async fn send_datagram(&self, _buf: &[u8], _addr: SocketAddr) -> io::Result<usize> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.script.lock().pop_front().unwrap_or(Ok(0))
        }
    }

    /// 发送失败不得中止 driver（UDP/QUIC 丢包语义：后续包照发），且必须 WARN 留痕
    /// 带 kind/原因/累计失败数——修前 `let _ = conn.send_to(...)` 把错误整个吞掉，
    /// 连接只能停等到 idle 超时且零线索。成功的包不计入失败数。
    #[tokio::test]
    async fn send_loop_logs_error_kind_and_keeps_sending() {
        let addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let (_guard, logs) = crate::test_log::capture();
        let sink = ScriptedSink::new(vec![
            Err(io::Error::new(io::ErrorKind::ConnectionReset, "injected send failure")),
            Ok(2),
        ]);
        let (tx, rx) = mpsc::channel::<(Bytes, SocketAddr)>(8);
        tx.send((Bytes::from_static(b"aa"), addr)).await.unwrap();
        tx.send((Bytes::from_static(b"bb"), addr)).await.unwrap();
        drop(tx); // 队列归零 ⇒ 循环退出
        let (_closed_tx, mut closed_rx) = watch::channel(());

        send_loop(&sink, rx, &mut closed_rx).await;

        assert_eq!(
            sink.calls.load(Ordering::SeqCst),
            2,
            "错误后必须继续消费下一包（不得中止 driver）"
        );
        let got = logs.lines();
        let traces: Vec<&str> =
            got.iter().filter(|m| m.contains("gecko send failed")).map(String::as_str).collect();
        assert_eq!(traces.len(), 1, "恰一条留痕（成功的第二包不计入失败数），实际: {got:?}");
        assert!(
            traces[0].starts_with("WARN")
                && traces[0].contains("ConnectionReset")
                && traces[0].contains("injected send failure")
                && traces[0].contains("failures=1"),
            "发送失败必须 WARN 留痕且带 kind/原因/累计失败数，实际: {:?}",
            traces[0]
        );
    }

    /// 逐包失败的留痕按 2 的幂次限频（第 1、2、4、… 次失败各一条）：socket 坏死后
    /// 每包都失败，不限频即 WARN 洪水。N=100 ⇒ ⌊log2(100)⌋+1 = 7 条，`failures=`
    /// 恰为 1..64 的 2 的幂；包仍逐个尝试、driver 不中止。
    #[tokio::test]
    async fn send_loop_failure_traces_are_power_of_two_rate_limited() {
        const FAILURES: u64 = 100;
        let addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let (_guard, logs) = crate::test_log::capture();
        let sink = ScriptedSink::new(
            (0..FAILURES)
                .map(|_| Err(io::Error::new(io::ErrorKind::ConnectionReset, "injected")))
                .collect(),
        );
        let (tx, rx) = mpsc::channel::<(Bytes, SocketAddr)>(8);
        let (_closed_tx, mut closed_rx) = watch::channel(());
        // 入队与 driver 同线程并发推进（不 spawn：日志捕获是线程局部的）。发送端在块尾
        // 显式 drop：join! 不释放已完成的 future，`tx` 不归零则 `recv()` 永不返回 None。
        let enqueue = async move {
            for _ in 0..FAILURES {
                tx.send((Bytes::from_static(b"aa"), addr)).await.unwrap();
            }
            drop(tx);
        };

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(send_loop(&sink, rx, &mut closed_rx), enqueue);
        })
        .await
        .expect("driver 必须在发送端归零后退出（5s 未退 = 挂死）");

        assert_eq!(
            sink.calls.load(Ordering::SeqCst),
            FAILURES as usize,
            "每个包都必须尝试发送（不得中止 driver）"
        );
        let got = logs.lines();
        let traces: Vec<&str> =
            got.iter().filter(|m| m.contains("gecko send failed")).map(String::as_str).collect();
        // 条数直接数留痕行（不依赖 `failures=` 字段）：不限频时这里是 100。
        assert_eq!(traces.len(), FAILURES.ilog2() as usize + 1, "留痕条数 = ⌊log2(N)⌋+1");
        assert!(traces.iter().all(|m| m.starts_with("WARN")), "级别必须为 WARN，实际: {got:?}");
        let counts: Vec<u64> = traces
            .iter()
            .filter_map(|m| m.split("failures=").nth(1))
            .filter_map(|tail| tail.split_whitespace().next())
            .filter_map(|n| n.parse().ok())
            .collect();
        let expected: Vec<u64> = (0..=FAILURES.ilog2()).map(|k| 1 << k).collect();
        assert_eq!(counts, expected, "只在第 1、2、4、… 次失败留痕（failures= 为累计失败数）");
    }

    /// 首个 send 永久挂起的 sink（GH #235：在途 send 阻塞时 drop owner 必须能取消）。
    struct BlockingSink {
        entered: Arc<tokio::sync::Notify>,
    }

    impl SendSink for BlockingSink {
        async fn send_datagram(&self, _buf: &[u8], _addr: SocketAddr) -> io::Result<usize> {
            self.entered.notify_one();
            std::future::pending::<io::Result<usize>>().await
        }
    }

    /// GH #235：socket owner 全 drop 时发送 driver 立即退出，即使阻塞在 send_to 上。
    #[tokio::test]
    async fn send_loop_cancelled_while_send_blocked() {
        let addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let entered = Arc::new(tokio::sync::Notify::new());
        let sink = BlockingSink { entered: Arc::clone(&entered) };
        let (tx, rx) = mpsc::channel::<(Bytes, SocketAddr)>(8);
        tx.try_send((Bytes::from_static(b"aa"), addr)).unwrap();
        let (closed_tx, mut closed_rx) = watch::channel(());

        let drive = tokio::spawn(async move { send_loop(&sink, rx, &mut closed_rx).await });
        entered.notified().await; // driver 已阻塞在 send 上
        drop(closed_tx); // 最后一个 socket owner 退出

        tokio::time::timeout(std::time::Duration::from_secs(1), drive)
            .await
            .expect("close 后发送 driver 必须退出（不得拖着 socket 无限期阻塞）")
            .expect("driver task");
    }

    /// GH #235 关停策略：close 时不 drain，丢弃排队包并留痕丢弃数（在途 1 + 排队 3）。
    #[tokio::test]
    async fn send_loop_discards_queued_packets_on_close() {
        let addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let (_guard, logs) = crate::test_log::capture();
        let entered = Arc::new(tokio::sync::Notify::new());
        let sink = BlockingSink { entered: Arc::clone(&entered) };
        let (tx, rx) = mpsc::channel::<(Bytes, SocketAddr)>(8);
        for _ in 0..4 {
            tx.try_send((Bytes::from_static(b"aa"), addr)).unwrap();
        }
        let (closed_tx, mut closed_rx) = watch::channel(());

        let close = async move {
            entered.notified().await; // driver 吞掉首包并阻塞在 send 上
            drop(closed_tx);
        };
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            tokio::join!(send_loop(&sink, rx, &mut closed_rx), close);
        })
        .await
        .expect("close 后 send_loop 必须退出");

        let got = logs.lines();
        let trace = got
            .iter()
            .find(|m| m.contains("gecko send driver closed"))
            .unwrap_or_else(|| panic!("关停丢弃必须留痕，实际: {got:?}"));
        assert!(trace.contains("dropped=4"), "丢弃数 = 在途 1 + 排队 3，实际: {trace}");
    }
}
