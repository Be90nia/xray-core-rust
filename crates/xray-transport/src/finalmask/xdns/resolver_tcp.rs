//! # xdns TCP resolver（对应 Go `xdns/resolver_tcp.go`，v26.12.22）
//!
//! 对齐 Go 14df0738 `worker` 模型 + b813aa5f 上下文接线：
//! - `worker` 个独立 worker，每个 worker 懒拨一条 TCP 连接并在多次查询间复用；
//!   连接/读写失败即丢弃连接，下一次查询重新拨号（不立刻重试）。
//! - DNS-over-TCP framing：请求/响应均为 2 字节大端长度 + body；响应长度必须 在 `1..=4096`（0 或
//!   >4096 报 `err resp len <n>`，截断由 `read_exact` 报错）。
//! - 每个 worker 同步完成「写查询 → 读响应」后再取下一条（Go `do` 语义）； 响应经共享 channel
//!   回投客户端解码环。
//! - 关闭：Go `Close` 取消 `r.ctx` 并由 `AfterFunc` 关闭在途连接；本实现用 [`ComponentScope`] 托管
//!   worker，生命周期随 scope 收口（ADR-0004：Drop 不作中止保证，显式停机走 close/drain）。
//!
//! ## 与 Go 的差异
//!
//! 1. **拨号面**：Go 用 finalmask `MaskDialer.DialTCP`（实际 = `DialSystem` + socket
//!    settings）；Rust xdns wrap 期只拿得到 `Box<dyn UdpIo>`，无 dialer 句柄 ⇒ 同 DoH 既有差异直连
//!    `TcpStream::connect`。
//! 2. **日志限频**：Go `errors.LogErrorInner` 每条失败都打；本实现按 xdns 既有 惯例限频 WARN（首条
//!    + 每 32 条），失败仍可见。
//! 3. **超时**：与 Go `resolver_tcp.go` 一致不设单查询超时（取消/关闭靠 scope 收口；`do`
//!    阻塞读随任务取消关闭 fd）。

use std::{io, net::SocketAddr, sync::Arc};

use parking_lot::Mutex;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
};
use xray_frame::scope::ComponentScope;

/// 单个 DNS-over-TCP 响应 body 上限（Go `4096`）。
const RESPONSE_MAX: usize = 4096;
/// 查询队列容量：tokio mpsc 无 0 容量，cap=1 + `send().await` 等效 Go 无缓冲阻塞语义。
const QUEUE_CAP: usize = 1;
/// 失败日志限频窗（首条 + 每 N 条）。
const FAIL_LOG_EVERY: u64 = 32;

/// TCP resolver：`worker` 个 worker 共享一条查询队列，响应经 `resp_tx` 回投。
pub(crate) struct TcpResolver {
    tx: async_channel::Sender<Vec<u8>>,
    /// 最近一次成功拨号的对端地址（Go `setaddr` / `Addr`）。
    remote: Arc<Mutex<SocketAddr>>,
    /// worker 组托管口：生命周期由 [`ComponentScope`] 管理（显式停机走 close/drain）。
    #[allow(dead_code)]
    fx: ComponentScope,
}

impl TcpResolver {
    /// 启动 `worker` 个 worker（Go `NewTCPResolver` + `run(config.Worker)`）。
    ///
    /// Go 的 `for range worker` 对 `<= 0` 起 0 个 worker；此处同口径
    /// （`usize::try_from` 失败 → 0）。JSON 配置层已把缺省/0 归一到 32。
    pub(crate) fn new(
        addr: SocketAddr,
        worker_count: i32,
        index: usize,
        resp_tx: mpsc::Sender<(usize, Vec<u8>)>,
    ) -> io::Result<Self> {
        let (tx, rx) = async_channel::bounded::<Vec<u8>>(QUEUE_CAP);
        let remote = Arc::new(Mutex::new(SocketAddr::from(([0u8; 4], 0))));
        let fx = ComponentScope::new("xray_transport::finalmask::xdns-tcp-resolver");
        let workers = usize::try_from(worker_count).unwrap_or(0);
        for _ in 0..workers {
            let rx = rx.clone();
            let resp_tx = resp_tx.clone();
            let remote = Arc::clone(&remote);
            fx.spawn(worker(addr, index, rx, resp_tx, remote))
                .map_err(|_| io::Error::other("xdns tcp resolver spawn rejected"))?;
        }
        Ok(Self { tx, remote, fx })
    }

    /// 最近一次拨号的对端地址（Go `Addr`）；未拨号前为 `0.0.0.0:0`。
    pub(crate) fn remote_addr(&self) -> SocketAddr {
        *self.remote.lock()
    }

    /// 投递一条 DNS 查询（Go `Send`：ctx 已关直接返回，否则复制入队）。
    pub(crate) async fn send(&self, payload: &[u8]) -> io::Result<()> {
        self.tx
            .send(payload.to_vec())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "xdns: TCP resolver closed"))
    }
}

/// 单个 worker：取查询 → 复用/懒拨连接 → framing 交换 → 回投响应。
async fn worker(
    addr: SocketAddr,
    index: usize,
    rx: async_channel::Receiver<Vec<u8>>,
    resp_tx: mpsc::Sender<(usize, Vec<u8>)>,
    remote: Arc<Mutex<SocketAddr>>,
) {
    let mut conn: Option<TcpStream> = None;
    let mut wbuf: Vec<u8> = Vec::with_capacity(RESPONSE_MAX + 2);
    let mut rbuf = [0u8; RESPONSE_MAX];
    let mut failed = 0u64;
    loop {
        let Ok(payload) = rx.recv().await else { return };
        match exchange(&mut conn, addr, &payload, &mut wbuf, &mut rbuf, &remote).await {
            Ok(n) => {
                failed = 0;
                // Go `do` 在 closeCh/readCh 二选一：读端已关（client 停机）即退。
                if resp_tx.send((index, rbuf[..n].to_vec())).await.is_err() {
                    return;
                }
            },
            Err(e) => {
                failed += 1;
                if failed == 1 || failed % FAIL_LOG_EVERY == 0 {
                    crate::hot_log!(
                        tracing::Level::WARN,
                        "fails={failed} error={e} xdns: TCP resolver request failed"
                    );
                }
            },
        }
    }
}

/// 一次 DNS-over-TCP 交换（Go `read` + `do`）：成功保留连接复用，失败关闭并置空。
async fn exchange(
    conn: &mut Option<TcpStream>,
    addr: SocketAddr,
    payload: &[u8],
    wbuf: &mut Vec<u8>,
    rbuf: &mut [u8; RESPONSE_MAX],
    remote: &Mutex<SocketAddr>,
) -> io::Result<usize> {
    let mut stream = match conn.take() {
        Some(stream) => stream,
        None => {
            let stream = TcpStream::connect(addr).await.map_err(|e| {
                io::Error::new(e.kind(), format!("xdns: TCP resolver connect {addr}: {e}"))
            })?;
            if let Ok(peer) = stream.peer_addr() {
                *remote.lock() = peer;
            }
            stream
        },
    };
    let result = async {
        let len = u16::try_from(payload.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "xdns: TCP resolver query too large")
        })?;
        wbuf.clear();
        wbuf.extend_from_slice(&len.to_be_bytes());
        wbuf.extend_from_slice(payload);
        stream.write_all(wbuf.as_slice()).await?;

        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).await?;
        let n = usize::from(u16::from_be_bytes(hdr));
        // Go `read`：l == 0 || l > 4096 ⇒ errors.New("err resp len ", l)
        if n == 0 || n > rbuf.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("err resp len {n}")));
        }
        stream.read_exact(&mut rbuf[..n]).await?;
        Ok(n)
    }
    .await;
    match result {
        Ok(n) => {
            *conn = Some(stream);
            Ok(n)
        },
        Err(e) => {
            // 连接已坏：drop 即关闭（Go `c.Close(); *conn = nil`），下次查询重拨。
            drop(stream);
            Err(e)
        },
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::{net::TcpListener, sync::mpsc, time::timeout};

    use super::*;

    async fn read_frame(sock: &mut TcpStream) -> io::Result<Vec<u8>> {
        let mut hdr = [0u8; 2];
        sock.read_exact(&mut hdr).await?;
        let n = usize::from(u16::from_be_bytes(hdr));
        let mut body = vec![0u8; n];
        sock.read_exact(&mut body).await?;
        Ok(body)
    }

    async fn write_frame(sock: &mut TcpStream, body: &[u8]) {
        let len = u16::try_from(body.len()).expect("test frame fits u16");
        sock.write_all(&len.to_be_bytes()).await.expect("write len");
        sock.write_all(body).await.expect("write body");
    }

    /// 单查询：请求 framing（2B 大端长度 + body）逐字节、响应回投、对端地址记录。
    #[tokio::test]
    async fn framed_request_response_and_remote_addr() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let server_addr = listener.local_addr().expect("addr");
        let (resp_tx, mut resp_rx) = mpsc::channel(1);
        let resolver = TcpResolver::new(server_addr, 1, 3, resp_tx).expect("resolver");

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut raw = [0u8; 2 + 5];
            sock.read_exact(&mut raw).await.expect("read raw frame");
            assert_eq!(raw, [0, 5, b'q', b'u', b'e', b'r', b'y'], "2B 大端长度 + body");
            write_frame(&mut sock, b"reply").await;
            sock
        });

        resolver.send(b"query").await.expect("send");
        let (idx, body) =
            timeout(Duration::from_secs(2), resp_rx.recv()).await.expect("timeout").expect("resp");
        assert_eq!(idx, 3, "回投携带 resolver 下标");
        assert_eq!(body, b"reply");
        assert_eq!(resolver.remote_addr(), server_addr, "Go setaddr：记录 TCP 对端");
        let _sock = srv.await.expect("server task");
    }

    /// 单 worker 复用同一条 TCP 连接完成多次顺序查询（不重拨）。
    #[tokio::test]
    async fn reuses_connection_for_sequential_queries() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let server_addr = listener.local_addr().expect("addr");
        let (resp_tx, mut resp_rx) = mpsc::channel(2);
        let resolver = TcpResolver::new(server_addr, 1, 0, resp_tx).expect("resolver");

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept once");
            for want in [b"one".as_slice(), b"two".as_slice()] {
                let q = timeout(Duration::from_secs(2), read_frame(&mut sock))
                    .await
                    .expect("second query must reuse accepted conn")
                    .expect("frame");
                assert_eq!(q, want);
                write_frame(&mut sock, want).await;
            }
            sock
        });

        resolver.send(b"one").await.expect("send one");
        let (_, body) = timeout(Duration::from_secs(2), resp_rx.recv())
            .await
            .expect("timeout one")
            .expect("r1");
        assert_eq!(body, b"one");
        resolver.send(b"two").await.expect("send two");
        let (_, body) = timeout(Duration::from_secs(2), resp_rx.recv())
            .await
            .expect("timeout two")
            .expect("r2");
        assert_eq!(body, b"two");
        let _sock = srv.await.expect("server task");
    }

    /// `worker=2`：两个 worker 各拨一条连接并发在途（服务器必须同时收齐 2 条查询才应答）。
    #[tokio::test]
    async fn workers_handle_queries_concurrently() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let server_addr = listener.local_addr().expect("addr");
        let (resp_tx, mut resp_rx) = mpsc::channel(4);
        let resolver = TcpResolver::new(server_addr, 2, 1, resp_tx).expect("resolver");

        let srv = tokio::spawn(async move {
            let (mut a, _) = timeout(Duration::from_secs(2), listener.accept())
                .await
                .expect("accept a")
                .unwrap();
            let (mut b, _) = timeout(Duration::from_secs(2), listener.accept())
                .await
                .expect("accept b")
                .unwrap();
            let qa = timeout(Duration::from_secs(2), read_frame(&mut a))
                .await
                .expect("read a")
                .expect("frame a");
            let qb = timeout(Duration::from_secs(2), read_frame(&mut b))
                .await
                .expect("read b")
                .expect("frame b");
            let mut got = vec![qa.clone(), qb.clone()];
            got.sort();
            let mut want = vec![b"c1".to_vec(), b"c2".to_vec()];
            want.sort();
            assert_eq!(got, want, "两 worker 必须并发各取一条查询");
            write_frame(&mut a, b"ack-a").await;
            write_frame(&mut b, b"ack-b").await;
            (a, b)
        });

        resolver.send(b"c1").await.expect("send c1");
        resolver.send(b"c2").await.expect("send c2");
        let mut bodies = Vec::new();
        for _ in 0..2 {
            let (idx, body) =
                timeout(Duration::from_secs(2), resp_rx.recv()).await.expect("timeout").expect("r");
            assert_eq!(idx, 1);
            bodies.push(body);
        }
        bodies.sort();
        assert_eq!(bodies, vec![b"ack-a".to_vec(), b"ack-b".to_vec()], "按连接应答分别回投");
        let _conns = srv.await.expect("server task");
    }

    /// 畸形/截断响应：拒绝后关闭连接；下一次查询重新拨号恢复。
    async fn bad_response_then_recovery(bad: &'static [u8], close_after: bool) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let server_addr = listener.local_addr().expect("addr");
        let (resp_tx, mut resp_rx) = mpsc::channel(2);
        let resolver = TcpResolver::new(server_addr, 1, 0, resp_tx).expect("resolver");

        let srv = tokio::spawn(async move {
            let (mut bad_sock, _) = listener.accept().await.expect("accept bad");
            let q = timeout(Duration::from_secs(2), read_frame(&mut bad_sock))
                .await
                .expect("read bad query")
                .expect("frame");
            assert_eq!(q, b"first");
            bad_sock.write_all(bad).await.expect("write bad response");
            if close_after {
                let _ = bad_sock.shutdown().await;
            }
            drop(bad_sock);

            let (mut good_sock, _) = timeout(Duration::from_secs(2), listener.accept())
                .await
                .expect("bad response must close conn ⇒ next query redials")
                .expect("accept good");
            let q = timeout(Duration::from_secs(2), read_frame(&mut good_sock))
                .await
                .expect("read good query")
                .expect("frame");
            assert_eq!(q, b"second");
            write_frame(&mut good_sock, b"ok").await;
            good_sock
        });

        resolver.send(b"first").await.expect("send first");
        resolver.send(b"second").await.expect("send second");
        let (_, body) =
            timeout(Duration::from_secs(2), resp_rx.recv()).await.expect("timeout").expect("resp");
        assert_eq!(body, b"ok", "second query must recover after bad response");
        let _sock = srv.await.expect("server task");
    }

    #[tokio::test]
    async fn malformed_len_zero_then_recovery() {
        bad_response_then_recovery(&[0, 0], false).await;
    }

    #[tokio::test]
    async fn malformed_len_4097_then_recovery() {
        bad_response_then_recovery(&[0x10, 0x01], false).await;
    }

    #[tokio::test]
    async fn truncated_response_then_recovery() {
        bad_response_then_recovery(&[0, 10, b'a', b'b', b'c'], true).await;
    }

    /// 响应长度上界：4096 字节合法并通过。
    #[tokio::test]
    async fn max_response_len_4096_accepted() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let server_addr = listener.local_addr().expect("addr");
        let (resp_tx, mut resp_rx) = mpsc::channel(1);
        let resolver = TcpResolver::new(server_addr, 1, 0, resp_tx).expect("resolver");

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let q = read_frame(&mut sock).await.expect("frame");
            assert_eq!(q, b"big");
            write_frame(&mut sock, &vec![0xAB; RESPONSE_MAX]).await;
            sock
        });
        resolver.send(b"big").await.expect("send");
        let (_, body) =
            timeout(Duration::from_secs(2), resp_rx.recv()).await.expect("timeout").expect("resp");
        assert_eq!(body.len(), RESPONSE_MAX);
        assert!(body.iter().all(|&b| b == 0xAB));
        let _sock = srv.await.expect("server task");
    }

    /// 取消/关闭：scope 收口 ⇒ 在途读被取消，连接关闭（对端观测 EOF，不悬挂）。
    #[tokio::test]
    async fn drop_cancels_inflight_read_and_closes_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let server_addr = listener.local_addr().expect("addr");
        let (resp_tx, _resp_rx) = mpsc::channel(1);
        let resolver = TcpResolver::new(server_addr, 1, 0, resp_tx).expect("resolver");
        let (read_done_tx, read_done_rx) = tokio::sync::oneshot::channel();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let q = read_frame(&mut sock).await.expect("frame");
            assert_eq!(q, b"hang");
            let _ = read_done_tx.send(());
            let mut buf = [0u8; 1];
            let n = timeout(Duration::from_secs(3), sock.read(&mut buf))
                .await
                .expect("drop 后连接必须在 3s 内关闭")
                .expect("read EOF");
            assert_eq!(n, 0, "对端读到 EOF（连接已关闭）");
        });

        resolver.send(b"hang").await.expect("send");
        timeout(Duration::from_secs(2), read_done_rx).await.expect("server read query").unwrap();
        drop(resolver);
        timeout(Duration::from_secs(4), srv).await.expect("server task timeout").unwrap();
    }

    /// worker=0（非 JSON 配置路径的越界值）：不生成 worker；send 失败可见而非静默成功。
    #[tokio::test]
    async fn zero_worker_send_fails_visibly() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let server_addr = listener.local_addr().expect("addr");
        let (resp_tx, _resp_rx) = mpsc::channel(1);
        let resolver = TcpResolver::new(server_addr, 0, 0, resp_tx).expect("resolver");
        let err = resolver.send(b"q").await.expect_err("no worker ⇒ send 必失败可见");
        assert!(err.to_string().contains("TCP resolver closed"), "{err}");
    }
}
