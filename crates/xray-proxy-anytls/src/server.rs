//! AnyTLS 服务端实现——loopback 直连 + dispatcher 接入两种模式。
//!
//! 协议要求：服务端接到新 session 后，从 session 首帧读 SOCKS5 目标地址：
//! - `dispatch = Some(h)`：构造 Destination + Link → `h.dispatch(&dest, link)`
//!   （reader=InitialedReader{consumed}+SessionReader, writer=SessionWriter）。
//! - `dispatch = None`：直连 TCP（仅 loopback 测试）。
//!
//! 桥接策略：Session 仅暴露 `async fn read/write(&self, ...)`，非 `AsyncRead`
//! trait；Link 直挂 `crate::session_io` 的在途-future 适配器（无中转任务、
//! 无 duplex 环，每方向 1 次 scratch 拷贝）。
//!
//! 见 bd Xray-core-rust-dax。

use std::{
    net::SocketAddr,
    sync::{Arc, LazyLock},
};

use anytls::{
    AsyncReadWrite,
    core::{Command, Frame},
    proxy::session::{DEFAULT_SID, Session, new_server_session},
    runtime::DefaultPaddingFactory,
};
use sha2::{Digest, Sha256};
use skeleton_infra::fx::{FxScope, ShutdownReport, Spawned};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use xray_app_dispatcher::{DispatchHandler, udp_session::XudpWireConn};
use xray_buf::io::{new_reader, new_writer};
use xray_common::{
    net::{address::Address as XAddress, destination::Destination, network::Network, port::Port},
    padding::validate_padding_len,
};
use xray_frame::LogFacade;
// 入站 TLS acceptor 后端二选一（rustls / btls，bd ozgh9）：握手与后续读都走
// `InboundTlsStream` 的统一访问器，本文件不再直接摸 rustls 类型。
use xray_tls::inbound_acceptor::{InboundTlsAcceptor, InboundTlsStream};
use xray_transport::link::Link;

use crate::{
    error::Result,
    session_io::{SessionReader, SessionWriter},
    socks::SocksAddr,
};

/// mock server 诊断门面（nn8os 2b 同型处置：tracing 宏 → LogFacade——本项目
/// 工具链上 `disallowed_macros` 对 proc-macro 不认任何 allow（fn/stmt/文件顶
/// 三形态实测无效），迁移为唯一关红路径。域 = "anytls"，target
/// `xray_frame::anytls` + mask_secrets。只在握手/认证/桥接错误与超时分支发射
/// （mock 面，非逐包稳态；pump 循环外取一次引用，坑约束⑫）。
static SERVER_LOG: LazyLock<LogFacade> = LazyLock::new(|| LogFacade::new("anytls", vec![]));

/// 服务端握手/首包限时（绝对 deadline，从 accept 起算，覆盖 TLS 握手、认证帧
/// 读取、session 启动及 SOCKS5 target 首包）。对齐 policy `Timeouts.Handshake`
/// （Go SessionDefault 60s 同源）。
///
/// 测试构建与生产同值，**不**在 `cfg(test)` 下缩水（bd 2oun8；29wt2 实证机理）：
/// 缩水后预算无余量，线程停顿或慢 CPU 即越界 ⇒ 对端以超时拆连接、本端读到
/// ConnectionReset。需要短限时的用例经 `AnytlsMockServer::start_with_deadline`
/// 显式注入，不动默认值。
fn handshake_timeout() -> std::time::Duration {
    xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT
}

/// 认证帧 padding0 长度上限（16 KiB − 34B 认证头 = 16350）。
///
/// Go 参考实现无显式常量，有效上界来自首包缓冲：anytls-go
/// `cmd/server/inbound_tcp.go`（`handleTcpConnection`）`buf.NewPacket()` 单次
/// `ReadOnceFrom` 读入（容量 = sing `common/buf/buffer_standard.go` 的
/// `UDPBufferSize`，standard build 16 KiB），先读 32B password sha256 + 2B
/// padding0_len 再 `ReadBytes(paddingLen)`，任何一段超出已缓冲内容即 `io.EOF`
/// → fallback 拒连。即 Go 侧有效上界 = 16384 − 34 = 16350（sing
/// `with_low_memory` build 的 4096 更小，不取），客户端声明 16351..=16384 必被
/// Go 拒。Rust 侧读法不同（read_exact 跨段攒），此处按「客户端可声明上限」
/// 对齐同一判定值。
const MAX_PADDING0_LEN: usize = 16 * 1024 - 34;

/// 关闭时排空连接/会话任务的期限（stop 关闸 + abort 在途后的等净上限）。
/// 超时 ≠ 已终止：报告原样上交，由 handler `close` fail-visible（票 GH #601）。
const CLOSE_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

/// AnyTLS mock 服务端句柄，`stop()` 后 listener 关闭。
pub struct AnytlsMockServer {
    pub local_addr: SocketAddr,
    join: Spawned<()>,
    stop_tx: tokio::sync::oneshot::Sender<()>,
    /// 组件内自持托管 scope（B6，坑约束 5）：serve_loop/每连接/每会话任务记账，
    /// scope 随 MockServer drop 兜底 abort 在途任务（数据面 pump 同账本）。
    #[allow(dead_code)]
    // 仅经 drop glue 生效（JoinSet 随 drop abort），无直接读取——app 家族 B6 先例
    fx: Arc<FxScope>,
}

impl AnytlsMockServer {
    /// 启动 mock server。`tls_acceptor` 决定证书；listener 绑定到 `bind_addr`。
    /// `dispatch` 为 Some 时，session 内流量经 dispatcher/router 分发；为 None 时
    /// 直连 TCP（仅供 loopback 测试）。
    pub async fn start(
        bind_addr: SocketAddr,
        tls_acceptor: Arc<InboundTlsAcceptor>,
        dispatch: Option<Arc<dyn DispatchHandler>>,
    ) -> Result<Self> {
        Self::start_with_password(bind_addr, tls_acceptor, dispatch, None).await
    }

    /// 带密码校验启动（protocol.md Authentication）。
    ///
    /// TLS 握手完成后读 34 字节认证帧 `sha256(password)(32B) || padding0_len(BE u16)`，
    /// 对 `sha256(password)` 做常数时间比对（XOR 折叠，无早退分支），不匹配拒绝连接。
    /// `password` 为 None 时不校验（与既有 mock 行为一致，仅按帧格式读掉）。
    pub async fn start_with_password(
        bind_addr: SocketAddr,
        tls_acceptor: Arc<InboundTlsAcceptor>,
        dispatch: Option<Arc<dyn DispatchHandler>>,
        password: Option<&str>,
    ) -> Result<Self> {
        Self::start_with_deadline(bind_addr, tls_acceptor, dispatch, password, handshake_timeout())
            .await
    }

    /// 启动并显式指定握手/首包限时——`serve_loop` / `handle_conn` 私有链的注入缝。
    ///
    /// 生产与常规测试走 `start` / `start_with_password`，取 `handshake_timeout()`
    /// 默认值（测试构建与生产同值）；只有需要短限时的用例（静默连接超时）经此
    /// 注入——测试构建不再靠 `cfg(test)` 缩水默认值（bd 2oun8，29wt2 同族）。
    async fn start_with_deadline(
        bind_addr: SocketAddr,
        tls_acceptor: Arc<InboundTlsAcceptor>,
        dispatch: Option<Arc<dyn DispatchHandler>>,
        password: Option<&str>,
        handshake_timeout: std::time::Duration,
    ) -> Result<Self> {
        let expected_password_sha256: Option<[u8; 32]> =
            password.map(|p| Sha256::digest(p.as_bytes()).into());
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        let fx = Arc::new(FxScope::new());
        let join = fx
            .spawn_tracked(serve_loop(
                listener,
                tls_acceptor,
                dispatch,
                expected_password_sha256,
                stop_rx,
                Arc::clone(&fx),
                handshake_timeout,
            ))
            .expect("internal FxScope is never closed");
        Ok(Self { local_addr, join, stop_tx, fx })
    }

    /// 停止 server 并等待 task 结束：先停 accept 环（listener 随之释放），再关闸
    /// + abort 在途连接/会话任务并等净（票 GH #601）。
    ///
    /// 旧实现只置 stop 标志：连接任务随最后一个 `Arc<FxScope>` 归零才 abort，
    /// close 返回时可能仍存活。返回排空报告：`timed_out > 0` = 有任务未在期限内
    /// 终止（不得当作已停）。
    pub async fn stop(self) -> ShutdownReport {
        let _ = self.stop_tx.send(());
        let _ = self.join.join().await;
        self.fx.shutdown_timeout(CLOSE_DRAIN_TIMEOUT).await
    }
}

async fn serve_loop(
    listener: TcpListener,
    tls_acceptor: Arc<InboundTlsAcceptor>,
    dispatch: Option<Arc<dyn DispatchHandler>>,
    expected_password_sha256: Option<[u8; 32]>,
    mut stop_rx: tokio::sync::oneshot::Receiver<()>,
    fx: Arc<FxScope>,
    handshake_timeout: std::time::Duration,
) {
    loop {
        tokio::select! {
            _ = &mut stop_rx => break,
            res = listener.accept() => {
                let Ok((tcp, _peer)) = res else { continue };
                let tls_acceptor = tls_acceptor.clone();
                let dispatch = dispatch.clone();
                // 预制克隆传入 handle_conn：避免参数 move 与 spawn 接收者借用冲突（E0505）
                let fx_conn = Arc::clone(&fx);
                // 每连接 spawn 前先收割（bd 86i4h 阶段2）：条目不随累计连接数增长。
                xray_frame::compat::spawn_reaping(
                    &fx,
                    &SERVER_LOG,
                    "anytls conn",
                    handle_conn(
                        tcp,
                        tls_acceptor,
                        dispatch,
                        expected_password_sha256,
                        fx_conn,
                        handshake_timeout,
                    ),
                )
                .expect("internal FxScope is never closed");
            }
        }
    }
}

async fn handle_conn(
    tcp: TcpStream,
    tls_acceptor: Arc<InboundTlsAcceptor>,
    dispatch: Option<Arc<dyn DispatchHandler>>,
    expected_password_sha256: Option<[u8; 32]>,
    fx: Arc<FxScope>,
    handshake_timeout: std::time::Duration,
) {
    // socket kill 通道：anytls-rs Session 不暴露底层连接，其 terminate() 是纯
    // 本地标记（不关 TLS socket、不唤醒阻塞在 TLS read 的 recv_loop）——没有它
    // 会话 fd 永不释放（s9 压测 fd +5222/min 根因）。持有 dup 句柄，会话流结束
    // 时 shutdown 双向，驱动本端 recv_loop 退出、Arc<Session> 全量 drop、fd 关闭。
    let tcp_std = match tcp.into_std() {
        Ok(s) => s,
        Err(e) => {
            SERVER_LOG.debug(format!("anytls mock server: tcp into_std failed: {e}"));
            return;
        },
    };
    let kill_sock = match tcp_std.try_clone() {
        Ok(s) => s,
        Err(e) => {
            SERVER_LOG.debug(format!("anytls mock server: tcp try_clone failed: {e}"));
            return;
        },
    };
    if let Err(e) = tcp_std.set_nonblocking(true) {
        SERVER_LOG.debug(format!("anytls mock server: tcp set_nonblocking failed: {e}"));
        return;
    }
    let tcp = match TcpStream::from_std(tcp_std) {
        Ok(s) => s,
        Err(e) => {
            SERVER_LOG.debug(format!("anytls mock server: tcp from_std failed: {e}"));
            return;
        },
    };
    let (kill_tx, kill_rx) = tokio::sync::oneshot::channel::<()>();
    // 每连接 spawn 前先收割（bd 86i4h 阶段2）：条目不随累计连接数增长。
    xray_frame::compat::spawn_reaping(&fx, &SERVER_LOG, "anytls conn kill", async move {
        if kill_rx.await.is_ok() {
            let _ = kill_sock.shutdown(std::net::Shutdown::Both);
        }
    })
    .expect("internal FxScope is never closed");
    // 握手/首包绝对 deadline：对端 accept 后不发数据（或 TLS 后不发认证帧）时，
    // 到期关闭连接，防止静默连接永久占住任务与 fd（bd v57c）。
    // 握手 deadline 预算（bd 23vrp）：Budget 统一入口——绝对时刻（tokio Instant）
    // 不再出现在本文件，虚拟推进语义由 BudgetDeadline::timeout 保留。
    let handshake_deadline = xray_frame::deadline::Budget::tokio().deadline(handshake_timeout);
    let mut tls: InboundTlsStream<TcpStream> =
        match handshake_deadline.timeout(tls_acceptor.accept(tcp)).await {
            Ok(Ok(t)) => t,
            Ok(Err(e)) => {
                SERVER_LOG.debug(format!("anytls mock server TLS accept failed: {e}"));
                return;
            },
            Err(_) => {
                SERVER_LOG.debug(format!(
                    "anytls mock server: handshake timeout after {:?}, closing silent \
                     connection (TLS accept)",
                    handshake_timeout
                ));
                return;
            },
        };
    // 读取并校验客户端认证帧（protocol.md Authentication）：
    // `sha256(password)`(32B) || padding0 长度（BE u16）|| padding0。
    // expected 为 None 时不校验密码，但仍必须按帧格式读掉，
    // 否则 auth 字节会被 session loop 误解析为 session frame。
    let mut auth_head = [0u8; 34];
    if let Err(e) =
        handshake_deadline.timeout(tls.read_exact(&mut auth_head)).await.unwrap_or_else(|_| {
            Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "anytls auth head timeout"))
        })
    {
        SERVER_LOG.debug(format!("anytls mock server: read auth head failed: {e}"));
        return;
    }
    if let Some(expected) = expected_password_sha256 {
        // 常数时间比对（XOR 折叠，无早退分支；32B 等长由类型保证）
        let mismatch =
            auth_head[..32].iter().zip(expected.iter()).fold(0u8, |acc, (a, b)| acc | (a ^ b));
        if mismatch != 0 {
            SERVER_LOG.debug("anytls mock server: auth rejected (password mismatch)");
            return;
        }
    }
    let padding0_len = u16::from_be_bytes([auth_head[32], auth_head[33]]) as usize;
    if validate_padding_len(padding0_len as u64, MAX_PADDING0_LEN as u64).is_err() {
        SERVER_LOG.debug(format!(
            "anytls mock server: auth rejected (padding0_len {padding0_len} > max \
             {MAX_PADDING0_LEN})"
        ));
        return;
    }
    if padding0_len > 0 {
        let mut pad0 = vec![0u8; padding0_len];
        if let Err(e) =
            handshake_deadline.timeout(tls.read_exact(&mut pad0)).await.unwrap_or_else(|_| {
                Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "anytls padding0 timeout"))
            })
        {
            SERVER_LOG.debug(format!("anytls mock server: read padding0 failed: {e}"));
            return;
        }
    }
    let padding = DefaultPaddingFactory::load();
    // Fn 闭包不能 move out kill_tx：用 take 单次取出（回调单次触发由
    // anytls 单流模式的 handler_started 保护保证）。
    let kill_tx_cell = parking_lot::Mutex::new(Some(kill_tx));
    // 闭包用独立克隆：fx 本体留给下方 session_run spawn（E0382）
    let fx_session = Arc::clone(&fx);
    // 预算 deadline 非 Copy（Instant 时代靠 Copy 随 move 闭包复制）：Fn 闭包每次
    // 调用要给 handle_session 一份独立 BudgetDeadline → 捕获私有克隆、调用内再克隆。
    let handshake_deadline_for_session = handshake_deadline.clone();
    let on_new_session: Box<dyn Fn(Arc<Session>) + Send + Sync> = Box::new(move |session| {
        let dispatch = dispatch.clone();
        let kill_tx = kill_tx_cell.lock().take();
        let fx = Arc::clone(&fx_session);
        // 每 session spawn 前先收割（bd 86i4h 阶段2）。
        xray_frame::compat::spawn_reaping(
            &fx,
            &SERVER_LOG,
            "anytls session",
            handle_session(session, dispatch, kill_tx, handshake_deadline_for_session.clone()),
        )
        .expect("internal FxScope is never closed");
    });
    let session = Arc::new(
        match handshake_deadline
            .timeout(new_server_session(
                Box::new(tls) as Box<dyn AsyncReadWrite>,
                on_new_session,
                padding,
            ))
            .await
        {
            Ok(s) => s,
            Err(_) => {
                SERVER_LOG.debug(format!(
                    "anytls mock server: handshake timeout after {:?}, closing silent \
                     connection (session setup)",
                    handshake_timeout
                ));
                return;
            },
        },
    );
    if let Err(e) = handshake_deadline
        .timeout(session.ensure_started())
        .await
        .unwrap_or_else(|_| Err(std::io::Error::other("anytls ensure_started timeout")))
    {
        SERVER_LOG.debug(format!("anytls mock server: session ensure_started failed: {e}"));
        return;
    }
    // spawn run 循环——主循环结束后 session 自然清理
    let session_run = session.clone();
    // 每连接 spawn 前先收割（bd 86i4h 阶段2）。
    xray_frame::compat::spawn_reaping(&fx, &SERVER_LOG, "anytls conn run", async move {
        let _ = session_run.run().await;
    })
    .expect("internal FxScope is never closed");
}

/// 处理一个 incoming session：读 SOCKS5 target → 直连或 dispatcher 桥接。
///
/// SOCKS5 target 首包受 `first_packet_deadline` 限时（与握手段共用的绝对
/// deadline）：对端认证通过后不发首包，到期发 FIN + shutdown 关闭连接（bd v57c）。
async fn handle_session(
    session: Arc<Session>,
    dispatch: Option<Arc<dyn DispatchHandler>>,
    kill_tx: Option<tokio::sync::oneshot::Sender<()>>,
    first_packet_deadline: xray_frame::deadline::BudgetDeadline,
) {
    // 1. 读 SOCKS5 target（首帧 application data）
    let mut buf = vec![0u8; 1024];
    let n = match first_packet_deadline.timeout(session.read(&mut buf)).await {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => {
            SERVER_LOG.debug(format!("anytls mock server: read socks5 target failed: {e}"));
            return;
        },
        Err(_) => {
            SERVER_LOG
                .debug("anytls mock server: first packet timeout, closing silent connection (deadline elapsed)");
            finish_session(&session, kill_tx).await;
            return;
        },
    };
    if n == 0 {
        SERVER_LOG.debug("anytls mock server: empty first read");
        return;
    }

    let (target, consumed) = match SocksAddr::decode(&buf[..n]) {
        Ok(v) => v,
        Err(e) => {
            SERVER_LOG.debug(format!("anytls mock server: decode socks5 failed: {e}"));
            return;
        },
    };

    // UoT v2（bd yfcnr）：magic 目标 = UDP-over-TCP 会话，不是可解析的域名。
    // 旧实现把它当域名交给 dispatcher 解析 → 必失败（UDP 面全废）。
    if let SocksAddr::Domain(host, _) = &target {
        if host == crate::uot::LEGACY_MAGIC_ADDRESS {
            // v1 wire **没有** Request 头（sing `uot/server.go` 只在 version==2
            // 读 Request），按 v2 解析会把首帧长度前缀当 isConnect+atyp 读成垃圾。
            SERVER_LOG.warn("anytls uot: v1 (legacy) magic unsupported, closing session");
            finish_session(&session, kill_tx).await;
            return;
        }
        if crate::uot::is_magic(host) {
            let Some(handler) = dispatch else {
                SERVER_LOG.warn("anytls uot: inbound without dispatcher cannot serve UDP");
                finish_session(&session, kill_tx).await;
                return;
            };
            serve_uot_session(session, handler, kill_tx, buf[consumed..n].to_vec()).await;
            return;
        }
    }

    if let Some(handler) = dispatch {
        // 生产路径：dispatcher/router 分发。
        // Link 直挂 session 适配器（ADR P-6）：reader 用 InitialedReader 先吐
        // 多读的 payload 再透传后续 application data；writer 直接落 session 帧。
        // 无中转任务/无 duplex 环——dispatch 返回后写入已全部入队，再统一收尾。
        let dest = socks_to_destination(&target);
        let reader = new_reader(InitialedReader::new(
            buf[consumed..n].to_vec(),
            SessionReader::new(session.clone()),
        ));
        let writer = new_writer(SessionWriter::new(session.clone()));
        let link = Link::new(reader, writer);
        handler.dispatch(&dest, link).await;
        // 按 FIN + shutdown 收尾释放会话（同 mock 直连分支）。
        finish_session(&session, kill_tx).await;
    } else {
        // mock/直连路径（loopback 测试）。
        let target_str = match &target {
            SocksAddr::Domain(h, p) => format!("{h}:{p}"),
            SocksAddr::Ipv4(a) => a.to_string(),
            SocksAddr::Ipv6(a) => a.to_string(),
        };
        let mut outbound = match TcpStream::connect(&target_str).await {
            Ok(s) => s,
            Err(e) => {
                SERVER_LOG
                    .debug(format!("anytls mock server: dial target {target_str} failed: {e}"));
                return;
            },
        };

        if n > consumed {
            if let Err(e) = outbound.write_all(&buf[consumed..n]).await {
                SERVER_LOG.debug(format!("anytls mock server: forward extra failed: {e}"));
                return;
            }
        }

        if let Err(e) = bridge(session.clone(), outbound).await {
            SERVER_LOG.debug(format!("anytls mock server: bridge ended: {e}"));
        }
        finish_session(&session, kill_tx).await;
    }
}

/// UoT v2 服务端会话：读 `Request` → 单目标 UDP dispatch。
///
/// wire（spec: sing `common/uot/conn.go`）：`[2B BE len][payload]`，isConnect=true
/// 单目标形态。内部 link 是 XUDP 帧（freedom 等消费者按帧解析），转换统一走
/// `XudpWireConn`——与客户端 [`crate::dispatcher::make_dial_fn`] 用同一个件，
/// 两侧线格式因此不会漂移。
async fn serve_uot_session(
    session: Arc<Session>,
    handler: Arc<dyn DispatchHandler>,
    kill_tx: Option<tokio::sync::oneshot::Sender<()>>,
    mut pre: Vec<u8>,
) {
    let (is_connect, uot_dest, used) = loop {
        match crate::uot::decode_request(&pre) {
            Ok(Some(v)) => break v,
            Ok(None) => {
                let mut more = vec![0u8; 512];
                match session.read(&mut more).await {
                    Ok(0) | Err(_) => {
                        SERVER_LOG.debug("anytls uot: request head EOF");
                        finish_session(&session, kill_tx).await;
                        return;
                    },
                    Ok(m) => pre.extend_from_slice(&more[..m]),
                }
            },
            Err(e) => {
                SERVER_LOG.warn(format!("anytls uot: bad request header: {e}"));
                finish_session(&session, kill_tx).await;
                return;
            },
        }
    };
    if !is_connect {
        // ponytail: 每包自带目标（cone 语义）需要逐包路由决策；本实现按单目标
        // 会话处理。要支持 cone 时改为按包目标分发（sing 的 isConnect=false 形态）。
        SERVER_LOG.warn("anytls uot: isConnect=false (per-packet destination) unsupported");
        finish_session(&session, kill_tx).await;
        return;
    }
    pre.drain(..used);

    let (xaddr, port) = match &uot_dest {
        SocksAddr::Domain(h, p) => (XAddress::Domain(h.clone()), *p),
        SocksAddr::Ipv4(a) => (XAddress::IPv4(*a.ip()), a.port()),
        SocksAddr::Ipv6(a) => (XAddress::IPv6(*a.ip()), a.port()),
    };
    let dest = Destination::new(xaddr, Port::new(port), Network::UDP);

    // 两侧用**同一个**转换器（客户端 `dispatcher.rs` 也是 `XudpWireConn`）：
    // wire `[2B len][payload]` ↔ link 的 XUDP 帧。此前服务端另套
    // `XudpUnframingReader(LengthFramedReader)` / `XudpFramingWriter(LengthFramedWriter)`
    // ——读侧把裸载荷当 XUDP 帧解析、写侧产出 `[2B len][XUDP 帧]` 双层帧，
    // 与客户端单层帧对不上（bd b5e77；spec = sing `common/uot/conn.go`）。
    let stream = tokio::io::join(
        InitialedReader::new(pre, SessionReader::new(session.clone())),
        SessionWriter::new(session.clone()),
    );
    let (rh, wh) = tokio::io::split(XudpWireConn::new(stream, dest.clone()));
    let link = Link::new(new_reader(rh), new_writer(wh));
    handler.dispatch(&dest, link).await;
    finish_session(&session, kill_tx).await;
}

/// 会话流结束收尾：按协议发 FIN + 标记本地半关，然后 shutdown 底层 TCP。
///
/// FIN 让客户端收到干净 EOF（数据先于连接关闭送达）；shutdown 驱动本端
/// recv_loop 退出 → `run()` 结束 → Arc<Session> 全量 drop → TLS fd 释放。
/// anytls-rs 的 terminate() 做不到后者（纯本地标记），单流会话里它是 fd
/// 挂死的根因（s9 压测）。
async fn finish_session(session: &Session, kill_tx: Option<tokio::sync::oneshot::Sender<()>>) {
    let _ = session.write_frame(Frame::new(Command::Fin, DEFAULT_SID)).await;
    let _ = session.mark_local_stream_closed(DEFAULT_SID).await;
    if let Some(kill_tx) = kill_tx {
        let _ = kill_tx.send(());
    }
}

/// SOCKS5 地址 → xray Destination（TCP）。
fn socks_to_destination(addr: &SocksAddr) -> Destination {
    let (xaddr, p) = match addr {
        SocksAddr::Domain(h, port) => (XAddress::Domain(h.clone()), *port),
        SocksAddr::Ipv4(a) => (XAddress::IPv4(*a.ip()), a.port()),
        SocksAddr::Ipv6(a) => (XAddress::IPv6(*a.ip()), a.port()),
    };
    Destination::new(xaddr, Port::new(p), Network::TCP)
}

/// 前缀已读字节的 reader：先吐 `initial`，再透传内层流（dispatch Link 场景）。
struct InitialedReader<R> {
    initial: std::io::Cursor<Vec<u8>>,
    inner: R,
}

impl<R> InitialedReader<R> {
    fn new(initial: Vec<u8>, inner: R) -> Self {
        Self { initial: std::io::Cursor::new(initial), inner }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for InitialedReader<R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.initial.position() < self.initial.get_ref().len() as u64 {
            let unfilled = buf.initialize_unfilled();
            let n = std::io::Read::read(&mut self.initial, unfilled)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            buf.advance(n);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

/// 双向桥接 anytls Session 与 TcpStream（mock 直连路径）。
async fn bridge(session: Arc<Session>, outbound: TcpStream) -> std::io::Result<()> {
    let (mut rd, mut wr) = outbound.into_split();
    let session_down = session.clone();
    let down = async move {
        let mut buf = vec![0u8; 8 * 1024];
        loop {
            match session_down.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => wr.write_all(&buf[..n]).await?,
                Err(e) => return Err(e),
            }
        }
        let _ = wr.shutdown().await;
        Ok::<_, std::io::Error>(())
    };
    let up = async move {
        let mut buf = vec![0u8; 8 * 1024];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    let _ = session.write(&buf[..n]).await?;
                },
                Err(e) => return Err(e),
            }
        }
        // 会话收尾（FIN + shutdown）由 handle_session::finish_session 统一执行。
        Ok::<_, std::io::Error>(())
    };
    tokio::try_join!(down, up)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    fn test_ctx() -> std::sync::Arc<xray_frame::PluginContext> {
        std::sync::Arc::new(xray_frame::PluginContext::for_plugin("anytls"))
    }
    use std::time::Duration;

    /// Go anytls-go 有效上界：sing standard build 首包缓冲 16384 − 34B 认证头。
    #[test]
    fn max_padding0_len_matches_go_effective_bound() {
        assert_eq!(super::MAX_PADDING0_LEN, 16 * 1024 - 34);
    }

    use rustls::{ClientConfig as RustlsClientConfig, ServerConfig as RustlsServerConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::client::{AnytlsClient, ClientConfig};

    /// 简单 echo TCP server（tests/loopback.rs 同款）。
    async fn start_echo_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        xray_common::testing::spawn("start-echo-server-accept", async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                xray_common::testing::spawn("start-echo-server", async move {
                    let mut buf = vec![0u8; 4096];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            },
                        }
                    }
                });
            }
        });
        addr
    }

    /// rustls 进程级 CryptoProvider：夹具内先装（幂等；同 crate `inbound.rs` /
    /// `outbound.rs` 测试夹具同款）。裸 `builder()` 依赖它——夹具不自装时用例单跑
    /// （`--exact`）即 panic，全量并行只是碰巧被别的用例先装好。
    static INIT_CRYPTO: std::sync::Once = std::sync::Once::new();

    fn init_crypto() {
        INIT_CRYPTO.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
    }

    /// rcgen 自签证书 → (server config, cert DER)。
    fn make_server_config() -> (RustlsServerConfig, Vec<u8>) {
        init_crypto();

        use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
        let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, "localhost");
        let key_pair = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let cert_der = cert.der().clone();
        let rustls_cert = rustls::pki_types::CertificateDer::from(cert_der.to_vec());
        let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der());
        let config = RustlsServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![rustls_cert], key_der.into())
            .unwrap();
        (config, cert_der.to_vec())
    }

    /// 默认限时启动（测试构建与生产同值，见 `handshake_timeout()`）。
    async fn start_server_with_password(password: Option<&str>) -> (AnytlsMockServer, Vec<u8>) {
        start_server_with(password, handshake_timeout()).await
    }

    /// 显式限时启动：`handshake_timeout` 经 `start_with_deadline` 注入 serve 私有链。
    async fn start_server_with(
        password: Option<&str>,
        handshake_timeout: Duration,
    ) -> (AnytlsMockServer, Vec<u8>) {
        let (cfg, cert_der) = make_server_config();
        let server = AnytlsMockServer::start_with_deadline(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(InboundTlsAcceptor::Rustls(Arc::new(cfg).into())),
            None,
            password,
            handshake_timeout,
        )
        .await
        .expect("start server");
        (server, cert_der)
    }

    fn make_client(
        server_addr: SocketAddr,
        password: &str,
        server_cert_der: &[u8],
    ) -> AnytlsClient {
        init_crypto();

        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(server_cert_der.to_vec().into()).unwrap();
        let tls = Arc::new(
            RustlsClientConfig::builder().with_root_certificates(root_store).with_no_client_auth(),
        );
        AnytlsClient::new(
            ClientConfig::new(server_addr.to_string(), "localhost", password, tls),
            test_ctx(),
        )
    }

    /// 对密码：认证通过，端到端 echo 完整走通。
    #[tokio::test]
    async fn correct_password_end_to_end_echo() {
        let echo = start_echo_server().await;
        let (server, cert_der) = start_server_with_password(Some("s3cret")).await;
        let client = make_client(server.local_addr, "s3cret", &cert_der);
        let mut conn =
            client.dial(&SocksAddr::from_socket(echo)).await.expect("dial with correct password");
        conn.write_all(b"ping").await.expect("write");
        let mut buf = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), conn.read_exact(&mut buf))
            .await
            .expect("read within timeout")
            .expect("echo read");
        assert_eq!(&buf, b"ping");
        client.close().await.ok();
        let _ = server.stop().await;
    }

    /// f17zu 验收④（托管实证·端到端）：dial 泵经 `ctx.spawn` 落 client 持有的
    /// FxScope（`AnytlsClient` 是 `Arc<PluginContext>` 唯一持有方）——drop client
    /// = scope drop = JoinSet abort → 泵 abort → 其 duplex server 端 drop →
    /// 存活 conn 读到 EOF。泵阻塞在字节搬运（无 EOF 诱导），scope 收割是唯一
    /// 退出路径。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dial_pump_collected_when_client_scope_drops() {
        let echo = start_echo_server().await;
        let (server, cert_der) = start_server_with_password(None).await;
        let client = make_client(server.local_addr, "", &cert_der);
        let mut conn = client.dial(&SocksAddr::from_socket(echo)).await.expect("dial");
        // 泵活性：echo 往返（迁移后行为不变）
        conn.write_all(b"ping").await.expect("write");
        let mut buf = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), conn.read_exact(&mut buf))
            .await
            .expect("read within timeout")
            .expect("echo read");
        assert_eq!(&buf, b"ping");

        // scope 关停：drop client（最后 Arc<PluginContext>）→ 泵 abort → conn EOF
        drop(client);
        let mut eof = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(5), conn.read(&mut eof))
            .await
            .expect("泵未被 FxScope 收掉（读超时挂起）")
            .expect("read after scope drop");
        assert_eq!(n, 0, "EOF = dial 泵已被 FxScope 统一收掉");
        let _ = server.stop().await;
    }

    /// 带活跃连接计数的 echo server：断言 client 流结束后服务端连接被释放。
    async fn start_tracked_echo_server() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let active_spawn = active.clone();
        xray_common::testing::spawn("start-tracked-echo-server-accept", async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                active_spawn.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let counter = active_spawn.clone();
                xray_common::testing::spawn("start-tracked-echo-server", async move {
                    let mut buf = vec![0u8; 4096];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            },
                        }
                    }
                    counter.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                });
            }
        });
        (addr, active)
    }

    /// s9 fd 泄漏回归：client 流结束（写 FIN）后，服务端 session/TLS 必须释放——
    /// echo 计数归零。修复前 terminate() 不发 FIN 不关 socket，计数永不归零。
    // nn8os 2b 残余豁免：测试耗时断言用 std 即时读数（墙钟差），非插件能力面。
    #[allow(clippy::disallowed_methods, reason = "测试耗时断言配套，非生产时钟取用")]
    #[tokio::test]
    async fn stream_close_releases_server_connection() {
        let (echo, active) = start_tracked_echo_server().await;
        let (server, cert_der) = start_server_with_password(Some("s3cret")).await;
        let client = make_client(server.local_addr, "s3cret", &cert_der);
        let mut conn = client.dial(&SocksAddr::from_socket(echo)).await.expect("dial");
        conn.write_all(b"ping").await.expect("write");
        let mut buf = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), conn.read_exact(&mut buf))
            .await
            .expect("read within timeout")
            .expect("echo read");
        assert_eq!(&buf, b"ping");
        drop(conn);

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if active.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(
            active.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "server-side echo connection must be released after client stream close"
        );
        client.close().await.ok();
        let _ = server.stop().await;
    }

    /// 错密码：认证帧比对失败，连接被拒，数据永远到不了 echo。
    #[tokio::test]
    async fn wrong_password_rejected() {
        let echo = start_echo_server().await;
        let (server, cert_der) = start_server_with_password(Some("s3cret")).await;
        let client = make_client(server.local_addr, "wrong", &cert_der);
        // 客户端侧拨号可能在本地 duplex 提前返回 Ok；断言点：数据到不了 echo
        //（读侧 EOF/错误，或 5s 内读不到回显即失败）。
        match client.dial(&SocksAddr::from_socket(echo)).await {
            Err(_) => {}, // 拨号即失败也算拒绝证据
            Ok(mut conn) => {
                let _ = conn.write_all(b"ping").await;
                let mut buf = [0u8; 4];
                match tokio::time::timeout(Duration::from_secs(5), conn.read_exact(&mut buf)).await
                {
                    Ok(Ok(n)) => {
                        assert_ne!(&buf[..n], b"ping", "wrong-password data must never be echoed")
                    },
                    Ok(Err(_)) => {}, // 服务端拒后连接断开
                    Err(_) => panic!("wrong-password connection stayed open (timeout)"),
                }
            },
        }
        client.close().await.ok();
        let _ = server.stop().await;
    }

    /// bd 8tfh：padding0_len 由客户端 u16 控制（最大 65535），超上限必须在
    /// `vec![0u8; padding0_len]` 分配前拒绝——用裸 TLS 直连绕过 AnytlsClient。
    #[tokio::test]
    async fn oversized_padding0_len_rejected() {
        let (server, cert_der) = start_server_with_password(Some("s3cret")).await;
        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(cert_der.into()).unwrap();
        let tls = Arc::new(
            RustlsClientConfig::builder().with_root_certificates(root_store).with_no_client_auth(),
        );
        let connector = tokio_rustls::TlsConnector::from(tls);
        let tcp = TcpStream::connect(server.local_addr).await.expect("tcp connect");
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls_stream = connector.connect(server_name, tcp).await.expect("tls handshake");

        // 认证帧：正确 sha256(password) + padding0_len = u16::MAX（不跟随 padding 字节）。
        let mut frame = Vec::with_capacity(34);
        frame.extend_from_slice(&Sha256::digest(b"s3cret"));
        frame.extend_from_slice(&u16::MAX.to_be_bytes());
        tls_stream.write_all(&frame).await.expect("write auth head");

        // 断言点：服务端在上限校验处直接丢弃连接，不等 65535 字节 padding。
        let mut buf = [0u8; 1];
        match tokio::time::timeout(Duration::from_secs(2), tls_stream.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {}, // EOF / 连接重置 = 拒绝
            Ok(Ok(n)) => panic!("server sent {n} byte(s) instead of dropping the connection"),
            Err(_) => panic!("oversized padding0_len connection stayed open (2s timeout)"),
        }
        let _ = server.stop().await;
    }

    /// bd 2oun8 防回潮：测试构建的握手限时默认值与生产同值。`cfg(test)` 下缩到
    /// 100ms 会让预算无余量——线程停顿或慢 CPU 即越界，对端以超时拆连接、本端读到
    /// ConnectionReset（29wt2 实证机理）。短限时只允许经显式注入口传入。
    #[test]
    fn handshake_timeout_default_is_not_shrunk_in_test_build() {
        assert_eq!(super::handshake_timeout(), xray_features::policy::DEFAULT_HANDSHAKE_TIMEOUT);
    }

    /// bd v57c：TLS 握手完成后不发认证帧（静默对端）→ 服务端握手限时到期
    /// 关闭连接，客户端读到 EOF/RST，连接不永久挂起。限时经 `start_server_with`
    /// 显式注入 100ms（bd 2oun8：测试构建默认值与生产同为 60s，不缩水）。
    // nn8os 2b 残余豁免：测试耗时断言用 std 即时读数（墙钟差），非插件能力面。
    #[allow(clippy::disallowed_methods, reason = "测试耗时断言配套，非生产时钟取用")]
    #[tokio::test]
    async fn server_closes_connection_after_first_packet_timeout() {
        let (server, cert_der) =
            start_server_with(Some("s3cret"), Duration::from_millis(100)).await;
        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(cert_der.into()).unwrap();
        let tls = Arc::new(
            RustlsClientConfig::builder().with_root_certificates(root_store).with_no_client_auth(),
        );
        let connector = tokio_rustls::TlsConnector::from(tls);
        let tcp = TcpStream::connect(server.local_addr).await.expect("tcp connect");
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls_stream = connector.connect(server_name, tcp).await.expect("tls handshake");

        // 故意不发认证帧，保持静默；断言服务端在限时内关闭连接。
        let started = std::time::Instant::now();
        let mut buf = [0u8; 1];
        match tokio::time::timeout(Duration::from_secs(5), tls_stream.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {}, // EOF / RST = 服务端按期关闭
            Ok(Ok(n)) => panic!("server sent {n} byte(s) instead of closing"),
            Err(_) => {
                panic!("silent connection stayed open beyond 5s (elapsed {:?})", started.elapsed())
            },
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "close must fire at the injected handshake timeout, took {:?}",
            started.elapsed()
        );
        let _ = server.stop().await;
    }
}
