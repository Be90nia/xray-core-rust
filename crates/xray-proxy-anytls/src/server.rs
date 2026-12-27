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
use skeleton_infra::fx::{ShutdownReport, Spawned};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use xray_app_dispatcher::{DispatchHandler, udp_session::XudpWireConn};
use xray_buf::io::{new_reader, new_reader_with_capacity, new_writer};
use xray_common::{
    net::{address::Address as XAddress, destination::Destination, network::Network, port::Port},
    padding::validate_padding_len,
};
use xray_frame::{
    LogFacade,
    scope::{ComponentScope, ScopeRef},
};
// 入站 TLS acceptor 后端二选一（rustls / btls，bd ozgh9）：握手与后续读都走
// `InboundTlsStream` 的统一访问器，本文件不再直接摸 rustls 类型。
use xray_tls::inbound_acceptor::{InboundTlsAcceptor, InboundTlsStream};
use xray_transport::{handshake_gate::HandshakeGate, link::Link};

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

/// 会话收尾时等 FIN（及此前排队的 PSH）写穿 TLS 的期限（GH #599/#204）。
///
/// 超时即放弃有序收尾直接 shutdown socket——对端不读（背压）时不能让会话
/// 任务永久挂住；正常路径远小于该值（单 FIN 帧 flush）。
const FINISH_FLUSH_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

/// AnyTLS mock 服务端句柄，`stop()` 后 listener 关闭。
pub struct AnytlsMockServer {
    pub local_addr: SocketAddr,
    join: Spawned<()>,
    stop_tx: tokio::sync::oneshot::Sender<()>,
    /// 组件自有账本（component 域，bd 34nb2）：serve_loop/每连接/每会话任务记账，
    /// scope 随 MockServer drop 兜底 abort 在途任务（数据面 pump 同账本）。
    fx: ComponentScope,
    /// 未认证 TLS 握手并发闸（GH #245）：每监听一份，满即 fail-fast 丢弃。
    gate: Arc<HandshakeGate>,
    /// 本监听握手闸容量（= 预算门每监听派生值，观测/账本断言用）。
    handshake_limit: usize,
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
        Self::start_with_limits(
            bind_addr,
            tls_acceptor,
            dispatch,
            password,
            handshake_timeout,
            xray_transport::handshake_gate::effective_inflight_limit(),
        )
        .await
    }

    /// 同 [`Self::start_with_deadline`]，握手闸容量显式注入（GH #245 测试缝）。
    ///
    /// 生产容量必须与预算门同源（`effective_handshake_inflight`）：预算按
    /// `listeners × 每监听在飞握手 × HANDSHAKE_TASK_EST_BYTES` 入账，闸按同一值
    /// fail-fast 才不会超卖。
    async fn start_with_limits(
        bind_addr: SocketAddr,
        tls_acceptor: Arc<InboundTlsAcceptor>,
        dispatch: Option<Arc<dyn DispatchHandler>>,
        password: Option<&str>,
        handshake_timeout: std::time::Duration,
        handshake_limit: usize,
    ) -> Result<Self> {
        let expected_password_sha256: Option<[u8; 32]> =
            password.map(|p| Sha256::digest(p.as_bytes()).into());
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        let fx = ComponentScope::new("anytls");
        let gate = HandshakeGate::new(handshake_limit);
        let Ok(join) = fx.spawn(serve_loop(
            listener,
            tls_acceptor,
            dispatch,
            expected_password_sha256,
            stop_rx,
            fx.downgrade(),
            HandshakeAdmission { timeout: handshake_timeout, gate: Arc::clone(&gate) },
        )) else {
            return Err(crate::error::AnytlsError::Protocol(
                "anytls serve loop spawn rejected".into(),
            ));
        };
        Ok(Self { local_addr, join, stop_tx, fx, gate, handshake_limit })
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
        self.fx.drain(CLOSE_DRAIN_TIMEOUT).await
    }

    /// 当前在飞握手连接数（TLS 握手 + 认证 + session 建立；GH #245 观测面）。
    #[must_use]
    pub fn handshake_active(&self) -> usize {
        self.gate.active()
    }

    /// 因握手并发达上限被 fail-fast 丢弃的累计连接数（GH #245）。
    #[must_use]
    pub fn handshake_rejected(&self) -> u64 {
        self.gate.rejected()
    }

    /// 每监听握手并发上限（预算门派生值；账本断言与运维读数用）。
    #[must_use]
    pub fn handshake_limit(&self) -> usize {
        self.handshake_limit
    }
}

/// accept 环的握手限时 + 并发闸（成组传入：单函数参数过多触发 clippy）。
struct HandshakeAdmission {
    timeout: std::time::Duration,
    gate: Arc<HandshakeGate>,
}

async fn serve_loop(
    listener: TcpListener,
    tls_acceptor: Arc<InboundTlsAcceptor>,
    dispatch: Option<Arc<dyn DispatchHandler>>,
    expected_password_sha256: Option<[u8; 32]>,
    mut stop_rx: tokio::sync::oneshot::Receiver<()>,
    conns: ScopeRef,
    admission: HandshakeAdmission,
) {
    loop {
        tokio::select! {
            _ = &mut stop_rx => break,
            res = listener.accept() => {
                let Ok((tcp, _peer)) = res else { continue };
                // GH #245：未认证 TLS 握手并发闸。满即 fail-fast 丢弃（不排队：
                // 半开连接的 socket/任务内存不随 accept 速率线性涨）。TLS 握手
                // 仍受 handle_conn 内的绝对 deadline 约束，本闸只封并发数。
                let Some(permit) = admission.gate.try_admit() else {
                    admission.gate.record_reject("anytls");
                    drop(tcp); // 对端立即见 FIN/RST
                    continue;
                };
                let tls_acceptor = tls_acceptor.clone();
                let dispatch = dispatch.clone();
                let conns_conn = conns.clone();
                let handshake_timeout = admission.timeout;
                // 每连接任务归 component 域（ScopeRef 弱句柄）。
                if conns
                    .spawn(handle_conn(
                        tcp,
                        tls_acceptor,
                        dispatch,
                        expected_password_sha256,
                        conns_conn,
                        handshake_timeout,
                        permit,
                    ))
                    .is_err()
                {
                    continue;
                }
            }
        }
    }
}

async fn handle_conn(
    tcp: TcpStream,
    tls_acceptor: Arc<InboundTlsAcceptor>,
    dispatch: Option<Arc<dyn DispatchHandler>>,
    expected_password_sha256: Option<[u8; 32]>,
    conns: ScopeRef,
    handshake_timeout: std::time::Duration,
    // 握手闸许可：随本任务终局（成功/失败/取消/abort）自动归还，无需手工 release。
    _permit: tokio::sync::OwnedSemaphorePermit,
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
    // kill 任务归 component 域；拒发则直接收尾本连接。
    if conns
        .spawn(async move {
            if kill_rx.await.is_ok() {
                let _ = kill_sock.shutdown(std::net::Shutdown::Both);
            }
        })
        .is_err()
    {
        return;
    }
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
    // 闭包用独立克隆：conns 本体留给下方 session_run spawn
    let conns_session = conns.clone();
    // 预算 deadline 非 Copy（Instant 时代靠 Copy 随 move 闭包复制）：Fn 闭包每次
    // 调用要给 handle_session 一份独立 BudgetDeadline → 捕获私有克隆、调用内再克隆。
    let handshake_deadline_for_session = handshake_deadline.clone();
    let on_new_session: Box<dyn Fn(Arc<Session>) + Send + Sync> = Box::new(move |session| {
        let dispatch = dispatch.clone();
        let kill_tx = kill_tx_cell.lock().take();
        // 每 session 任务归 component 域。
        let _ = conns_session.spawn(handle_session(
            session,
            dispatch,
            kill_tx,
            handshake_deadline_for_session.clone(),
        ));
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
    // run 循环任务归 component 域；run 未起则本连接直接收尾（session 随 drop 清理）。
    let _ = conns.spawn(async move {
        let _ = session_run.run().await;
    });
}

/// 碎片化累积 SOCKS5 目标地址再解码（GH #598）。
///
/// `Session::read` 是流式读，首包可能只含地址前缀（例如上半截 ATYP+域名）；
/// 单次解码把半截地址当完整 → 合法流被拒。此处逐段累积到
/// [`SocksAddr::decode_prefix`] 报告完整再解码，**全部累积受同一绝对 deadline**
/// （不按片段重置）。返回 (地址, 地址消耗字节, 累积缓冲, 有效字节数)——缓冲中
/// consumed 之后的字节是跟随地址的初始应用载荷（dispatch 路径继续消费）。
async fn read_socks_addr_accum<R: AsyncRead + Unpin>(
    reader: &mut R,
    deadline: xray_frame::deadline::BudgetDeadline,
) -> std::io::Result<(SocksAddr, usize, Vec<u8>, usize)> {
    let mut buf = vec![0u8; 1024];
    let mut n = 0usize;
    loop {
        match deadline.timeout(reader.read(&mut buf[n..])).await {
            Ok(Ok(0)) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "socks5 target stream EOF",
                ));
            },
            Ok(Ok(m)) => n += m,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "socks5 target deadline elapsed",
                ));
            },
        }
        match SocksAddr::decode_prefix(&buf[..n]) {
            Ok(Some((addr, consumed))) => return Ok((addr, consumed, buf, n)),
            Ok(None) => continue,
            Err(e) => return Err(std::io::Error::other(format!("decode socks5 failed: {e}"))),
        }
    }
}

/// 累积 UoT `Request` 头（GH #600）：初始 Request 读取受同一绝对握手 deadline。
///
/// Request（`[1B isConnect][SOCKS addr]`）可能跨多个 PSH 帧到达；EOF 与超时都
/// 上抛（调用方走 FIN + kill 清理）。返回 (isConnect, 目标, Request 消耗字节,
/// 累积缓冲)——缓冲中 used 之后的字节是跟随 Request 的初始数据载荷。
async fn read_uot_request<R: AsyncRead + Unpin>(
    reader: &mut R,
    deadline: xray_frame::deadline::BudgetDeadline,
) -> std::io::Result<(bool, SocksAddr, usize, Vec<u8>)> {
    let mut pre = Vec::new();
    loop {
        match crate::uot::decode_request(&pre) {
            Ok(Some((is_connect, dest, used))) => return Ok((is_connect, dest, used, pre)),
            Ok(None) => {
                let mut more = vec![0u8; 512];
                match deadline.timeout(reader.read(&mut more)).await {
                    Ok(Ok(0)) => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "uot request head EOF",
                        ));
                    },
                    Ok(Ok(m)) => pre.extend_from_slice(&more[..m]),
                    Ok(Err(e)) => return Err(e),
                    Err(_) => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "uot request head deadline elapsed",
                        ));
                    },
                }
            },
            Err(e) => return Err(std::io::Error::other(format!("bad uot request header: {e}"))),
        }
    }
}

/// 处理一个 incoming session：读 SOCKS5 target → 直连或 dispatcher 桥接。
///
/// SOCKS5 target 首包受 `first_packet_deadline` 限时（与握手段共用的绝对
/// deadline）：对端认证通过后不发首包，到期发 FIN + shutdown 关闭连接（bd v57c）。
///
/// GH #599：**每条退出路径都收尾**——主体拆入 [`run_session`]，无论从哪个分支
/// （首包超时 / 首包读错 / EOF / 畸形目标 / 直连失败 / 额外载荷写失败 / 正常
/// 完成）返回，本函数都恰好调用一次 [`finish_session`]（FIN + 本地半关 +
/// shutdown socket）。旧实现若干早退分支只 drop `kill_tx`，而 kill 任务仅收到
/// 信号才 shutdown ⇒ 流留在 session 表里且 TLS fd 不释放。
async fn handle_session(
    session: Arc<Session>,
    dispatch: Option<Arc<dyn DispatchHandler>>,
    kill_tx: Option<tokio::sync::oneshot::Sender<()>>,
    first_packet_deadline: xray_frame::deadline::BudgetDeadline,
) {
    run_session(session.clone(), dispatch, first_packet_deadline).await;
    finish_session(&session, kill_tx).await;
}

/// [`handle_session`] 的主体：只做读与分发，收尾统一由调用方执行（GH #599）。
async fn run_session(
    session: Arc<Session>,
    dispatch: Option<Arc<dyn DispatchHandler>>,
    first_packet_deadline: xray_frame::deadline::BudgetDeadline,
) {
    // 1. 读 SOCKS5 target（首帧 application data）——碎片化累积再解码（GH #598）。
    let mut session_reader = SessionReader::new(session.clone());
    let (target, consumed, buf, n) =
        match read_socks_addr_accum(&mut session_reader, first_packet_deadline.clone()).await {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                SERVER_LOG.debug(
                    "anytls mock server: first packet timeout, closing silent connection \
                     (deadline elapsed)",
                );
                return;
            },
            Err(e) => {
                SERVER_LOG.debug(format!("anytls mock server: read socks5 target failed: {e}"));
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
            return;
        }
        if crate::uot::is_magic(host) {
            let Some(handler) = dispatch else {
                SERVER_LOG.warn("anytls uot: inbound without dispatcher cannot serve UDP");
                return;
            };
            // session 管道单读者纪律：首包 reader（可能带在途 future/scratch
            // 遗留）必须原样移交，禁再开新 reader（双读者 = 数据被吞/挂死）。
            serve_uot_session(
                session.clone(),
                session_reader,
                handler,
                first_packet_deadline,
                buf[consumed..n].to_vec(),
            )
            .await;
            return;
        }
    }

    if let Some(handler) = dispatch {
        // 生产路径：dispatcher/router 分发。
        // Link 直挂 session 适配器（ADR P-6）：reader 用 InitialedReader 先吐
        // 多读的 payload 再透传后续 application data；writer 直接落 session 帧。
        // 无中转任务/无 duplex 环——dispatch 返回后写入已全部入队，再统一收尾。
        let dest = socks_to_destination(&target);
        // 读窗接线（F3 同型）：dispatch Link 读腿给 64KiB 批容量——
        // `SessionReader` 排水循环在 8KiB 帧到达节奏下一次 poll 凑满一批，
        // 配对出站写腿按批写。wire 上帧边界与填充零变化。
        // session 管道单读者纪律：首包 reader 原样进 Link（排水循环会在槽内
        // 留在途 future/scratch 遗留，换新 reader = 双读者 + 丢已读字节）。
        let reader = new_reader_with_capacity(
            InitialedReader::new(buf[consumed..n].to_vec(), session_reader),
            crate::READ_WINDOW,
        );
        let writer = new_writer(SessionWriter::new(session.clone()));
        let link = Link::new(reader, writer);
        handler.dispatch(&dest, link).await;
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

        if let Err(e) = bridge(session.clone(), session_reader, outbound).await {
            SERVER_LOG.debug(format!("anytls mock server: bridge ended: {e}"));
        }
    }
}

/// UoT v2 服务端会话：读 `Request` → 单目标 UDP dispatch。
///
/// wire（spec: sing `common/uot/conn.go`）：`[2B BE len][payload]`，isConnect=true
/// 单目标形态。内部 link 是 XUDP 帧（freedom 等消费者按帧解析），转换统一走
/// `XudpWireConn`——与客户端 [`crate::dispatcher::make_dial_fn`] 用同一个件，
/// 两侧线格式因此不会漂移。
///
/// GH #599：本函数**不做收尾**——任何分支返回后由 [`handle_session`] 统一
/// `finish_session`（FIN 恰好一次，不重复发帧）。
async fn serve_uot_session(
    session: Arc<Session>,
    mut session_reader: SessionReader,
    handler: Arc<dyn DispatchHandler>,
    first_packet_deadline: xray_frame::deadline::BudgetDeadline,
    mut pre: Vec<u8>,
) {
    // 初始 Request 读取受同一绝对握手 deadline（GH #600）：半截 Request 不再无限
    // 占住会话任务；EOF/超时同样由调用方统一收尾。
    // 单读者纪律：head 借用首包 reader，读完归还（作用域结束），后续 join 继续
    // 用同一个 reader——排水循环的在途 future/scratch 遗留不允许换宿主。
    let (is_connect, uot_dest, used, pre_full) = {
        let mut head = InitialedReader::new(std::mem::take(&mut pre), &mut session_reader);
        match read_uot_request(&mut head, first_packet_deadline).await {
            Ok(v) => v,
            Err(e) => {
                SERVER_LOG.debug(format!("anytls uot: request head EOF or deadline elapsed: {e}"));
                return;
            },
        }
    };
    if !is_connect {
        // ponytail: 每包自带目标（cone 语义）需要逐包路由决策；本实现按单目标
        // 会话处理。要支持 cone 时改为按包目标分发（sing 的 isConnect=false 形态）。
        SERVER_LOG.warn("anytls uot: isConnect=false (per-packet destination) unsupported");
        return;
    }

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
    // Request 头之后的字节（可能已随 Request 一起被读到，见 pre_full）先吐
    // 再透传 session 流。
    let stream = tokio::io::join(
        InitialedReader::new(pre_full[used..].to_vec(), session_reader),
        SessionWriter::new(session.clone()),
    );
    let (rh, wh) = tokio::io::split(XudpWireConn::new(stream, dest.clone()));
    let link = Link::new(new_reader(rh), new_writer(wh));
    handler.dispatch(&dest, link).await;
}

/// 会话流结束收尾：按协议发 FIN + 标记本地半关，然后 shutdown 底层 TCP。
///
/// FIN 让客户端收到干净 EOF（数据先于连接关闭送达）；shutdown 驱动本端
/// recv_loop 退出 → `run()` 结束 → Arc<Session> 全量 drop → TLS fd 释放。
/// anytls-rs 的 terminate() 做不到后者（纯本地标记），单流会话里它是 fd
/// 挂死的根因（s9 压测）。
///
/// **写穿有序**：FIN 走 `write_frame_sync`（等 writer task 写+flush 完才返回），
/// 否则紧接的 socket shutdown 会截断仍在发送队列里的尾帧——大载荷末段在客户端
/// 表现为提前 EOF（GH #204/#599 并发读写用例实证）。发送端被对端背压卡住时
/// 有界等待，超时即放弃有序收尾直接关（不挂死会话任务）。
async fn finish_session(session: &Session, kill_tx: Option<tokio::sync::oneshot::Sender<()>>) {
    let deadline = xray_frame::deadline::Budget::tokio().deadline(FINISH_FLUSH_TIMEOUT);
    let _ = deadline.timeout(session.write_frame_sync(Frame::new(Command::Fin, DEFAULT_SID))).await;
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
async fn bridge(
    session: Arc<Session>,
    mut reader: SessionReader,
    outbound: TcpStream,
) -> std::io::Result<()> {
    let (mut rd, mut wr) = outbound.into_split();
    // 读侧必须走与首包读取**同一个** `SessionReader`：排水循环会在槽内留在途
    // future，而 session 管道是单读者语义（PipeReader::read 等待期把 receiver
    // 取出）——这里曾直读 `session.read`，与首包 reader 的在途 future 并发成
    // 双读者：FIN 的 StreamEnd 被遗弃 future 吞掉/「Pipe reader already in
    // use」，echo 连接永久泄漏（stream_close_releases_server_connection 回归
    // 实证）。
    let down = async move {
        let mut buf = vec![0u8; 8 * 1024];
        loop {
            match reader.read(&mut buf).await {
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

    // ---- 碎片化累积（GH #598 / #600）----
    //
    // 用 FrameReader 模拟 PSH 帧：每次 read 只吐下一帧的字节（Session::read 的
    // 粒度即 PSH 帧）；deadline 走 tokio 虚拟钟（start_paused），不真实等待。

    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6};

    /// 按「PSH 帧」逐段供数的测试 reader。
    struct FrameReader {
        frames: std::collections::VecDeque<Vec<u8>>,
    }

    impl FrameReader {
        fn new(frames: Vec<Vec<u8>>) -> Self {
            Self { frames: frames.into() }
        }
    }

    impl AsyncRead for FrameReader {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            match self.frames.front_mut() {
                // 帧尽 = 流 EOF（不填 buf → read() 返回 0）
                None => std::task::Poll::Ready(Ok(())),
                Some(frame) => {
                    let take = frame.len().min(buf.remaining());
                    let chunk: Vec<u8> = frame.drain(..take).collect();
                    buf.put_slice(&chunk);
                    if frame.is_empty() {
                        self.frames.pop_front();
                    }
                    std::task::Poll::Ready(Ok(()))
                },
            }
        }
    }

    fn test_deadline(secs: u64) -> xray_frame::deadline::BudgetDeadline {
        xray_frame::deadline::Budget::tokio().deadline(Duration::from_secs(secs))
    }

    /// 先吐一段字节，之后永远 Pending（模拟对端发完半截后静默）。
    struct StalledAfterReader {
        pre: Vec<u8>,
        pos: usize,
    }

    impl StalledAfterReader {
        fn new(pre: Vec<u8>) -> Self {
            Self { pre, pos: 0 }
        }
    }

    impl AsyncRead for StalledAfterReader {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if self.pos < self.pre.len() {
                let take = (self.pre.len() - self.pos).min(buf.remaining());
                buf.put_slice(&self.pre[self.pos..self.pos + take]);
                self.pos += take;
                return std::task::Poll::Ready(Ok(()));
            }
            std::task::Poll::Pending
        }
    }

    /// 域名地址拆 3 个 PSH 帧 + 最后一帧带后续载荷：累积出完整地址，载荷保留。
    #[tokio::test]
    async fn socks_accum_assembles_fragmented_domain_with_trailing_payload() {
        let bytes = SocksAddr::domain("example.com", 443).encode().unwrap();
        let payload = b"GET /".to_vec();
        let mut frames = vec![bytes[..3].to_vec(), bytes[3..9].to_vec()];
        let mut last = bytes[9..].to_vec();
        last.extend_from_slice(&payload);
        frames.push(last);
        let mut r = FrameReader::new(frames);
        let (addr, consumed, buf, n) =
            read_socks_addr_accum(&mut r, test_deadline(10)).await.expect("accumulated");
        assert_eq!(addr, SocksAddr::domain("example.com", 443));
        assert_eq!(consumed, bytes.len());
        assert_eq!(&buf[consumed..n], b"GET /");
    }

    /// IPv4 逐字节送达（最碎形态）：仍能累积出完整地址。
    #[tokio::test]
    async fn socks_accum_assembles_byte_by_byte_ipv4() {
        let bytes = SocksAddr::ipv4(Ipv4Addr::new(1, 2, 3, 4), 443).encode().unwrap();
        let frames: Vec<Vec<u8>> = bytes.iter().map(|b| vec![*b]).collect();
        let mut r = FrameReader::new(frames);
        let (addr, consumed, _, _) =
            read_socks_addr_accum(&mut r, test_deadline(10)).await.expect("accumulated");
        assert_eq!(consumed, 7);
        assert_eq!(addr, SocksAddr::ipv4(Ipv4Addr::new(1, 2, 3, 4), 443));
    }

    /// IPv6 跨多帧（奇数切点）：累积后解码正确。
    #[tokio::test]
    async fn socks_accum_assembles_ipv6_multi_frame() {
        let bytes = SocksAddr::Ipv6(SocketAddrV6::new(
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            443,
            0,
            0,
        ))
        .encode()
        .unwrap();
        let mut r = FrameReader::new(vec![
            bytes[..5].to_vec(),
            bytes[5..12].to_vec(),
            bytes[12..].to_vec(),
        ]);
        let (addr, consumed, _, _) =
            read_socks_addr_accum(&mut r, test_deadline(10)).await.expect("accumulated");
        assert_eq!(consumed, 19);
        assert_eq!(
            addr,
            SocksAddr::Ipv6(SocketAddrV6::new(
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
                443,
                0,
                0,
            ))
        );
    }

    /// 半截地址后流 EOF：报错退出，不把半截地址当完整。
    #[tokio::test]
    async fn socks_accum_eof_mid_address_is_error() {
        let bytes = SocksAddr::domain("example.com", 443).encode().unwrap();
        let mut r = FrameReader::new(vec![bytes[..4].to_vec()]);
        let err = read_socks_addr_accum(&mut r, test_deadline(10)).await.expect_err("EOF");
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    /// 对端只送半截地址后静默：受绝对 deadline 判负（TimedOut）。
    #[tokio::test(start_paused = true)]
    async fn socks_accum_times_out_on_stalled_peer() {
        let bytes = SocksAddr::domain("example.com", 443).encode().unwrap();
        let mut r = StalledAfterReader::new(bytes[..2].to_vec());
        let err = read_socks_addr_accum(&mut r, test_deadline(1)).await.expect_err("timeout");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    /// 完整 UoT Request 跨 2 帧到达：解码正确且帧间未超前读的载荷保留。
    #[tokio::test]
    async fn uot_request_accumulates_fragmented_and_preserves_leftover() {
        let mut req =
            crate::uot::encode_request(true, &SocksAddr::domain("uot.example", 53)).unwrap();
        req.extend_from_slice(b"payload");
        let mut r = FrameReader::new(vec![req[..5].to_vec(), req[5..].to_vec()]);
        let (is_connect, dest, used, pre) =
            read_uot_request(&mut r, test_deadline(10)).await.expect("decoded");
        assert!(is_connect);
        assert_eq!(dest, SocksAddr::domain("uot.example", 53));
        assert_eq!(used, req.len() - 7);
        assert_eq!(&pre[used..], b"payload");
    }

    /// 只送 1 字节（isConnect 标志）后静默：受绝对 deadline 判负。
    #[tokio::test(start_paused = true)]
    async fn uot_request_one_byte_partial_times_out() {
        let mut r = StalledAfterReader::new(vec![0x01]);
        let err = read_uot_request(&mut r, test_deadline(1)).await.expect_err("timeout");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    /// 截断的域名地址（ATYP+长度声明在前、域名体未到齐）：继续读直至 deadline。
    #[tokio::test(start_paused = true)]
    async fn uot_request_truncated_domain_times_out() {
        let req = crate::uot::encode_request(true, &SocksAddr::domain("uot.example", 53)).unwrap();
        // Request 完整需要 [isConnect][atyp][len][domain][port]；只给到域名中段。
        let mut r = StalledAfterReader::new(req[..req.len() - 4].to_vec());
        let err = read_uot_request(&mut r, test_deadline(1)).await.expect_err("timeout");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    /// 完整 Request 在绝对 deadline 到期前一刻（虚拟钟 40ms vs 1s）到达：正常解码。
    #[tokio::test(start_paused = true)]
    async fn uot_request_complete_just_before_deadline() {
        let req = crate::uot::encode_request(true, &SocksAddr::domain("uot.example", 53)).unwrap();
        let expected_len = req.len();
        let (client, mut server) = tokio::io::duplex(64);
        xray_common::testing::spawn("uot-req-late-writer", async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            use tokio::io::AsyncWriteExt;
            server.write_all(&req).await.ok();
        });
        let mut r = client;
        let (_, dest, used, _) =
            read_uot_request(&mut r, test_deadline(1)).await.expect("decoded before deadline");
        assert_eq!(dest, SocksAddr::domain("uot.example", 53));
        assert_eq!(used, expected_len);
    }

    /// 一个字节都没送就流 EOF：报错退出。
    #[tokio::test]
    async fn uot_request_eof_without_bytes_is_error() {
        let mut r = FrameReader::new(vec![]);
        let err = read_uot_request(&mut r, test_deadline(10)).await.expect_err("EOF");
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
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

    /// 显式限时 + 握手闸容量（GH #245 用例；生产容量走预算派生值）。
    async fn start_server_with_limit(
        password: Option<&str>,
        handshake_timeout: Duration,
        handshake_limit: usize,
    ) -> (AnytlsMockServer, Vec<u8>) {
        let (cfg, cert_der) = make_server_config();
        let server = AnytlsMockServer::start_with_limits(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(InboundTlsAcceptor::Rustls(Arc::new(cfg).into())),
            None,
            password,
            handshake_timeout,
            handshake_limit,
        )
        .await
        .expect("start server");
        (server, cert_der)
    }

    /// 轮询等条件成立（最多 ~5s）——不用墙钟，避免测试时钟 lint。
    async fn wait_until(mut cond: impl FnMut() -> bool) {
        for _ in 0..500 {
            if cond() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("condition not met within ~5s");
    }

    /// 裸 TLS 直连 + 有效认证帧（绕开 AnytlsClient 才能送畸形首包，GH #599）。
    async fn raw_tls_with_auth(
        server_addr: SocketAddr,
        cert_der: &[u8],
        password: &[u8],
    ) -> tokio_rustls::client::TlsStream<TcpStream> {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(cert_der.to_vec().into()).unwrap();
        let tls = Arc::new(
            RustlsClientConfig::builder().with_root_certificates(root_store).with_no_client_auth(),
        );
        let connector = tokio_rustls::TlsConnector::from(tls);
        let tcp = TcpStream::connect(server_addr).await.expect("tcp connect");
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls_stream = connector.connect(server_name, tcp).await.expect("tls handshake");
        // sha256(password) || padding0_len = 0
        let mut frame = Vec::with_capacity(34);
        frame.extend_from_slice(&Sha256::digest(password));
        frame.extend_from_slice(&0u16.to_be_bytes());
        tls_stream.write_all(&frame).await.expect("write auth head");
        tls_stream
    }

    /// 构造一条 PSH 帧（cmd=2 / sid=1 / BE len）：裸 TLS 用例须按 wire 帧格式
    /// 送载荷（否则字节被解析成帧头，见 anytls `Frame::from_bytes`）。
    fn psh_frame(payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(7 + payload.len());
        frame.push(2);
        frame.extend_from_slice(&1u32.to_be_bytes());
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    /// 读到 EOF/RST 才算服务端关闭（FIN 是帧，会先送达字节，不能假设首读即 0）。
    async fn wait_peer_closed<R: AsyncRead + Unpin>(mut io: R, ctx: &str) {
        let mut buf = [0u8; 64];
        for _ in 0..64 {
            match tokio::time::timeout(Duration::from_secs(5), io.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) => return,
                Ok(Ok(_)) => {},
                Err(_) => panic!("{ctx}: peer stayed open"),
            }
        }
        panic!("{ctx}: peer stayed open");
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

    /// GH #599：畸形 SOCKS5 目标（未知 ATYP）→ 服务端发 FIN 并关闭连接。
    ///
    /// 修复前该早退分支只 drop `kill_tx`：流留在 session 表、TLS fd 不释放，
    /// 客户端永远等不到 FIN。
    #[tokio::test]
    async fn malformed_socks_target_closes_connection() {
        let (server, cert_der) = start_server_with_password(Some("s3cret")).await;
        let mut tls = raw_tls_with_auth(server.local_addr, &cert_der, b"s3cret").await;
        // ATYP=0x09 非法（合法仅 1/3/4）⇒ decode_prefix 结构性错误，继续读也不会变完整。
        tls.write_all(&psh_frame(&[0x09, 0x01, 0x02, 0x03, 0x04, 0x00, 0x50]))
            .await
            .expect("garbage socks");
        wait_peer_closed(tls, "malformed socks target").await;
        let _ = server.stop().await;
    }

    /// GH #599：首包半截地址后对端 EOF（close_notify）→ 服务端收尾关连接。
    #[tokio::test]
    async fn truncated_socks_target_eof_closes_connection() {
        let (server, cert_der) = start_server_with_password(Some("s3cret")).await;
        let mut tls = raw_tls_with_auth(server.local_addr, &cert_der, b"s3cret").await;
        // 域名地址声明 9 字节主机名，只给前缀即 EOF。
        tls.write_all(&psh_frame(&[0x03, 0x09, b'h', b'a'])).await.expect("partial socks");
        tls.shutdown().await.expect("client close_notify");
        wait_peer_closed(tls, "truncated socks target").await;
        let _ = server.stop().await;
    }

    /// GH #599：直连目标拨号失败 → 会话收尾（FIN + 关连接），客户端读到 EOF。
    #[tokio::test]
    async fn direct_dial_failure_closes_stream() {
        let (server, cert_der) = start_server_with_password(Some("s3cret")).await;
        // 取一个必然拒绝的本地端口：绑定后立即释放（loopback 上 connect 即 ECONNREFUSED）。
        let dead = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        let client = make_client(server.local_addr, "s3cret", &cert_der);
        let mut conn = client.dial(&SocksAddr::from_socket(dead)).await.expect("dial");
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(5), conn.read(&mut buf))
            .await
            .expect("stream must be finished after direct dial failure")
            .unwrap_or(0);
        assert_eq!(n, 0, "server must send FIN after direct dial failure");
        client.close().await.ok();
        let _ = server.stop().await;
    }

    /// GH #245：未认证握手并发上限——超额连接立即 fail-fast 丢弃（不排队）。
    #[tokio::test]
    async fn handshake_gate_rejects_excess_silent_connections() {
        let (server, _cert) =
            start_server_with_limit(Some("s3cret"), Duration::from_secs(30), 2).await;
        assert_eq!(server.handshake_limit(), 2);
        let mut socks = Vec::new();
        for _ in 0..3 {
            socks.push(TcpStream::connect(server.local_addr).await.expect("tcp connect"));
        }
        // 前两条被准入（仍在等 TLS ClientHello），第三条无许可即被丢弃。
        wait_until(|| server.handshake_active() == 2).await;
        wait_until(|| server.handshake_rejected() >= 1).await;
        // 记录与 drop 之间隔一个调度点，读到 EOF 前给 accept 环一点时间。
        tokio::time::sleep(Duration::from_millis(50)).await;

        // 三条里恰有一条被关（被拒者）；准入的两条保持到 deadline。
        let mut closed = 0;
        for sock in &mut socks {
            let mut buf = [0u8; 1];
            match tokio::time::timeout(Duration::from_millis(200), sock.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) => closed += 1,
                Ok(Ok(n)) => panic!("server sent {n} byte(s) before ClientHello"),
                Err(_) => {}, // 仍打开 = 已准入、等 TLS 握手
            }
        }
        assert_eq!(closed, 1, "exactly the over-cap connection must be dropped");
        drop(socks);
        let _ = server.stop().await;
    }

    /// GH #245：绝对握手 deadline 到期后许可归还（静默连接被清，闸不泄漏）。
    #[tokio::test]
    async fn handshake_gate_releases_permits_on_deadline() {
        let (server, _cert) =
            start_server_with_limit(Some("s3cret"), Duration::from_millis(200), 2).await;
        let mut socks = Vec::new();
        for _ in 0..2 {
            socks.push(TcpStream::connect(server.local_addr).await.expect("tcp connect"));
        }
        wait_until(|| server.handshake_active() == 2).await;
        // 200ms 绝对窗到期 → handle_conn 关连接返回 → 许可归还。
        wait_until(|| server.handshake_active() == 0).await;
        // 归还后新连接可再准入（闸未永久占满）。
        let fresh = TcpStream::connect(server.local_addr).await.expect("tcp connect");
        wait_until(|| server.handshake_active() == 1).await;
        drop(fresh);
        drop(socks);
        let _ = server.stop().await;
    }

    /// GH #245 账本：生产启动的闸容量 = 预算门每监听派生值（同源，不超卖）。
    #[tokio::test]
    async fn handshake_gate_capacity_matches_budget_ledger() {
        let (server, _cert) = start_server_with_password(Some("s3cret")).await;
        assert_eq!(
            server.handshake_limit(),
            xray_transport::handshake_gate::effective_inflight_limit(),
            "握手闸容量必须与预算门每监听入账值同源"
        );
        let _ = server.stop().await;
    }

    /// GH #204：显式 half-close（poll_shutdown）发 FIN → 服务端流与 echo 连接释放。
    #[tokio::test]
    async fn conn_shutdown_sends_fin_and_releases_server_connection() {
        let (echo, active) = start_tracked_echo_server().await;
        let (server, cert_der) = start_server_with_password(Some("s3cret")).await;
        let client = make_client(server.local_addr, "s3cret", &cert_der);
        let mut conn = client.dial(&SocksAddr::from_socket(echo)).await.expect("dial");
        conn.write_all(b"ping").await.expect("write");
        let mut buf = [0u8; 64];
        tokio::time::timeout(Duration::from_secs(5), conn.read_exact(&mut buf[..4]))
            .await
            .expect("read within timeout")
            .expect("echo read");
        assert_eq!(&buf[..4], b"ping");

        conn.shutdown().await.expect("half-close");
        wait_until(|| active.load(std::sync::atomic::Ordering::SeqCst) == 0).await;
        let n = tokio::time::timeout(Duration::from_secs(5), conn.read(&mut buf))
            .await
            .expect("client must observe EOF after FIN")
            .unwrap_or(0);
        assert_eq!(n, 0, "server must close the stream after client FIN");
        drop(conn);
        client.close().await.ok();
        let _ = server.stop().await;
    }

    /// GH #204：直连适配器下并发读写（双方向同时推进）内容不丢、不失序。
    ///
    /// 读满前不 half-close：本仓服务端单流实现收到 FIN 就关整条 TLS 连接，
    /// 而 anytls-rs 客户端把 TCP EOF 当**中止**（`terminate` 丢弃管道中未读
    /// 数据）——那是库侧收尾语义，与本票（替换 duplex 泵）无关；FIN 传播与
    /// 半关另有专项用例（`conn_shutdown_sends_fin_and_releases_server_connection`）。
    #[tokio::test]
    async fn concurrent_read_write_roundtrip() {
        let echo = start_echo_server().await;
        let (server, cert_der) = start_server_with_password(Some("s3cret")).await;
        let client = make_client(server.local_addr, "s3cret", &cert_der);
        let conn = client.dial(&SocksAddr::from_socket(echo)).await.expect("dial");
        let (mut rd, mut wr) = tokio::io::split(conn);
        let payload: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
        let expect = payload.clone();
        let expect_len = expect.len();
        let writer = async move {
            wr.write_all(&payload).await.expect("write");
            wr.flush().await.expect("flush");
        };
        let reader = async move {
            let mut got = vec![0u8; expect_len];
            rd.read_exact(&mut got).await.expect("read echo");
            got
        };
        let (_, got) = tokio::join!(writer, reader);
        assert_eq!(got, expect, "echo bytes must match under concurrent read/write");
        client.close().await.ok();
        let _ = server.stop().await;
    }
}
