//! quinn → hysteria trait 适配器。
//!
//! 把 quinn 0.11 的 `Connection` / `SendStream` / `RecvStream` 包装为
//! [`crate::conn::QuicConn`] / [`crate::conn::QuicStream`]，让 hysteria
//! 的 interConn / UdpSessionManager 状态机直接复用 quinn QUIC 栈。
//!
//! ## 切片边界（5lb 切片1a）
//!
//! 本模块只做"trait 适配"——QuicConn/QuicStream 接口实现。**不含**：
//! - HysteriaTransport（dial_and_authenticate 的 QUIC 拨号 + h3 auth 握手）—— 切片1b
//! - CongestionControl → quinn_proto::congestion::Controller 适配 —— 切片1c
//!
//! ## quinn datagram 注意
//!
//! quinn 0.11 的 `datagram` feature 是 unstable（默认关闭）。已在 workspace
//! Cargo.toml 启用。`connection.send_datagram` / `read_datagram` 才可用。

use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::Context,
};

use bytes::Bytes;
use quinn::{Connection, RecvStream, SendStream, VarInt};

use crate::{
    conn::{QuicConn, QuicStream},
    salamander_socket::UdpObfs,
};

// hot-log 台账纠偏（W6 实测 2026-10-27）：原登记的「quic 流/帧每包循环内失败记录」
// 站点已由 T3.2a 收编为 crate::LOG.debug 慢路径，且实际位于流建立/关闭期
//（accept_bi 每流级）非每包循环；本文件现零裸 tracing 站点，无 HotLog 消费
/// quinn 双向 stream 包装为 [`QuicStream`]。
///
/// quinn 的 bi stream 拆成 `SendStream` + `RecvStream` 两个独立半边，
/// 我们组合起来对应 hysteria 的单一 `QuicStream` 抽象。
pub struct QuinnQuicStream {
    send: parking_lot::Mutex<SendStream>,
    /// 同步锁（bd w06sd(a)）：`read` 只在 poll 内短暂持锁、**不跨 await**——否则读泵
    /// parked 期间锁被占住，`cancel_read` 的 stop 永远抢不到锁（close 唤不醒在飞读）。
    recv: parking_lot::Mutex<RecvStream>,
    local: SocketAddr,
    remote: SocketAddr,
}

impl std::fmt::Debug for QuinnQuicStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuinnQuicStream")
            .field("local", &self.local)
            .field("remote", &self.remote)
            .finish_non_exhaustive()
    }
}

impl QuinnQuicStream {
    /// 构造。地址字段由调用方从 [`quinn::Connection`] 取后传入。
    #[must_use]
    pub fn new(send: SendStream, recv: RecvStream, local: SocketAddr, remote: SocketAddr) -> Self {
        Self {
            send: parking_lot::Mutex::new(send),
            recv: parking_lot::Mutex::new(recv),
            local,
            remote,
        }
    }
}

impl QuicStream for QuinnQuicStream {
    fn read<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<usize>> + Send + 'a>> {
        // bd w06sd(a)：与 `write` 同款——锁只在 poll 内短暂持有，**不跨 Pending**。
        // 旧实现 `self.recv.lock().await; recv.read(buf).await` 在读泵 parked 时把锁
        // 占死 ⇒ `cancel_read` 的 stop 抢不到锁 ⇒ 关闭唤不醒在飞读（relay 任务滞留到
        // 连接死亡）。改 poll 形式后 stop 必定生效（`RecvStream::poll_read` 立即返回错误）。
        Box::pin(std::future::poll_fn(move |cx| {
            let mut recv = self.recv.lock();
            match recv.poll_read(cx, buf) {
                // quinn `poll_read` 返回 Ok(0) = 干净流结束（FIN，旧 async 版的
                // `Ok(None)`）：按 QuicStream 约定原样返回 EOF，不得映射成错误——
                // 错误会被 bridge 当真实 I/O 失败 abort 对向写腿，截断响应尾部
                // （bd 2jxr8）。Reset/连接失败仍走下方错误分支。
                std::task::Poll::Ready(Ok(n)) => std::task::Poll::Ready(Ok(n)),
                std::task::Poll::Ready(Err(quinn::ReadError::Reset(code))) => {
                    std::task::Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        format!("stream reset: {code}"),
                    )))
                },
                std::task::Poll::Ready(Err(e)) => {
                    std::task::Poll::Ready(Err(io::Error::other(format!("quinn read: {e}"))))
                },
                std::task::Poll::Pending => std::task::Poll::Pending,
            }
        }))
    }

    fn write<'a>(
        &'a self,
        buf: &'a [u8],
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<usize>> + Send + 'a>> {
        // 每轮 poll 短暂持同步锁（锁内无 await）——quinn poll_write 拷数据进
        // 发送缓冲后立即返回，锁不跨 Pending。
        Box::pin(std::future::poll_fn(move |cx| self.poll_write(cx, buf)))
    }

    fn poll_write(&self, cx: &mut Context<'_>, buf: &[u8]) -> std::task::Poll<io::Result<usize>> {
        // 直通 quinn 原生 poll_write（固有方法，返回 WriteError 需手动映射——
        // 错误分类与原 async write 一致），单次拷入发送缓冲，零 Vec 装箱（bd）
        let mut send = self.send.lock();
        match SendStream::poll_write(Pin::new(&mut *send), cx, buf) {
            std::task::Poll::Ready(Ok(n)) => std::task::Poll::Ready(Ok(n)),
            std::task::Poll::Ready(Err(quinn::WriteError::Stopped(code))) => {
                std::task::Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    format!("stream stopped: {code}"),
                )))
            },
            std::task::Poll::Ready(Err(e)) => {
                std::task::Poll::Ready(Err(io::Error::other(format!("quinn write: {e}"))))
            },
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }

    fn cancel_read(&self, code: u64) {
        // quinn reset code 是 VarInt（≤2^62-1）：越界 u64 钳到 0（连接级保留码），
        // 禁饱和到 VarInt::MAX——b7vs1 实证该值会让 quinn 握手 100% CPU 自旋，
        // 不把它留在任何 close/reset 路径上。
        let code = VarInt::try_from(code).unwrap_or(VarInt::from_u32(0));
        // bd w06sd(a)：锁现在只在 `read` 的 poll 内短暂持有（不跨 Pending），故这里
        // 直接 `lock()` 必定能拿到并 stop —— 关闭会立即唤醒在飞读（旧 try_lock 在
        // 读泵 parked 时必失败 = no-op，relay 任务滞留到连接死亡）。
        let _ = self.recv.lock().stop(code);
    }

    fn close(&self) -> Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send>> {
        // ponytail: trait 签名不带 'a（future 必须 'static），stream 关闭由调用方
        // drop Arc<QuinnQuicStream> 时自动 finish SendStream/RecvStream 完成。
        Box::pin(async { Ok(()) })
    }

    fn local_addr(&self) -> SocketAddr {
        self.local
    }

    fn remote_addr(&self) -> SocketAddr {
        self.remote
    }
}

/// quinn `Connection` 包装为 [`QuicConn`]。
pub struct QuinnQuicConn {
    conn: Connection,
    /// quinn endpoint（client 端必须持有，否则 endpoint drop 会关闭 QUIC 连接；
    /// server 端 endpoint 由 QuinnQuicListener 管理，此处为 None）。
    #[allow(dead_code)] // client 端保活项：endpoint drop 即关 QUIC 连接，本体无需读取
    endpoint: Option<quinn::Endpoint>,
    /// h3 客户端 driver + SendRequest 持有项（仅 client 认证后注入）。
    ///
    /// h3 的 `Connection`（driver）持有 control/QPACK stream 状态；`SendRequest::drop` 在
    /// 成为最后一个 sender 时会发起 `H3_NO_ERROR` 关闭整条 QUIC 连接。hysteria 认证后要用
    /// 同一条 QUIC 连接开 raw bidi stream，因此把 driver 和一份不 drop 的 `SendRequest`
    /// 挂在 conn 上保活，直到 conn 本身 drop。
    h3_keepalive: Option<Box<dyn std::any::Any + Send + Sync>>,
    /// 拥塞控制槽位（client 认证协商后热切换 CC 用；server 端不包装 QuinnQuicConn，
    /// slot 由 serve_hysteria_connection 直接持有）。
    cc_slot: Option<std::sync::Arc<crate::congestion::quinn_bridge::HysteriaCCSlot>>,
}

impl std::fmt::Debug for QuinnQuicConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuinnQuicConn")
            .field("local", &self.conn.local_ip())
            .field("remote", &self.conn.remote_address())
            .finish_non_exhaustive()
    }
}

impl QuinnQuicConn {
    #[must_use]
    pub fn new(conn: Connection) -> Self {
        Self { conn, endpoint: None, h3_keepalive: None, cc_slot: None }
    }

    /// 注入 endpoint（client 拨号后调用，保活 endpoint）。
    pub(crate) fn with_endpoint(mut self, endpoint: quinn::Endpoint) -> Self {
        self.endpoint = Some(endpoint);
        self
    }

    /// 注入 CC 槽位（client 拨号时创建，auth 协商后热切换用）。
    pub(crate) fn with_cc_slot(
        mut self,
        slot: std::sync::Arc<crate::congestion::quinn_bridge::HysteriaCCSlot>,
    ) -> Self {
        self.cc_slot = Some(slot);
        self
    }

    pub(crate) fn with_h3_keepalive(
        mut self,
        keepalive: Box<dyn std::any::Any + Send + Sync>,
    ) -> Self {
        self.h3_keepalive = Some(keepalive);
        self
    }

    /// 暴露内部 quinn::Connection 引用（供上层 transport adapter 用）。
    #[must_use]
    pub fn inner(&self) -> &Connection {
        &self.conn
    }
}

impl QuicConn for QuinnQuicConn {
    fn send_datagram(
        &self,
        data: Bytes,
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send>> {
        // owned Bytes + Connection clone（内部 Arc）直入 quinn（impl Into<Bytes>），
        // 免 copy_from_slice（bd）
        let conn = self.conn.clone();
        Box::pin(async move {
            conn.send_datagram(data)
                .map_err(|e| io::Error::other(format!("quinn send_datagram: {e}")))
        })
    }

    fn receive_datagram(
        &self,
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<Bytes>> + Send>> {
        // quinn::Connection 内部是 Arc，clone 廉价
        let conn = self.conn.clone();
        Box::pin(async move {
            // 连接结束原因按变体分类留痕（常规关闭 / 异常）：错误 typed 保留原生
            // `quinn::ConnectionError`，不折成 Display 字符串——见 `classify_conn_close`。
            conn.read_datagram().await.map_err(io::Error::other)
        })
    }

    fn close_with_error(&self, code: u64, reason: &str) {
        // quinn close code 是 VarInt（≤2^62-1）：越界 u64 钳到 0，禁 VarInt::MAX
        // （b7vs1：该值触发 quinn 握手 100% CPU 自旋，不留在 close 路径）。
        let code = VarInt::try_from(code).unwrap_or(VarInt::from_u32(0));
        self.conn.close(code, reason.as_bytes());
    }

    fn local_addr(&self) -> SocketAddr {
        // quinn::Connection::local_ip 返回 Option<IpAddr>，端口需要从外部记录
        // ponytail: hysteria 只用 local_addr 做日志，端口 0 足够
        let ip = self.conn.local_ip().unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        SocketAddr::new(ip, 0)
    }

    fn remote_addr(&self) -> SocketAddr {
        self.conn.remote_address()
    }

    fn as_quinn_connection(&self) -> Option<&quinn::Connection> {
        Some(&self.conn)
    }
}

/// QUIC 连接结束原因的留痕分类（datagram 泵与 accept_bi 循环共用，口径一致）。
///
/// 常规关闭不是失败：对端应用层正常关闭（`ApplicationClosed`）与本端主动关闭
/// （`LocallyClosed`，listener 停机 ⇒ `ep.close()`）每条连接都会发生，按失败留痕会在
/// 繁忙服务端上把真失败淹掉 ⇒ 只做 DEBUG 事实陈述。其余变体（reset / 超时 / 传输层
/// 错误 / 对端 QUIC 栈中止 / 版本或 CID 耗尽）一律异常：WARN + `error=`。
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ConnEnd {
    /// 常规关闭：变体名 + 一句说明。
    Routine { variant: &'static str, why: &'static str },
    /// 异常结束。
    Abnormal,
}

/// quinn 原生连接错误分类（`accept_bi` 直接拿到变体）。
pub(crate) fn classify_quinn_close(err: &quinn::ConnectionError) -> ConnEnd {
    use quinn::ConnectionError as E;
    match err {
        E::ApplicationClosed(_) => {
            ConnEnd::Routine { variant: "ApplicationClosed", why: "对端正常关闭" }
        },
        E::LocallyClosed => ConnEnd::Routine { variant: "LocallyClosed", why: "本端停机" },
        _ => ConnEnd::Abnormal,
    }
}

/// `QuinnQuicConn::receive_datagram` 错误的分类：内层 typed 保留原生
/// `quinn::ConnectionError`（不靠字符串匹配变体名）。内层不是 quinn 错误（其它
/// `QuicConn` 实现 / 注入的 io 错误）⇒ 来源不明，按异常处理（留痕宁多勿漏）。
pub(crate) fn classify_conn_close(err: &io::Error) -> ConnEnd {
    match err.get_ref().and_then(|inner| inner.downcast_ref::<quinn::ConnectionError>()) {
        Some(native) => classify_quinn_close(native),
        None => ConnEnd::Abnormal,
    }
}

/// `CongestionSetter` 的 quinn conn 实现（m9j：client 侧 auth 后热切换 CC）。
///
/// quinn 无 post-handshake CC API，实际由 conn 创建时装好的可热切换 factory +
/// `cc_slot`（QuinnQuicConn::with_cc_slot）生效。
impl crate::congestion::utils::CongestionSetter for QuinnQuicConn {
    fn set_congestion_control(&self, cc: Box<dyn crate::congestion::types::CongestionControl>) {
        match &self.cc_slot {
            Some(slot) => slot.set_congestion_control(cc),
            None => crate::LOG.warn("QuinnQuicConn has no cc_slot, congestion control not set"),
        }
    }
}

// ===== quinn TransportConfig 构建（拥塞控制 + QUIC 参数；client dialer + server listener 共用）
// =====

use std::time::Duration;

use crate::{config, dialer::QuicConfig};

/// 将 [`QuicConfig`] 转为 quinn [`quinn::TransportConfig`] + CC 槽位。
///
/// 拥塞控制（对应 Go auth 后 `SetCongestionControl` switch）：预装可热切换工厂
/// （初始 quinn CUBIC），auth 握手后由调用方用返回的 [`HysteriaCCSlot`] 按
/// `apply_negotiated` 协商结果切换到 hysteria 自己的 Brutal/BBR。
/// （旧实现按 congestion 字段预选 quinn 内建 BBR/CUBIC 是错的——Go 从不预选。）
pub(crate) fn build_hysteria_transport_config(
    qc: &QuicConfig,
) -> (quinn::TransportConfig, std::sync::Arc<crate::congestion::quinn_bridge::HysteriaCCSlot>) {
    let mut t = quinn::TransportConfig::default();
    // u9um：initial_rtt 333ms→100ms（RFC 9002 内部参数）——跨太 161ms 链路避免首次
    // 丢包后 PTO 重传等待过久；仅影响本地重传计时，wire-format 不变。
    t.initial_rtt(Duration::from_millis(100));
    if qc.max_idle_timeout_ms > 0 {
        if let Ok(v) = quinn::VarInt::try_from(qc.max_idle_timeout_ms) {
            t.max_idle_timeout(Some(quinn::IdleTimeout::from(v)));
        }
    }
    if qc.keep_alive_period_ms > 0 {
        t.keep_alive_interval(Some(Duration::from_millis(qc.keep_alive_period_ms)));
    }
    // 缺省 disabled（Go parity：dialer.go:111-113 KeepAlivePeriod 仅来自用户配置，
    // 注释内默认 10s 是死代码；bd c1qh 回滚 u9um 的 15s 有意偏离。NAT 场景用户显式配
    // keepAlivePeriod 找回）。
    if qc.enable_datagrams {
        // GH #231：单帧上限与收包队列预算分离（vendor patch 的
        // `TransportConfig::max_datagram_frame_size`）。
        //
        // - 单帧上限 = QuicConfig.max_datagram_frame_size（= DATAGRAM_RECEIVE_WINDOW）： bd x8vsd
        //   起的口径——照抄 Go 的 1200 会让实际可收 payload 只有 1168，对端 （Go 按
        //   AssumePeerMaxDatagramFrameSize=1200 发满）发 1169B 即被 PROTOCOL_VIOLATION 拆连，故取值
        //   = 对端单包 payload 物理上限 + 记账开销。 该值**同时**是 TP
        //   广告（对端发送上限）与本地单帧准入判据。
        // - 队列预算 = DATAGRAM_RECEIVE_QUEUE_BUDGET（64 KiB）：上游 quinn 两用同一值 ⇒
        //   单帧窗口下背靠背两包必丢先到的一个；拆开后突发可排队等应用泵取走。
        //   预算永不低于单帧上限（否则满帧被队列循环瞬间挤掉）。
        let frame = qc.max_datagram_frame_size as usize;
        t.max_datagram_frame_size(Some(frame));
        t.datagram_receive_buffer_size(Some(
            crate::config::DATAGRAM_RECEIVE_QUEUE_BUDGET.max(frame),
        ));
    }
    // bd b7vs1：只在 > 0 时下发（Go `MaxIncomingStreams > 0` 语义）。曾判 `>= 0` 把 0
    // 原样下发（= 宣告不许开流、对端一开流即自断流），且超大值 `unwrap_or(VarInt::MAX)`
    // ——该值让 quinn 握手 100% CPU 永久自旋。负数/超上界一律不下发。
    let streams = u64::try_from(qc.max_incoming_streams).unwrap_or(0);
    if streams > 0 {
        if let Ok(v) = quinn::VarInt::try_from(streams) {
            t.max_concurrent_bidi_streams(v);
        }
    }
    // 流量控制窗口（Go dialer.go:86-89 / hub.go:265-268 Initial*+Max* → quinn 单窗口取 max）
    let (stream_win, conn_win) = receive_windows(qc);
    if let Ok(v) = quinn::VarInt::try_from(stream_win) {
        t.stream_receive_window(v);
    }
    if let Ok(v) = quinn::VarInt::try_from(conn_win) {
        t.receive_window(v);
    }
    // u9um：MTU 发现上界 1452→1500（默认 1452 为 IPv6 安全假设；1500 覆盖标准以太网
    // MTU，探测失败仍会黑洞回退 1200，无不可修复风险）。放 disable 检查前，禁用配置仍覆盖。
    let mut mtu_cfg = quinn::MtuDiscoveryConfig::default();
    mtu_cfg.upper_bound(1500);
    t.mtu_discovery_config(Some(mtu_cfg));
    // 禁用路径 MTU 探测（Go dialer.go:92 / hub.go:271；Windows 上 Go 恒 false，仅显式配置生效）
    if qc.disable_path_mtu_discovery {
        t.mtu_discovery_config(None);
    }
    // quicParams.disableGSO（Go hysteria dialer.go:146 / hub.go:337
    // `quic.Transport{DisableGSO: quicParams.DisableGSO}`）→ quinn 等价旋钮
    // `TransportConfig::enable_segmentation_offload(false)`（GSO 批量发包关闭）。
    // bd rruui G7：三键里唯一 quinn 有等价旋钮的 ⇒ 真接（此前恒 false 静默无效）。
    if qc.disable_gso {
        t.enable_segmentation_offload(false);
    }
    let slot = crate::congestion::quinn_bridge::install_swappable_cc(&mut t);
    (t, slot)
}

/// quic-go `Initial*ReceiveWindow`（初始信用）与 `Max*ReceiveWindow`（auto-tune 上限）
/// 二值在 quinn 合一为固定窗口——取 max 对齐 Go 稳态。
/// 返回 `(stream_window, connection_window)`。
pub(crate) fn receive_windows(qc: &QuicConfig) -> (u64, u64) {
    (
        qc.initial_stream_receive_window.max(qc.max_stream_receive_window),
        qc.initial_connection_receive_window.max(qc.max_connection_receive_window),
    )
}

// ===== 切片1b (续): QuinnQuicListener + QuinnListenerFactory =====

use xray_proto::xray::transport::internet::QuicParams;
use xray_transport::handshake_gate::{ConnectionGate, HandshakeGate};
use xray_transport_quic::transport::QUIC_HANDSHAKE_TIMEOUT;

use crate::{
    conn::InterStreamConn,
    hub::{HysteriaListenerFactory, HysteriaQuicListener},
};

/// quinn Endpoint 包装为 [`HysteriaQuicListener`]。
pub struct QuinnQuicListener {
    endpoint: quinn::Endpoint,
    local_addr: SocketAddr,
    /// §3.5.6 ①类托管：每 QUIC 连接任务账本（accept 泵与 auth 持有任务共用）。
    /// stop 面 = transport 族关闸档（ADR-0004 §2.2 Q1）：`close()` 只关闸拒新、
    /// 放行在途（Go 26.10.17 `listener.Close()` 不杀已建立连接，h3 分支亦按
    /// 关闸档）；无 drain 面 ⇒ 不得声称 abort 在途（Drop-abort 时点不确定，
    /// 仅为实现事实，非契约保证）。
    scope: xray_frame::scope::ComponentScope,
    /// 显式关闭标志（bd gqpck）：`close()` 置位后 accept 泵退出属预期；未置位而泵
    /// 退出 = endpoint 自己死了（driver/IO 崩溃），端口仍绑定但永不 accept ——
    /// 该形态此前与「主动 close」不可区分，故静默（H-A1）。
    closing: Arc<AtomicBool>,
    /// accept 泵停机信号（GH #250）：`close()` 关闸拒新，不关 endpoint——已建立
    /// 连接必须继续存活（Go `listener.Close()` 语义）。
    close_accept: Arc<tokio::sync::Notify>,
}

impl QuinnQuicListener {
    #[must_use]
    pub fn new(
        endpoint: quinn::Endpoint,
        scope: xray_frame::scope::ComponentScope,
        closing: Arc<AtomicBool>,
        close_accept: Arc<tokio::sync::Notify>,
    ) -> Option<Self> {
        let local_addr = endpoint.local_addr().ok()?;
        Some(Self { endpoint, local_addr, scope, closing, close_accept })
    }
}

impl HysteriaQuicListener for QuinnQuicListener {
    fn accept(
        &self,
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<Arc<dyn QuicConn>>> + Send>> {
        let ep = self.endpoint.clone();
        Box::pin(async move {
            let conn = ep
                .accept()
                .await
                .ok_or_else(|| io::Error::other("listener closed"))?
                .await
                .map_err(|e| io::Error::other(format!("quinn accept: {e}")))?;
            let result: Arc<dyn QuicConn> = Arc::new(QuinnQuicConn::new(conn));
            Ok(result)
        })
    }

    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    fn close(&self) -> Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send>> {
        let ep = self.endpoint.clone();
        // 连接任务账本关闸（transport 族关闸档，ADR-0004 §2.2 Q1）：停机后拒新
        // 任务；在途任务不由此口 abort（Drop-abort 时点不确定，仅为实现事实）。
        self.scope.close_gate();
        // 先置位再唤泵：泵退出时据此判定「预期关闭」（bd gqpck）。
        self.closing.store(true, Ordering::Release);
        self.close_accept.notify_one();
        Box::pin(async move {
            // GH #250：不调 `Endpoint::close`（那会向所有活跃连接广播 CONNECTION_CLOSE）。
            // 清 server_config 只拒新握手（proto 对新 Initial 回 stateless reset），
            // 已建立连接继续收发；泵已由 `close_accept` 唤醒退出。
            ep.set_server_config(None);
            Ok(())
        })
    }
}

/// quinn 实现的 [`HysteriaListenerFactory`]。
///
/// 络定 UDP socket + ALPN `h3`，accept QUIC 连接。每条连接先做 h3 `/auth` 握手
/// （校验 `Hysteria-Auth` 头），通过后切换到 raw bidi stream 模式，将每个 stream
/// 经 `on_new_conn` 回调投递给上层。对应 Go `Listen()` + `http3.Server.ServeQUICConn`。
pub struct QuinnListenerFactory {
    rustls_server_config: Arc<rustls::ServerConfig>,
    /// UDP 混淆（salamander / gecko，对应 Go hub 侧 `UdpmaskManager.
    /// WrapPacketConnServer`，None = 不包装）。
    obfs: Option<UdpObfs>,
    /// QUIC 端点 UDP socket 选项（缓冲调谐消费；默认空 = Go quic-go `wrapConn`
    /// 8MB 下限语义，见 [`xray_transport::sockopt::bind_udp_endpoint`]）。
    sockopt: xray_transport::sockopt::SocketOptions,
}

impl QuinnListenerFactory {
    #[must_use]
    pub fn new(rustls_server_config: Arc<rustls::ServerConfig>) -> Self {
        Self {
            rustls_server_config,
            obfs: None,
            sockopt: xray_transport::sockopt::SocketOptions::default(),
        }
    }

    /// 注入 UDP 混淆（salamander / gecko；builder 风格，None = 不包装）。
    #[must_use]
    pub fn with_obfs(mut self, obfs: Option<UdpObfs>) -> Self {
        self.obfs = obfs;
        self
    }

    /// 注入 QUIC 端点 socket 选项（UDP 缓冲调谐；builder 风格）。
    #[must_use]
    pub fn with_sockopt(mut self, sockopt: xray_transport::sockopt::SocketOptions) -> Self {
        self.sockopt = sockopt;
        self
    }
}

/// QUIC accept 循环 spawn + 意外退出监督（bd x2ywg）。
///
/// 循环唯一合法退出是 listener `close()`（endpoint 关闭 → `accept` 返回 `None`）；
/// panic 则监听静默消失——endpoint 的另一 clone 留在 listener 句柄里，UDP 端口
/// 仍绑定但永不 accept，且无任何日志（`accept_policy` 铁律 3：意外退出必须
/// `error!` 留痕）。监听启动期 spawn（fresh scope 首批）：任何拒发（含容量
/// 触顶）⇒ 干净报错拒起（R3/F-2：禁 panic、禁半启动）。
fn spawn_supervised_accept_loop(
    scope: &xray_frame::scope::ComponentScope,
    local: SocketAddr,
    body: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    let accept_task = scope.spawn(body).map_err(|err| {
        io::Error::other(format!("hysteria-quic {local}: accept loop spawn rejected: {err}"))
    })?;
    scope
        .spawn(xray_transport::accept_policy::supervise_accept_loop(
            "hysteria-quic",
            local.to_string(),
            accept_task.join(),
        ))
        .map_err(|err| {
            io::Error::other(format!("hysteria-quic {local}: supervise spawn rejected: {err}"))
        })?;
    Ok(())
}

impl HysteriaListenerFactory for QuinnListenerFactory {
    fn listen(
        &self,
        bind_addr: SocketAddr,
        config: Arc<crate::proto_config::Config>,
        quic_params: Arc<QuicParams>,
        masq: crate::hub::MasqType,
        validator: Option<Arc<dyn crate::hub::AuthValidator>>,
        on_new_conn: Arc<dyn Fn(Arc<InterStreamConn>) + Send + Sync>,
        on_new_udp_session: Option<Arc<dyn Fn(Arc<crate::conn::InterConn>) + Send + Sync>>,
    ) -> Pin<
        Box<
            dyn std::future::Future<Output = crate::error::Result<Arc<dyn HysteriaQuicListener>>>
                + Send,
        >,
    > {
        // ponytail: hysteria ALPN 固定 h3（与 client hysteria_transport::QuinnHysteriaTransport
        // 对称）
        let mut rustls_config = (*self.rustls_server_config).clone();
        rustls_config.alpn_protocols = vec![b"h3".to_vec()];
        // 0-RTT（Go quic-go 服务端默认接受 early data 的 parity 前提）：quinn 的
        // QuicServerConfig::try_from 不代设（仅其内部构造路径置 u32::MAX，见
        // vendor/quinn-proto/src/crypto/rustls.rs）——不置则服务端 NST 不带
        // early_data 扩展，客户端 into_0rtt 后必被拒。
        rustls_config.max_early_data_size = u32::MAX;
        let obfs = self.obfs.clone();
        let sockopt = self.sockopt.clone();
        // masq handler（对应 Go hub.go:210-254 listen 时 switch masqType 构造）+
        // 静态 auth token（Go hub.go:63-64 validator 缺席时 config.Auth 对比）
        let masq_handler = masq.build_handler();
        let static_auth = config.auth.clone();
        let udp_idle_timeout = Duration::from_secs(config.udp_idle_timeout.max(0) as u64);
        Box::pin(async move {
            let quic_server = quinn::crypto::rustls::QuicServerConfig::try_from(rustls_config)
                .map_err(|e| {
                    crate::error::HysteriaError::Io(io::Error::other(format!(
                        "rustls→quic server: {e}"
                    )))
                })?;
            let mut template = quinn::ServerConfig::with_crypto(Arc::new(quic_server));
            let qc = QuicConfig::from_params(&quic_params);
            // 模板 transport config（endpoint 级兜底；每连接 accept_with 时覆盖）。
            let (template_tc, _unused_slot) = build_hysteria_transport_config(&qc);
            template.transport_config(Arc::new(template_tc));
            // obfs：UDP socket 包混淆（salamander XOR / gecko 分片）后经 abstract
            // socket 交给 quinn（对应 Go hub 侧 pktConn 包装后再 quic.Transport.Listen）
            let endpoint = match &obfs {
                Some(kind) => kind
                    .server_endpoint(template.clone(), bind_addr, &sockopt)
                    .await
                    .map_err(|e| {
                        crate::error::HysteriaError::Io(io::Error::other(format!("obfs bind: {e}")))
                    })?,
                None => {
                    let std_sock = xray_transport::sockopt::bind_udp_endpoint(bind_addr, &sockopt)
                        .map_err(|e| {
                            crate::error::HysteriaError::Io(io::Error::other(format!("bind: {e}")))
                        })?;
                    quinn::Endpoint::new(
                        quinn::EndpointConfig::default(),
                        Some(template.clone()),
                        std_sock,
                        Arc::new(quinn::TokioRuntime),
                    )
                    .map_err(|e| {
                        crate::error::HysteriaError::Io(io::Error::other(format!("bind: {e}")))
                    })?
                },
            };
            // spawn accept loop：每个 QUIC conn → h3 auth → CC 协商 → raw bidi streams →
            // on_new_conn。listener close 经 close_accept 停机信号退出循环（不关
            // endpoint，已建立连接存活，GH #250）。 CC：每连接独立 slot（quinn 无 post-handshake 换
            // CC API，用 accept_with 给每个 incoming 配带独立 swappable factory 的
            // transport config）。
            // jcnjb⑤：每监听握手并发闸 + 应用层握手窗（rd8yj① 同款配方，
            // 见 [`spawn_gated_hysteria_accept`]）。
            let gate =
                HandshakeGate::new(xray_transport::handshake_gate::effective_inflight_limit());
            // 已建立连接闸（bd ct2v4）：与握手闸分离，permit 持有到每连接任务退出。
            let conn_gate =
                ConnectionGate::new(xray_transport::handshake_gate::effective_established_limit());
            // §3.5.6 ①类托管：每 QUIC 连接任务账本（accept 泵内 spawn + auth 持有任务）。
            let scope = xray_frame::scope::ComponentScope::new(format!(
                "hysteria-quinn:{}",
                endpoint.local_addr().map(|a| a.to_string()).unwrap_or_default()
            ));
            let ep = endpoint.clone();
            let closing = Arc::new(AtomicBool::new(false));
            let close_accept = Arc::new(tokio::sync::Notify::new());
            spawn_gated_hysteria_accept(
                ep,
                gate,
                conn_gate,
                template,
                qc,
                validator,
                on_new_conn,
                on_new_udp_session,
                quic_params,
                masq_handler,
                static_auth,
                udp_idle_timeout,
                &scope,
                Arc::clone(&closing),
                Arc::clone(&close_accept),
            )?;

            let listener = QuinnQuicListener::new(endpoint, scope, closing, close_accept)
                .ok_or_else(|| {
                    crate::error::HysteriaError::Io(io::Error::other("local_addr failed"))
                })?;
            Ok(Arc::new(listener) as Arc<dyn HysteriaQuicListener>)
        })
    }
}
/// accept 泵 + 每连接握手并发闸 + 应用层握手窗（jcnjb⑤，rd8yj① 同款配方）。
///
/// - **并发闸**：accept 循环内同步 `try_admit`，满即 fail-fast 丢弃该 Incoming
///   （**不排队**——`handshake_gate` 家族纪律；决策在 accept 循环同步完成，超额 连接不 spawn
///   任务；预算依据见 `xray_transport::handshake_gate::MAX_INFLIGHT_HANDSHAKES` 常量注释）。
///   修复前形态：每 Incoming 无条件 spawn、握手无窗——「发 Initial 不完成握手」 的连接占 task +
///   连接状态直到 idle 超时（持续发包可续命）。
/// - **握手窗**：per-conn 以 [`QUIC_HANDSHAKE_TIMEOUT`]（8s，Go `nameserver_quic.go:27` 口径）罩
///   quinn 握手（`accept_with` + `Connecting.await` ——修复前无窗）；握手完成即 `drop(permit)`
///   让位，已建连接的活性归 idle 超时管。
#[allow(clippy::too_many_arguments)] // Go 装配 API 参数面直译（listen 同族拆泵）
fn spawn_gated_hysteria_accept(
    ep: quinn::Endpoint,
    gate: Arc<HandshakeGate>,
    conn_gate: Arc<ConnectionGate>,
    template: quinn::ServerConfig,
    qc: QuicConfig,
    validator: Option<Arc<dyn crate::hub::AuthValidator>>,
    on_new_conn: Arc<dyn Fn(Arc<InterStreamConn>) + Send + Sync>,
    on_new_udp_session: Option<Arc<dyn Fn(Arc<crate::conn::InterConn>) + Send + Sync>>,
    quic_params: Arc<QuicParams>,
    masq_handler: Arc<dyn crate::hub::MasqueradeHandler>,
    static_auth: String,
    udp_idle_timeout: Duration,
    // §3.5.6 ①类托管：每连接任务账本（listener 持有，close 关闸——transport 族
    // 关闸档，ADR-0004 §2.2 Q1）。**借引用**：账本 owner 住 listener 字段；任务体
    // 若持 owner 强引用即成自引用环，账本强引用永不归零、收口恒不可达。
    scope: &xray_frame::scope::ComponentScope,
    // bd gqpck：显式 close 标志（listener.close() 置位），用于区分「主动关」与
    // 「endpoint 自己死了」，两者在 `ep.accept()==None` 时不可区分。
    closing: Arc<AtomicBool>,
    // 监听启动期 spawn 拒发（含容量触顶）⇒ 干净报错拒起（R3/F-2）。
    // GH #250：listener close 的停机信号——关闸拒新，不关 endpoint（已建立连接存活）。
    close_accept: Arc<tokio::sync::Notify>,
) -> io::Result<()> {
    let local = ep.local_addr().unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 0)));
    // 泵住在本账本里（bd 29sgj）⇒ 泵体只持弱引用句柄（B2 破环）。
    let pump_scope = scope.downgrade();
    spawn_supervised_accept_loop(scope, local, async move {
        loop {
            let incoming = tokio::select! {
                biased;
                _ = close_accept.notified() => break,
                inc = ep.accept() => match inc {
                    Some(incoming) => incoming,
                    None => break,
                },
            };
            // jcnjb⑤：闸满即丢（不排队）；同步决策，超额连接不 spawn 任务。
            let Some(permit) = gate.try_admit() else {
                gate.record_reject("hysteria");
                drop(incoming);
                continue;
            };
            let validator = validator.clone();
            let on_new_conn = on_new_conn.clone();
            let on_new_udp = on_new_udp_session.clone();
            let quic_params = quic_params.clone();
            let masq_handler = masq_handler.clone();
            let static_auth = static_auth.clone();
            let g = Arc::clone(&gate);
            let cg = Arc::clone(&conn_gate);
            let (tc, cc_slot) = build_hysteria_transport_config(&qc);
            let mut server_config = template.clone();
            server_config.transport_config(Arc::new(tc));
            let conn_scope = pump_scope.clone();
            // 拒发分流（预期停机 DEBUG / 容量限频 WARN / NoRuntime ERROR）与
            // 计数归持有件（R3/S7 共享件）；拒发即连接随 incoming 释放（对端 EOF）。
            let _ = pump_scope.spawn(async move {
                match incoming.accept_with(Arc::new(server_config)) {
                    Ok(connecting) => {
                        match tokio::time::timeout(QUIC_HANDSHAKE_TIMEOUT, connecting).await {
                            Ok(Ok(conn)) => {
                                drop(permit); // 握手完成即让位；已建连接活性归 idle 超时管
                                // 已建立连接闸（bd ct2v4）：许可持有到本连接任务退出。
                                let Some(conn_permit) = cg.try_admit() else {
                                    cg.record_reject("hysteria");
                                    conn.close(
                                        quinn::VarInt::from_u32(0),
                                        b"established connection limit reached",
                                    );
                                    return;
                                };
                                serve_hysteria_connection(
                                    conn,
                                    validator,
                                    on_new_conn,
                                    quic_params,
                                    cc_slot,
                                    masq_handler,
                                    static_auth,
                                    udp_idle_timeout,
                                    on_new_udp,
                                    conn_scope,
                                )
                                .await;
                                drop(conn_permit); // 连接任务退出 ⇒ 恰好归还 1 个许可
                            },
                            Ok(Err(e)) => {
                                crate::LOG
                                    .debug(format!("error={e:?} hysteria quic handshake failed"));
                            },
                            Err(_) => {
                                // 握手窗超时：Connecting 被 drop = 连接放弃；
                                // 许可随 task 结束归还（行为断言见 tests）。
                                g.record_failure("hysteria", &"handshake window timeout");
                            },
                        }
                    },
                    Err(e) => {
                        crate::LOG.debug(format!("error={e:?} hysteria quic accept failed"));
                    },
                }
            });
        }
        // bd gqpck / H-A1：`ep.accept()` 返 None 有两条来源——`close()` 主动关
        // （`closing` 已置位）与 endpoint driver 自己死了（未置位）。后者此前与
        // 前者不可区分 ⇒ 端口仍绑定、永不 accept、零日志。这里必须发声。
        if !closing.load(Ordering::Acquire) {
            crate::LOG.error(format!(
                "tag=hysteria local={local} hysteria quic: accept 循环意外退出（endpoint 未被显式 close）——UDP 端口仍绑定但不再接受连接；疑 endpoint driver/IO 崩溃，见 quinn tracing"
            ));
        }
    })
}

/// 服务单个 hysteria QUIC 连接：h3 `/auth` 握手 → CC 协商 → raw bidi stream 循环。
///
/// 对应 Go `http3.Server.ServeQUICConn`（auth + SetCongestionControl switch）+
/// `conn.AcceptStream`（data）。CC 协商（hub.go:75-86）：`down` 取请求
/// `Hysteria-CC-RX`（客户端下行容量），`UseBrutal(min(BrutalUp, down))`。
#[allow(clippy::too_many_arguments)] // Go 装配 API 参数面直译，打包结构属 API 变更
async fn serve_hysteria_connection(
    conn: quinn::Connection,
    validator: Option<Arc<dyn crate::hub::AuthValidator>>,
    on_new_conn: Arc<dyn Fn(Arc<InterStreamConn>) + Send + Sync>,
    quic_params: Arc<QuicParams>,
    cc_slot: std::sync::Arc<crate::congestion::quinn_bridge::HysteriaCCSlot>,
    masq: Arc<dyn crate::hub::MasqueradeHandler>,
    static_auth: String,
    udp_idle_timeout: Duration,
    on_new_udp_session: Option<Arc<dyn Fn(Arc<crate::conn::InterConn>) + Send + Sync>>,
    // §3.5.6 ①类托管：auth 阶段的 detached h3 状态持有任务归本连接所属账本
    // （弱引用句柄 ⇒ 连接任务不延长账本寿命）。
    scope: xray_frame::scope::ScopeRef,
) {
    let remote = conn.remote_address();
    let local = conn
        .local_ip()
        .map(|ip| SocketAddr::new(ip, 0))
        .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0));

    // Phase 1: h3 /auth 握手（返回客户端 CCRX 供 CC 协商）。
    // 非 auth 请求 / 密码错由 h3_auth 内 masquerade 应答（连接保持，Go hub.go:112-117）；
    // None 仅在 h3 层终结（客户端断开）时返回。
    let auth_down = match h3_auth(
        &conn,
        &validator,
        &quic_params,
        &masq,
        &static_auth,
        &scope,
        crate::config::AUTH_READ_TIMEOUT,
    )
    .await
    {
        Some(down) => down,
        None => {
            crate::LOG.debug(format!("{remote} hysteria h3 auth phase ended without auth"));
            conn.close(VarInt::from_u32(0), b"");
            return;
        },
    };
    crate::LOG.info(format!("{remote} hysteria client authenticated"));

    // Phase 1.5: CC 协商（Go hub.go:75-86 switch）
    if let Err(e) = crate::congestion::quinn_bridge::apply_negotiated(
        &cc_slot,
        &quic_params.congestion,
        &quic_params.bbr_profile,
        quic_params.brutal_up,
        auth_down,
        quic_params.brutal_disable_loss_compensation,
    ) {
        crate::LOG.warn(format!(
            "error={e} {remote} hysteria congestion negotiation failed, keeping default"
        ));
    }

    // Phase 1.6: UDP relay 数据面（对应 Go hub 的 udpSessionManager + go run()/clean()）。
    // datagram 与 bidi stream 是 QUIC 独立通道，同一 conn 上互不干扰；
    // conn 断开时 receive_datagram Err → close_all 兜底。
    if let Some(on_udp) = on_new_udp_session {
        let udp_sm = crate::conn::UdpSessionManager::new(udp_idle_timeout, Some(on_udp));
        let udp_conn: Arc<dyn QuicConn> = Arc::new(QuinnQuicConn::new(conn.clone()));
        udp_sm.start(udp_conn, local, remote).await;
    }

    // Phase 2: raw bidi streams（FrameTypeTCPRequest 前缀由 InterStreamConn 处理）
    loop {
        match conn.accept_bi().await {
            Ok((send, recv)) => {
                let qs = QuinnQuicStream::new(send, recv, local, remote);
                let frame_type = match crate::conn::read_varint_stream(&qs).await {
                    Ok(value) => value,
                    Err(error) => {
                        crate::LOG.debug(format!(
                            "error={error:?} {remote} hysteria stream frame type read failed"
                        ));
                        continue;
                    },
                };
                if frame_type != crate::config::FrameTypeTCPRequest {
                    qs.cancel_read(0x101);
                    continue;
                }
                let isc = Arc::new(InterStreamConn::new(Arc::new(qs), local, remote, false));
                on_new_conn(isc);
            },
            Err(e) => {
                crate::LOG.debug(format!("error={e:?} {remote} hysteria bidi stream loop ended"));
                break;
            },
        }
    }
}

/// h3-quinn Connection 包装：拦截 `close()`（no-op）。
///
/// h3 `server::Connection` Drop 时内部会 `close_connection(H3_NO_ERROR)` 立即
/// 关闭 QUIC 连接，而 auth 完成后连接必须交给 raw QUIC 面（TCP request bidi
/// stream / datagram）继续使用。此前以 `std::mem::forget` 防 drop 关连，代价
/// 是 h3 + quinn 状态随每条认证连接永久泄漏（票 ijvn）；包装类型拦截 close
/// 后，h3 server 可正常 drop 释放全部内部状态。
struct AuthH3Conn {
    inner: h3_quinn::Connection,
}

/// [`AuthH3Conn::opener`] 的配套 opener 包装（同样拦截 close）。
struct AuthH3Opener {
    inner: h3_quinn::OpenStreams,
}

type AuthH3SendStream = <h3_quinn::Connection as h3::quic::OpenStreams<bytes::Bytes>>::SendStream;
type AuthH3BidiStream = <h3_quinn::Connection as h3::quic::OpenStreams<bytes::Bytes>>::BidiStream;
type AuthH3RecvStream = <h3_quinn::Connection as h3::quic::Connection<bytes::Bytes>>::RecvStream;

impl AuthH3Conn {
    fn new(conn: Connection) -> Self {
        Self { inner: h3_quinn::Connection::new(conn) }
    }
}

impl h3::quic::OpenStreams<bytes::Bytes> for AuthH3Conn {
    type BidiStream = AuthH3BidiStream;
    type SendStream = AuthH3SendStream;

    fn poll_open_bidi(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<Self::BidiStream, h3::quic::StreamErrorIncoming>> {
        <h3_quinn::Connection as h3::quic::OpenStreams<bytes::Bytes>>::poll_open_bidi(
            &mut self.inner,
            cx,
        )
    }

    fn poll_open_send(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<Self::SendStream, h3::quic::StreamErrorIncoming>> {
        <h3_quinn::Connection as h3::quic::OpenStreams<bytes::Bytes>>::poll_open_send(
            &mut self.inner,
            cx,
        )
    }

    fn close(&mut self, _code: h3::error::Code, _reason: &[u8]) {
        // no-op：h3 层终结不得关闭 QUIC 连接（见类型文档）
    }
}

impl h3::quic::Connection<bytes::Bytes> for AuthH3Conn {
    type OpenStreams = AuthH3Opener;
    type RecvStream = AuthH3RecvStream;

    fn poll_accept_bidi(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<Self::BidiStream, h3::quic::ConnectionErrorIncoming>> {
        <h3_quinn::Connection as h3::quic::Connection<bytes::Bytes>>::poll_accept_bidi(
            &mut self.inner,
            cx,
        )
    }

    fn poll_accept_recv(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<Self::RecvStream, h3::quic::ConnectionErrorIncoming>> {
        <h3_quinn::Connection as h3::quic::Connection<bytes::Bytes>>::poll_accept_recv(
            &mut self.inner,
            cx,
        )
    }

    fn opener(&self) -> Self::OpenStreams {
        AuthH3Opener {
            inner: <h3_quinn::Connection as h3::quic::Connection<bytes::Bytes>>::opener(
                &self.inner,
            ),
        }
    }
}

impl h3::quic::OpenStreams<bytes::Bytes> for AuthH3Opener {
    type BidiStream = AuthH3BidiStream;
    type SendStream = AuthH3SendStream;

    fn poll_open_bidi(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<Self::BidiStream, h3::quic::StreamErrorIncoming>> {
        <h3_quinn::OpenStreams as h3::quic::OpenStreams<bytes::Bytes>>::poll_open_bidi(
            &mut self.inner,
            cx,
        )
    }

    fn poll_open_send(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<Self::SendStream, h3::quic::StreamErrorIncoming>> {
        <h3_quinn::OpenStreams as h3::quic::OpenStreams<bytes::Bytes>>::poll_open_send(
            &mut self.inner,
            cx,
        )
    }

    fn close(&mut self, _code: h3::error::Code, _reason: &[u8]) {
        // no-op：h3 层终结不得关闭 QUIC 连接（见类型文档）
    }
}

/// h3 请求处理：auth 判定 + masquerade 分发（对应 Go `httpHandler.ServeHTTP` hub.go:112-117）。
///
/// 每个请求先过 AuthHTTP 判定（Go hub.go:44：POST + :authority=="hysteria" +
/// path=="/auth"）；通过 → 233 + `Hysteria-*` 头，成功返回 `Some(客户端 CCRX)`
/// （Go hub.go:66 供 UseBrutal(min(BrutalUp, down)) 协商）。
/// 不通过（非 auth 请求或密码错，Go hub.go:67 user==nil 时直接 false）→ masq handler
/// 应答并继续循环（连接保持）。None 仅在 h3 层 accept 终结时返回。
///
/// h3 server Connection 在函数内创建，包装为 [`AuthH3Conn`] 拦截 Drop 引发的
/// `close_connection(H3_NO_ERROR)`。auth 成功后移交 detached task 挂起持有，
/// QUIC 连接关闭后回收（状态生命周期 = 连接生命周期，无 forget 永久泄漏，票 ijvn）。
/// h3-quinn 的 incoming_bi 挂起期间不 poll，不会抢消费 raw bidi stream。
/// 详见 listener_factory_accept_bi_echo_roundtrip 与 h3_server_drop_with_wrapper_keeps_conn_open
/// 测试。
///
/// `masq_body_deadline` 是 masq 面 body 聚合的**总**时限（GH #223；生产取
/// [`crate::config::AUTH_READ_TIMEOUT`]，测试注入短时限）。
async fn h3_auth(
    conn: &quinn::Connection,
    validator: &Option<Arc<dyn crate::hub::AuthValidator>>,
    quic_params: &QuicParams,
    masq: &Arc<dyn crate::hub::MasqueradeHandler>,
    static_auth: &str,
    // §3.5.6 ①类托管：detached h3 状态持有任务归本连接所属账本（弱引用句柄 ⇒
    // 任务不延长账本寿命）。
    scope: &xray_frame::scope::ScopeRef,
    masq_body_deadline: std::time::Duration,
) -> Option<u64> {
    let h3_server: h3::server::Connection<AuthH3Conn, bytes::Bytes> =
        match h3::server::Connection::new(AuthH3Conn::new(conn.clone())).await {
            Ok(s) => s,
            Err(e) => {
                crate::LOG.debug(format!("error={e:?} h3 server init failed"));
                return None;
            },
        };
    let mut h3_server = h3_server;
    /// wire 错误短路（须在 h3_server 绑定后定义，宏卫生）。
    /// drop 时 AuthH3Conn 拦截 close；连接由调用方 serve_hysteria_connection
    /// 的 `conn.close(0)` 收尾。
    macro_rules! bail {
        () => {{
            return None;
        }};
    }
    loop {
        // bd ral6w：**认证阶段无超时**（Go 同样缺，属加固而非 parity）——未认证连接
        // 可开一条 h3 请求后不发完 HEADERS 就挂住，长期占用本 task 与其流。
        // 只约束「等请求头」这段（`accept` + `resolve_request`），真实客户端毫秒级。
        let accepted = match tokio::time::timeout(
            crate::config::AUTH_READ_TIMEOUT,
            h3_server.accept(),
        )
        .await
        {
            Ok(v) => v,
            Err(_) => {
                crate::LOG.debug(format!(
                    "hysteria h3 auth: request header not received within {:?}, dropping connection",
                    crate::config::AUTH_READ_TIMEOUT
                ));
                bail!();
            },
        };
        match accepted {
            Ok(Some(resolver)) => {
                let resolved = match tokio::time::timeout(
                    crate::config::AUTH_READ_TIMEOUT,
                    resolver.resolve_request(),
                )
                .await
                {
                    Ok(v) => v,
                    Err(_) => {
                        crate::LOG.debug(format!(
                            "hysteria h3 auth: request resolve timeout ({:?})",
                            crate::config::AUTH_READ_TIMEOUT
                        ));
                        bail!();
                    },
                };
                let (req, mut stream) = match resolved {
                    Ok(v) => v,
                    Err(_) => bail!(),
                };
                let method = req.method().as_str().to_string();
                let path = req.uri().path().to_string();
                // Go hub.go:44 r.Host == URLHost —— h3 的 :authority 伪头。
                let host = req.uri().authority().map(|a| a.host().to_string()).unwrap_or_default();
                let auth_hdr = req
                    .headers()
                    .get(crate::config::RequestHeaderAuth)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                // 客户端下行容量（Go hub.go:66 请求头 CCRX → UseBrutal 的 down）。
                let client_down = req
                    .headers()
                    .get(crate::config::CommonHeaderCCRX)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let req_headers: HashMap<String, String> = req
                    .headers()
                    .iter()
                    .map(|(k, v)| {
                        (k.as_str().to_string(), v.to_str().unwrap_or_default().to_string())
                    })
                    .collect();
                // path + query（Go `r.URL.RequestURI()`；反代面需要 query 参与
                // 上游 URL 拼接，bd 4zcki）。
                let path_and_query = req.uri().path_and_query().map(|s| s.as_str().to_string());
                drop(req);

                let is_auth = method == "POST"
                    && host == crate::config::URLHost
                    && path == crate::config::URLPath;
                // Go hub.go:61-65：validator 非空且 count>0 → 查表；否则 config.Auth
                // 非空 → 静态比对；两者皆无 → false（安全侧：拒绝）。
                let ok = if !is_auth {
                    false
                } else {
                    match validator {
                        Some(v) if v.count() > 0 => v.validate(&auth_hdr).is_some(),
                        _ if !static_auth.is_empty() => auth_hdr == static_auth,
                        _ => false,
                    }
                };

                if ok {
                    // Go hub.go:49-53/102-105：233 + Hysteria-* 头
                    let resp = http::Response::builder()
                        .status(crate::config::StatusAuthOK)
                        .header(crate::config::ResponseHeaderUDPEnabled, "true")
                        // Go hub.go:51 本端 BrutalDown（客户端协商 UseBrutal 的 down）。
                        .header(
                            crate::config::CommonHeaderCCRX,
                            quic_params.brutal_down.to_string(),
                        )
                        .header(crate::config::CommonHeaderPadding, "0")
                        .body(());
                    match resp {
                        Ok(r) => {
                            let _ = stream.send_response(r).await;
                            let _ = stream.finish().await;
                        },
                        Err(_) => bail!(),
                    }
                    // 票 ijvn：h3 server 不可在此立即 drop——内部 qpack/控制流
                    // drop 会向对端发 STOP/RESET（对 qpack 流是协议违规，
                    // client h3 driver 会因此关闭整条 QUIC 连接），也不可继续
                    // poll accept（会抢 raw bidi stream）。移交 detached task
                    // 挂起持有（不 poll），QUIC 连接完全关闭后随 task drop 回收
                    // ——替代旧 `mem::forget`：h3 状态生命周期 = 连接生命周期，
                    // 连接 churn 不再累积泄漏。
                    let hold_conn = conn.clone();
                    // §3.5.6 ①类：持有任务归连接账本（连接终结自然退出；停机随
                    // scope abort，此时对端连接已一并关闭，drop 安全）。拒发分流
                    // 与计数归持有件（R3/S7 共享件）；拒发 = h3 状态不滞留（随
                    // 本连接 drop 回收——与修复前 mem::forget 形态相比是安全侧）。
                    let _ = scope.spawn(async move {
                        let _held = h3_server;
                        let _ = hold_conn.closed().await;
                        // conn closed：对端不再消费流，此刻 drop 安全
                    });
                    return Some(client_down);
                }

                // masquerade（Go hub.go:112-117：AuthHTTP false → masqHandler.ServeHTTP）
                // 反代面需要 body（Go `r.Body`）→ 汇总 h3 数据帧（bd 4zcki）。
                //
                // bd nm37b：这里是**预认证**阶段，原实现在无上限地全量聚合
                // （~8MiB/流 × 并发即可放大内存）。加 [`MAX_MASQ_BODY_BYTES`] 上界：
                // 超出回 413 并结束该请求（Go 是流式转发，本栈因 body 类型是
                // `Vec<u8>` 只能聚合，故用上界兜底）。
                //
                // GH #223：字节上界之外还要**总时限**——发完 HEADERS 后不发 body
                // （或逐字节滴灌）可无限期占住 auth task / h3 流 / body Vec。时限
                // 包住整个聚合循环（不是每次读重置）⇒ 滴灌无法续命。到期按预认证
                // 失败收尾：结束本请求并关连接（与请求头超时同策；Go 无此保护，
                // 属加固——预认证阶段无合法慢 body 场景）。
                let mut body = Vec::new();
                let mut too_large = false;
                let read_body = async {
                    use bytes::Buf as _;
                    while let Ok(Some(mut chunk)) = stream.recv_data().await {
                        while chunk.has_remaining() {
                            let part = chunk.chunk();
                            if body.len() + part.len() > crate::config::MAX_MASQ_BODY_BYTES {
                                too_large = true;
                                break;
                            }
                            body.extend_from_slice(part);
                            chunk.advance(part.len());
                        }
                        if too_large {
                            break;
                        }
                    }
                };
                if tokio::time::timeout(masq_body_deadline, read_body).await.is_err() {
                    crate::LOG.debug(format!(
                        "masq: h3 request body not fully received within {masq_body_deadline:?}, dropping connection"
                    ));
                    bail!();
                }
                if too_large {
                    crate::LOG.debug(format!(
                        "masq: h3 request body exceeded {} bytes, replying 413",
                        crate::config::MAX_MASQ_BODY_BYTES
                    ));
                    if let Ok(r) = http::Response::builder().status(413u16).body(()) {
                        let _ = stream.send_response(r).await;
                    }
                    let _ = stream.finish().await;
                    continue;
                }
                let masq_req = crate::hub::MasqRequest {
                    method: method.clone(),
                    path: path_and_query.clone().unwrap_or_else(|| path.clone()),
                    headers: req_headers.clone(),
                    host: host.clone(),
                    body,
                    // Go h3 请求的 `r.RemoteAddr` 来自 QUIC 连接对端（quic-go
                    // server_conn.go:167）；xForwarded 的 XFF 取这里的 IP。
                    remote_ip: Some(conn.remote_address().ip()),
                };
                let (status, headers, mut body) = masq.serve_request(masq_req).await;
                let mut builder = http::Response::builder().status(status);
                for (k, v) in &headers {
                    builder = builder.header(k.as_str(), v.as_str());
                }
                match builder.body(()) {
                    Ok(r) => {
                        let _ = stream.send_response(r).await;
                        // 文件体逐块流式写出（GH #238）：常驻内存 = 一块。
                        while let Some(chunk) = body.next_chunk().await {
                            if stream.send_data(chunk).await.is_err() {
                                break; // 对端取消：句柄随 body drop 关闭
                            }
                        }
                        let _ = stream.finish().await;
                    },
                    Err(_) => bail!(),
                }
                // 连接保持，继续处理后续请求（Go h3 server 持续 serve）
            },
            Ok(None) => bail!(),
            Err(e) => {
                crate::LOG.debug(format!("error={e:?} h3 accept ended"));
                bail!();
            },
        }
    }
}

// ===== 切片1c: QuinnHttp3Server + DefaultRequestHandler + Salamander =====

use std::collections::HashMap;

use crate::hub::{
    AuthRequest, AuthResponse, HysteriaHttp3Server, HysteriaRequestHandler, MasqueradeHandler,
};

/// Salamander XOR 混淆（对应 Go `salamander.Salamander`）。
///
/// 将响应 body 与 key 循环 XOR。key 为空时不混淆。
pub fn salamander_obfuscate(data: &mut [u8], key: &[u8]) {
    if key.is_empty() {
        return;
    }
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= key[i % key.len()];
    }
}

/// h3 server 实现的 [`HysteriaHttp3Server`]。
pub struct QuinnHttp3Server;

impl HysteriaHttp3Server for QuinnHttp3Server {
    fn serve_quic_conn(
        &self,
        conn: Arc<dyn QuicConn>,
        handler: Arc<dyn HysteriaRequestHandler>,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        Box::pin(async move {
            let quinn_conn = match conn.as_quinn_connection() {
                Some(c) => c.clone(),
                None => return,
            };
            // masquerade 的 `X-Forwarded-For` 取连接对端（Go h3 `r.RemoteAddr` 同源）；
            // 连接级常量，clone 进各请求任务。
            let remote_ip = quinn_conn.remote_address().ip();
            let mut h3_conn =
                match h3::server::Connection::new(h3_quinn::Connection::new(quinn_conn)).await {
                    Ok(c) => c,
                    Err(_) => return,
                };
            loop {
                match h3_conn.accept().await {
                    Ok(Some(resolver)) => {
                        let h = handler.clone();
                        #[allow(
                            clippy::disallowed_methods,
                            reason = "②豁免（bd kwevg · §3.5.6）：数据面连接任务（h3 请求 resolver 泵）；数据面泵：寿命 = 该 QUIC 连接（h3 请求 pump 随连接关闭自终），坑约束⑫ 数据面零改动红线，不迁托管口"
                        )]
                        tokio::spawn(async move {
                            let (req, mut stream) = match resolver.resolve_request().await {
                                Ok(v) => v,
                                Err(_) => return,
                            };
                            let method = req.method().to_string();
                            let path = req.uri().path().to_string();
                            let path_and_query =
                                req.uri().path_and_query().map(|s| s.as_str().to_string());
                            let host = req.uri().host().unwrap_or(config::URLHost).to_string();
                            let hdrs: HashMap<String, String> = req
                                .headers()
                                .iter()
                                .map(|(k, v)| {
                                    (
                                        k.as_str().to_string(),
                                        v.to_str().unwrap_or_default().to_string(),
                                    )
                                })
                                .collect();
                            let auth_header = req
                                .headers()
                                .get(config::RequestHeaderAuth)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            let brutal_down = req
                                .headers()
                                .get(config::CommonHeaderCCRX)
                                .and_then(|v| v.to_str().ok())
                                .and_then(|s| s.parse::<u64>().ok())
                                .unwrap_or(0);
                            drop(req);

                            let auth_req = AuthRequest {
                                method: method.clone(),
                                host: host.clone(),
                                path: path.clone(),
                                auth_header: auth_header.clone(),
                                brutal_down_bps: brutal_down,
                            };

                            // 尝试 auth
                            if let Some(auth_resp) = h.try_auth(&auth_req).await {
                                let resp = http::Response::builder()
                                    .status(auth_resp.status_code)
                                    // Go strconv.FormatBool——"true"/"false"，非 "rl"
                                    .header(
                                        "Hysteria-UDP",
                                        if auth_resp.udp_enabled { "true" } else { "false" },
                                    )
                                    .header(
                                        config::CommonHeaderCCRX,
                                        auth_resp.brutal_down_bps.to_string(),
                                    )
                                    .header(config::CommonHeaderPadding, &auth_resp.padding)
                                    .body(())
                                    .expect("fixed status + trusted-config header values");
                                let _ = stream.send_response(resp).await;
                            } else {
                                // Masquerade（反代面需要 body：汇总 h3 数据帧）
                                let masq = h.masquerade();
                                let mut body = Vec::new();
                                {
                                    use bytes::Buf as _;
                                    while let Ok(Some(mut chunk)) = stream.recv_data().await {
                                        while chunk.has_remaining() {
                                            let part = chunk.chunk();
                                            body.extend_from_slice(part);
                                            chunk.advance(part.len());
                                        }
                                    }
                                }
                                let masq_req = crate::hub::MasqRequest {
                                    method: method.clone(),
                                    path: path_and_query.clone().unwrap_or_else(|| path.clone()),
                                    headers: hdrs.clone(),
                                    host: host.clone(),
                                    body,
                                    remote_ip: Some(remote_ip),
                                };
                                let (status, headers, mut body) =
                                    masq.serve_request(masq_req).await;
                                let mut builder = http::Response::builder().status(status);
                                for (k, v) in &headers {
                                    builder = builder.header(k.as_str(), v.as_str());
                                }
                                let resp = builder
                                    .body(())
                                    .expect("masquerade headers are trusted config values");
                                let _ = stream.send_response(resp).await;
                                // 文件体逐块流式写出（GH #238）：常驻内存 = 一块。
                                while let Some(chunk) = body.next_chunk().await {
                                    if stream.send_data(chunk).await.is_err() {
                                        break; // 对端取消：句柄随 body drop 关闭
                                    }
                                }
                            }
                            let _ = stream.finish().await;
                        });
                    },
                    Ok(None) => break,
                    Err(_) => break,
                }
            }
        })
    }
}

/// 默认请求处理器（对应 Go `httpHandler`）。
///
/// 路由：POST /auth → 验证 → 233/拒绝；其他 → masquerade handler。
pub struct DefaultRequestHandler {
    validator: Option<Arc<dyn crate::hub::AuthValidator>>,
    masq: Arc<dyn MasqueradeHandler>,
    on_new_conn: Arc<dyn Fn(Arc<InterStreamConn>) + Send + Sync>,
    #[allow(dead_code)] // Go 对齐装配面：salamander obfs key，接线待批
    salamander_key: Vec<u8>,
}

impl DefaultRequestHandler {
    #[must_use]
    pub fn new(
        validator: Option<Arc<dyn crate::hub::AuthValidator>>,
        masq: Arc<dyn MasqueradeHandler>,
        on_new_conn: Arc<dyn Fn(Arc<InterStreamConn>) + Send + Sync>,
        salamander_key: Vec<u8>,
    ) -> Self {
        Self { validator, masq, on_new_conn, salamander_key }
    }
}

impl HysteriaRequestHandler for DefaultRequestHandler {
    fn try_auth(
        &self,
        req: &AuthRequest,
    ) -> Pin<Box<dyn std::future::Future<Output = Option<AuthResponse>> + Send>> {
        let validator = self.validator.clone();
        let req = req.clone();
        Box::pin(async move {
            if req.method != "POST" || req.path != config::URLPath {
                return None;
            }
            let validator = validator?;
            let _user = validator.validate(&req.auth_header)?;
            // Auth OK → respond 233
            Some(AuthResponse {
                status_code: config::StatusAuthOK,
                udp_enabled: true,
                brutal_down_bps: req.brutal_down_bps,
                padding: "0".into(),
            })
        })
    }

    fn dispatch_tcp_stream(
        &self,
        stream: Arc<dyn QuicStream>,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        let on_new = self.on_new_conn.clone();
        Box::pin(async move {
            let conn = Arc::new(InterStreamConn::new(stream, local, remote, false));
            on_new(conn);
        })
    }

    fn masquerade(&self) -> Arc<dyn MasqueradeHandler> {
        self.masq.clone()
    }
}

#[cfg(test)]
mod masq_tests {
    use super::*;

    #[test]
    fn salamander_empty_key_noop() {
        let mut data = b"hello".to_vec();
        salamander_obfuscate(&mut data, b"");
        assert_eq!(&data, b"hello");
    }

    #[test]
    fn salamander_xor_roundtrip() {
        let original = b"test data 123".to_vec();
        let key = b"secret";
        let mut data = original.clone();
        salamander_obfuscate(&mut data, key);
        assert_ne!(&data, &original, "XOR should change data");
        salamander_obfuscate(&mut data, key);
        assert_eq!(&data, &original, "double XOR should restore");
    }

    #[test]
    fn salamander_key_shorter_than_data() {
        let key = b"ab";
        let data = b"abcdef".to_vec();
        let mut encrypted = data.clone();
        salamander_obfuscate(&mut encrypted, key);
        // verify each byte: data[i] ^ key[i % 2]
        assert_eq!(encrypted[0], b'a' ^ b'a');
        assert_eq!(encrypted[1], b'b' ^ b'b');
        assert_eq!(encrypted[2], b'c' ^ b'a');
        assert_eq!(encrypted[3], b'd' ^ b'b');
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /// 日志捕获（级别, message）：共用 crate 级测试件
    /// （`crate::test_log`，三处可见化用例同一形态，禁各模块各抄一份）。
    use crate::test_log::CaptureLogs;

    /// E6 现场回显：Drop 时把捕获到的 tracing 日志刷到 stderr。
    /// libtest 只展示失败用例的捕获输出 ⇒ 成功路径不可见（bd gqpck 取证用）。
    struct LogDumpOnDrop(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

    impl Drop for LogDumpOnDrop {
        // 失败现场必须走 stderr：libtest 只回显失败用例的捕获输出，写日志宏（xray_frame LOG）
        // 反而被 sink 吞掉。
        #[allow(
            clippy::print_stderr,
            reason = "测试：失败现场回显，libtest 只展示失败用例的 stderr"
        )]
        fn drop(&mut self) {
            let logs = self.0.lock().expect("log capture lock");
            if logs.is_empty() {
                return;
            }
            eprintln!("---- tracing captured ({} lines) ----", logs.len());
            for line in logs.iter() {
                eprintln!("{line}");
            }
        }
    }

    /// x2ywg 判别器：QUIC accept 循环 panic 后必须 error! 留痕（否则 endpoint
    /// clone 留在 listener 里 = 端口仍绑、永不 accept、零线索）。删掉
    /// [`spawn_supervised_accept_loop`] 里的 `supervise_accept_loop` → 本测试红。
    #[tokio::test]
    async fn quic_accept_loop_panic_is_reported() {
        let logs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let _guard = tracing::subscriber::set_default(CaptureLogs(std::sync::Arc::clone(&logs)));
        let addr: SocketAddr = "127.0.0.1:9527".parse().expect("addr");
        // 账本必须在测试存活期内持有：泵与监控都住在它里面。
        let scope = xray_frame::scope::ComponentScope::new("hysteria-quic:supervise-test");
        let _ = spawn_supervised_accept_loop(&scope, addr, async {
            panic!("hysteria accept loop exploded")
        });
        // 监督 task 与被监督 task 的调度次序不确定：墙钟截止轮询等到监控落日志
        // （取时走 clock 端口，裸 Instant::now 被 lint 禁）
        let deadline = xray_frame::compat::clock().now_instant() + Duration::from_secs(5);
        loop {
            // 只等目标 error 行：同进程其它初始化日志（compat facade 的 DEBUG）会先落地，
            // 「有任何一行就 break」会让断言读到无关行必红（非本判定器语义）。
            if logs.lock().expect("log capture lock").iter().any(|m| m.contains("ERROR")) {
                break;
            }
            assert!(
                xray_frame::compat::clock().now_instant() < deadline,
                "accept 循环 panic 无任何日志 = 静默死亡（端口仍绑、永不 accept）"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let got = logs.lock().expect("log capture lock");
        assert!(
            got.iter().any(|m| m.contains("ERROR")
                && m.contains("hysteria-quic")
                && m.contains("127.0.0.1:9527")
                && m.contains("hysteria accept loop exploded")),
            "意外退出必须 error 级留痕（含 tag/local/panic 摘要），实际: {got:?}"
        );
    }

    /// 确保 rustls CryptoProvider 在并行测试中只初始化一次
    fn ensure_crypto_provider() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
    }

    /// quicParams 全字段 → `QuicConfig` → 窗口/keepalive/MTU 决策（Go dialer.go:85-115 /
    /// hub.go:264-294 对齐；quinn 无 getter，断言决策纯函数 + build 不 panic）。
    #[test]
    fn transport_config_maps_all_quic_fields() {
        use xray_proto::xray::transport::internet::QuicParams;
        let qp = QuicParams {
            congestion: "bbr".into(),
            bbr_profile: "aggressive".into(),
            brutal_up: 13_107_200,
            init_stream_receive_window: 16_384,
            max_stream_receive_window: 65_536,
            init_conn_receive_window: 32_768,
            max_conn_receive_window: 131_072,
            max_idle_timeout: 45,
            keep_alive_period: 15,
            disable_path_mtu_discovery: true,
            max_incoming_streams: 64,
            ..QuicParams::default()
        };
        let qc = QuicConfig::from_params(&qp);
        // 秒 → 毫秒（Go time.Duration(quicParams.MaxIdleTimeout) * time.Second）
        assert_eq!(qc.max_idle_timeout_ms, 45_000);
        assert_eq!(qc.keep_alive_period_ms, 15_000);
        assert_eq!(qc.max_incoming_streams, 64);
        assert!(qc.disable_path_mtu_discovery);
        // CC 字段透传（auth 后 apply_negotiated 消费）
        assert_eq!(qc.congestion, "bbr");
        assert_eq!(qc.bbr_profile, "aggressive");
        assert_eq!(qc.brutal_up, 13_107_200);
        // quic-go Initial（初始信用）/ Max（auto-tune 上限）→ quinn 单固定窗口取 max
        assert_eq!(receive_windows(&qc), (65_536, 131_072));
        // build 不 panic（CC 槽位行为由 quinn_bridge 自测覆盖）
        let _ = build_hysteria_transport_config(&qc);
    }

    /// 默认 quicParams：窗口 8MiB / 20MiB（Go 8388608 与 8388608*5/2）。
    #[test]
    fn transport_config_default_windows() {
        let qc =
            QuicConfig::from_params(&xray_proto::xray::transport::internet::QuicParams::default());
        assert_eq!(receive_windows(&qc), (8_388_608, 20_971_520));
        assert!(!qc.disable_path_mtu_discovery);
        assert_eq!(qc.keep_alive_period_ms, 0, "Go keep-alive 默认关闭（dialer.go:113-115 注释）");
    }

    /// rjo9 + bd x8vsd + GH #231：单帧上限（TP 广告 + 准入判据）与收包队列预算
    /// 是两个独立旋钮。
    ///
    /// - 单帧 = DATAGRAM_RECEIVE_WINDOW（对端 payload 物理上限 + quinn 记账开销）； 直接取 Go 的
    ///   1200 会让实际可收 payload 只剩 1168（见 config 常量注释）。
    /// - 队列预算 = DATAGRAM_RECEIVE_QUEUE_BUDGET，且**永不低于**单帧上限
    ///   （低于时满帧会被队列循环瞬间挤掉）。
    #[test]
    fn transport_config_datagram_frame_and_queue_are_split() {
        let window = crate::config::DATAGRAM_RECEIVE_WINDOW;
        let budget = crate::config::DATAGRAM_RECEIVE_QUEUE_BUDGET;
        let qc = QuicConfig::default_for_hysteria();
        let (t, _) = build_hysteria_transport_config(&qc);
        let dbg = format!("{t:?}");
        assert!(
            dbg.contains(&format!("max_datagram_frame_size: Some({window})")),
            "单帧上限必须为 DATAGRAM_RECEIVE_WINDOW，实际: {dbg}"
        );
        assert!(
            dbg.contains(&format!("datagram_receive_buffer_size: Some({budget})")),
            "队列预算必须为 DATAGRAM_RECEIVE_QUEUE_BUDGET（独立于单帧上限），实际: {dbg}"
        );

        // 参数化：自定义单帧上限只改 frame 旋钮，队列预算不动
        let mut qc2 = qc.clone();
        qc2.max_datagram_frame_size = 1500;
        let (t2, _) = build_hysteria_transport_config(&qc2);
        let dbg2 = format!("{t2:?}");
        assert!(dbg2.contains("max_datagram_frame_size: Some(1500)"), "实际: {dbg2}");
        assert!(
            dbg2.contains(&format!("datagram_receive_buffer_size: Some({budget})")),
            "队列预算不得随单帧上限变化，实际: {dbg2}"
        );

        // 单帧上限超过队列预算时，预算抬到单帧之上（否则满帧被瞬间挤掉）
        let mut qc3 = qc.clone();
        qc3.max_datagram_frame_size = (budget + 4096) as u64;
        let (t3, _) = build_hysteria_transport_config(&qc3);
        assert!(
            format!("{t3:?}")
                .contains(&format!("datagram_receive_buffer_size: Some({})", budget + 4096)),
            "实际: {t3:?}"
        );
    }

    /// bd x8vsd：广告值必须覆盖「对端单包 payload 物理上限 + quinn 记账开销」，
    /// 否则对端合法满帧在本侧被 `oversized datagram` 拆连。
    #[test]
    fn datagram_window_accounts_for_quinn_rx_overhead() {
        // quinn 收包判据按 `size_of::<Datagram>()`（Datagram 只含一个 Bytes）记账——
        // 窗口开销常量必须与该结构尺寸一致，否则广告值与判据脱钩。
        let quinn_rx_overhead = std::mem::size_of::<bytes::Bytes>();
        assert_eq!(crate::config::QUINN_DATAGRAM_RX_OVERHEAD, quinn_rx_overhead);

        let receivable = crate::config::DATAGRAM_RECEIVE_WINDOW - quinn_rx_overhead;
        let peer_max = crate::config::PEER_MAX_DATAGRAM_PAYLOAD;
        assert!(receivable >= peer_max, "可收 payload {receivable} < 对端上限 {peer_max}");
    }

    /// 辅助：构造一对 QuinnQuicConn 对接（loopback）。
    /// 返回 (client_conn, server_conn, server_endpoint)——endpoint 必须由调用方持有，
    /// 否则 drop 后连接进入 idle 关闭流程（30s 后 accept_bi 超时）。
    async fn make_loopback_conn_pair()
    -> (QuinnQuicConn, QuinnQuicConn, std::sync::Arc<quinn::Endpoint>) {
        make_loopback_conn_pair_cfg(None, None).await
    }

    /// 同 [`make_loopback_conn_pair`]，但可注入双方 `TransportConfig`
    /// （datagram 收包窗口 / MTU 类断言用）。
    async fn make_loopback_conn_pair_cfg(
        server_tc: Option<std::sync::Arc<quinn::TransportConfig>>,
        client_tc: Option<std::sync::Arc<quinn::TransportConfig>>,
    ) -> (QuinnQuicConn, QuinnQuicConn, std::sync::Arc<quinn::Endpoint>) {
        ensure_crypto_provider();
        // 生成自签证书
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = cert.key_pair.serialize_der();
        let rustls_cert = rustls::pki_types::CertificateDer::from(cert_der.to_vec());
        let server_crypto = rustls::server::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls_cert],
                rustls::pki_types::PrivateKeyDer::try_from(key_der).unwrap(),
            )
            .unwrap();
        let server_crypto = Arc::new(server_crypto);

        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(server_crypto).unwrap(),
        ));
        if let Some(tc) = server_tc {
            server_config.transport_config(tc);
        }
        let server_endpoint = std::sync::Arc::new(
            quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap(),
        );
        let server_addr = server_endpoint.local_addr().unwrap();

        // client config trust store
        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(cert.cert.der().clone()).unwrap();
        let client_crypto = rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let mut client_config = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(client_crypto).unwrap(),
        ));
        if let Some(tc) = client_tc {
            client_config.transport_config(tc);
        }
        let mut client_endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client_endpoint.set_default_client_config(client_config);

        // ponytail: server_endpoint Arc 必须由调用方持有，否则 task 完成后 endpoint drop
        // → 所有 connection 进入 idle 关闭流程（accept_bi 30s 超时）
        let ep_for_task = std::sync::Arc::clone(&server_endpoint);
        #[allow(clippy::disallowed_methods, reason = "测试：QUIC server 握手任务")]
        let server_task = tokio::spawn(async move {
            let incoming = ep_for_task.accept().await.unwrap();
            let conn = incoming.await.unwrap();
            QuinnQuicConn::new(conn)
        });

        let client_conn = client_endpoint.connect(server_addr, "localhost").unwrap().await.unwrap();
        let client = QuinnQuicConn::new(client_conn);
        let server = server_task.await.unwrap();

        (client, server, server_endpoint)
    }

    /// 票 ijvn：auth 用 h3 server（AuthH3Conn 包装）drop 后连接必须存活
    /// （close 被拦截，raw bidi 继续——替代旧 mem::forget 语义）。
    /// 对照组用裸 h3_quinn Connection 证明 drop 确会关连：测试能抓到
    /// close 未拦截的回归。
    #[tokio::test]
    async fn h3_server_drop_with_wrapper_keeps_conn_open() {
        // —— 对照组：裸 h3_quinn drop 关连 ——
        let (client, server, _ep) = make_loopback_conn_pair().await;
        let h3: h3::server::Connection<h3_quinn::Connection, bytes::Bytes> =
            h3::server::Connection::new(h3_quinn::Connection::new(server.inner().clone()))
                .await
                .unwrap();
        drop(h3);
        let result = server.inner().accept_bi().await;
        assert!(result.is_err(), "bare h3 server drop must close the QUIC conn");
        drop(client);

        // —— 实验组：AuthH3Conn 包装 drop 不关连，raw bidi 可用 ——
        let (client, server, _ep) = make_loopback_conn_pair().await;
        let h3: h3::server::Connection<AuthH3Conn, bytes::Bytes> =
            h3::server::Connection::new(AuthH3Conn::new(server.inner().clone())).await.unwrap();
        drop(h3);
        #[allow(unused_mut, unused_variables)] // 存量清零批次
        let (mut send, mut recv) = client.inner().open_bi().await.unwrap();
        send.write_all(b"hello").await.unwrap();
        send.finish().unwrap();
        let (_s, mut r) =
            tokio::time::timeout(std::time::Duration::from_secs(10), server.inner().accept_bi())
                .await
                .expect("wrapped h3 server drop must NOT close the QUIC conn")
                .unwrap();
        let mut buf = vec![0u8; 5];
        r.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
    }

    #[tokio::test]
    async fn datagram_roundtrip() {
        let (client, server, _ep) = make_loopback_conn_pair().await;

        // client → server datagram
        client.send_datagram(Bytes::from_static(b"hello hysteria")).await.expect("send");

        let received = server.receive_datagram().await.expect("recv");
        assert_eq!(&received[..], b"hello hysteria");
    }

    #[tokio::test]
    async fn datagram_both_directions() {
        let (client, server, _ep) = make_loopback_conn_pair().await;

        client.send_datagram(Bytes::from_static(b"c2s")).await.unwrap();
        let s_recv = server.receive_datagram().await.unwrap();
        assert_eq!(&s_recv[..], b"c2s");

        server.send_datagram(Bytes::from_static(b"s2c")).await.unwrap();
        let c_recv = client.receive_datagram().await.unwrap();
        assert_eq!(&c_recv[..], b"s2c");
    }

    /// bd ndvz3：连接结束原因分类表（裁决：正常关闭不是失败）。只有对端应用层正常关闭
    /// 与本端主动关闭属常规；其余（含对端 QUIC 栈中止 `ConnectionClosed`）一律异常；
    /// 来源不明的 io 错误也按异常（留痕宁多勿漏）。
    #[test]
    fn close_classification_table() {
        use quinn::ConnectionError as E;
        let app_closed = || {
            E::ApplicationClosed(quinn::ApplicationClose {
                error_code: 0u32.into(),
                reason: Bytes::new(),
            })
        };
        assert_eq!(
            classify_quinn_close(&app_closed()),
            ConnEnd::Routine { variant: "ApplicationClosed", why: "对端正常关闭" }
        );
        assert_eq!(
            classify_quinn_close(&E::LocallyClosed),
            ConnEnd::Routine { variant: "LocallyClosed", why: "本端停机" }
        );
        for abnormal in [
            E::Reset,
            E::TimedOut,
            E::VersionMismatch,
            E::CidsExhausted,
            E::ConnectionClosed(quinn::ConnectionClose {
                error_code: quinn::TransportErrorCode::APPLICATION_ERROR,
                frame_type: None,
                reason: Bytes::new(),
            }),
        ] {
            assert_eq!(classify_quinn_close(&abnormal), ConnEnd::Abnormal, "{abnormal:?}");
        }
        assert_eq!(classify_conn_close(&io::Error::other("injected")), ConnEnd::Abnormal);
    }

    /// bd ndvz3：连接结束原因必须 typed 可辨——真 quinn 连接被对端正常关闭后，
    /// `receive_datagram` 的 `io::Error` 内层是原生 `quinn::ConnectionError`（不是 Display
    /// 字符串），与 `accept_bi` 拿到的变体同样分类为常规关闭。修前错误被折成
    /// `"quinn read_datagram: …"` 字符串，泵只能对字符串做匹配。
    #[tokio::test]
    async fn peer_graceful_close_keeps_native_error_and_is_routine() {
        let (client, server, _ep) = make_loopback_conn_pair().await;
        client.close_with_error(0, "bye");

        let dg_err =
            tokio::time::timeout(std::time::Duration::from_secs(10), server.receive_datagram())
                .await
                .expect("对端关闭后 receive_datagram 必须返回（10s 未返 = 挂死）")
                .expect_err("对端关闭后 receive_datagram 必须 Err");
        assert_eq!(dg_err.kind(), io::ErrorKind::Other);
        let native = dg_err
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<quinn::ConnectionError>())
            .expect("内层必须 typed 保留 quinn::ConnectionError");
        assert!(matches!(native, quinn::ConnectionError::ApplicationClosed(_)), "实际: {native:?}");
        assert_eq!(
            classify_conn_close(&dg_err),
            ConnEnd::Routine { variant: "ApplicationClosed", why: "对端正常关闭" }
        );

        let bi_err =
            tokio::time::timeout(std::time::Duration::from_secs(10), server.inner().accept_bi())
                .await
                .expect("对端关闭后 accept_bi 必须返回（10s 未返 = 挂死）")
                .expect_err("对端关闭后 accept_bi 必须 Err");
        assert_eq!(
            classify_quinn_close(&bi_err),
            ConnEnd::Routine { variant: "ApplicationClosed", why: "对端正常关闭" }
        );
    }

    /// bd ndvz3：listener 停机（`ep.close()`）让在途连接的操作以 `LocallyClosed` 结束——
    /// 服务端停机时每条在途连接都会走这条退出路径，必须判为常规关闭（不是失败）。
    #[tokio::test]
    async fn endpoint_close_is_locally_closed_and_routine() {
        let (client, server, ep) = make_loopback_conn_pair().await;
        ep.close(0u32.into(), b"");

        let dg_err =
            tokio::time::timeout(std::time::Duration::from_secs(10), server.receive_datagram())
                .await
                .expect("endpoint 关闭后 receive_datagram 必须返回（10s 未返 = 挂死）")
                .expect_err("endpoint 关闭后 receive_datagram 必须 Err");
        let native = dg_err
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<quinn::ConnectionError>())
            .expect("内层必须 typed 保留 quinn::ConnectionError");
        assert!(matches!(native, quinn::ConnectionError::LocallyClosed), "实际: {native:?}");
        assert_eq!(
            classify_conn_close(&dg_err),
            ConnEnd::Routine { variant: "LocallyClosed", why: "本端停机" }
        );

        let bi_err =
            tokio::time::timeout(std::time::Duration::from_secs(10), server.inner().accept_bi())
                .await
                .expect("endpoint 关闭后 accept_bi 必须返回（10s 未返 = 挂死）")
                .expect_err("endpoint 关闭后 accept_bi 必须 Err");
        assert_eq!(
            classify_quinn_close(&bi_err),
            ConnEnd::Routine { variant: "LocallyClosed", why: "本端停机" }
        );
        drop(client);
    }

    /// bd x8vsd：广告值必须按 quinn 的**收包判据**落定，而不是照抄 Go 的
    /// `MaxDatagramFrameSize=1200`。quinn 判 `payload + size_of::<Datagram>()`（32B）
    /// 超窗口即 `PROTOCOL_VIOLATION("oversized datagram")` 拆连，而 Go 侧按
    /// `AssumePeerMaxDatagramFrameSize` 会话端会发满 1200B payload。
    #[tokio::test]
    async fn datagram_1200_and_1414_payload_survive_default_window() {
        // 服务端 = 生产 builder（被断言的广告值来源）
        let (server_tc, _slot) =
            build_hysteria_transport_config(&QuicConfig::default_for_hysteria());
        // 客户端 initial_mtu 抬到 1452 才发得出 1200B payload
        // （quinn max_size = mtu − 1RTT 头 29 − 帧界 9）
        let mut client_tc = quinn::TransportConfig::default();
        client_tc.initial_mtu(1452);
        client_tc.datagram_receive_buffer_size(Some(4096));

        let (client, server, _ep) =
            make_loopback_conn_pair_cfg(Some(Arc::new(server_tc)), Some(Arc::new(client_tc))).await;

        // 1200 = Go hysteria 会话端按 AssumePeer 发满的 payload；1414 = 1452 MTU 下
        // 单包 payload 上限（quinn max_size），两者都必须整包到达。
        for payload_len in [1200usize, 1414] {
            let payload = vec![0xABu8; payload_len];
            client.send_datagram(Bytes::from(payload.clone())).await.expect("send payload");
            let got =
                tokio::time::timeout(std::time::Duration::from_secs(10), server.receive_datagram())
                    .await
                    .unwrap_or_else(|_| {
                        panic!(
                            "{payload_len}B datagram must be delivered (conn must not be torn down)"
                        )
                    })
                    .expect("receive datagram");
            assert_eq!(got.len(), payload.len(), "payload must arrive intact");
            assert_eq!(&got[..], &payload[..]);
        }
    }

    /// GH #231：单帧上限与队列预算分离后，应用泵未取走前到达的**突发**不得被
    /// quinn 丢最旧。上游把两个角色压成同一个值（= 一帧）⇒ 背靠背两包必丢先到的
    /// 那个；本仓的 64 KiB 队列预算必须整批保住（含满帧与小帧混排，FIFO 顺序）。
    #[tokio::test]
    async fn datagram_burst_survives_receive_queue_budget() {
        // 服务端 = 生产 builder（队列预算来源）
        let (server_tc, _slot) =
            build_hysteria_transport_config(&QuicConfig::default_for_hysteria());
        // 客户端 initial_mtu 抬到 1452 才发得出满帧；接收侧不参与本断言
        let mut client_tc = quinn::TransportConfig::default();
        client_tc.initial_mtu(1452);
        client_tc.max_datagram_frame_size(Some(4096));
        client_tc.datagram_receive_buffer_size(Some(4096));

        let (client, server, _ep) =
            make_loopback_conn_pair_cfg(Some(Arc::new(server_tc)), Some(Arc::new(client_tc))).await;

        // 满帧 / 小帧混排：任何一包被挤掉都会让后续断言错位（FIFO）。
        let sizes = [1414usize, 1, 1414, 3, 1414, 64, 1200, 1414];
        for (i, len) in sizes.iter().enumerate() {
            let payload = vec![i as u8; *len];
            client.send_datagram(Bytes::from(payload)).await.expect("send burst datagram");
        }
        // 全部入队后再开始取：应用泵调度延迟期间的突发必须整批存活。
        for (i, len) in sizes.iter().enumerate() {
            let got =
                tokio::time::timeout(std::time::Duration::from_secs(10), server.receive_datagram())
                    .await
                    .unwrap_or_else(|_| panic!("burst datagram #{i} ({len}B) was dropped"))
                    .expect("receive burst datagram");
            assert_eq!(got.len(), *len, "burst datagram #{i} length");
            assert!(got.iter().all(|b| *b == i as u8), "burst datagram #{i} payload");
        }
    }

    /// GH #251：`finalmask.udp` 链（salamander → mkcp-legacy）包在 socket 上后，
    /// 真实 QUIC 握手 + DATAGRAM 双向往返必须成立——这是「整条链按配置顺序、
    /// 双向对称地接到 hysteria QUIC 端点」的端到端证据（桥接泵 / 写就绪唤醒 /
    /// 客户端源地址归一化全在内；链路单测见 `masked_socket::tests`）。
    #[tokio::test]
    async fn obfs_chain_carries_quic_handshake_and_datagrams() {
        use crate::salamander_socket::{UdpObfs, parse_udp_obfs};

        ensure_crypto_provider();
        let fm: serde_json::Value = serde_json::from_str(
            r#"{"udp":[{"type":"salamander","settings":{"password":"obfs-secret-1"}},{"type":"mkcp-legacy","settings":{}}]}"#,
        )
        .unwrap();
        let client_obfs = parse_udp_obfs(Some(&fm)).unwrap().expect("chain");
        let server_obfs = parse_udp_obfs(Some(&fm)).unwrap().expect("chain");
        assert!(matches!(client_obfs, UdpObfs::Chain(_)), "多条目必须走通用链");

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let server_crypto = rustls::server::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec())],
                rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap(),
            )
            .unwrap();
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(server_crypto).unwrap(),
        ));
        let mut server_tc = quinn::TransportConfig::default();
        server_tc.datagram_receive_buffer_size(Some(64 * 1024));
        server_config.transport_config(Arc::new(server_tc));

        let sockopt = xray_transport::sockopt::SocketOptions::default();
        let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let server_ep = server_obfs.server_endpoint(server_config, any, &sockopt).await.unwrap();
        let server_addr = server_ep.local_addr().unwrap();
        let mut client_ep = client_obfs.client_endpoint(any, &sockopt).await.unwrap();

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let client_crypto =
            rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
        let mut client_config = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(client_crypto).unwrap(),
        ));
        let mut client_tc = quinn::TransportConfig::default();
        client_tc.datagram_receive_buffer_size(Some(64 * 1024));
        client_config.transport_config(Arc::new(client_tc));
        client_ep.set_default_client_config(client_config);

        #[allow(clippy::disallowed_methods, reason = "测试：QUIC server 握手任务")]
        let server_task = tokio::spawn(async move {
            let incoming = server_ep.accept().await.expect("accept");
            incoming.await.expect("handshake")
        });
        let client = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client_ep.connect(server_addr, "localhost").unwrap(),
        )
        .await
        .expect("握手超时（链上 QUIC 不通）")
        .expect("握手失败");
        let server = server_task.await.unwrap();

        client.send_datagram(Bytes::from_static(b"chain-up")).unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_secs(5), server.read_datagram())
            .await
            .expect("上行 datagram 超时")
            .expect("读上行 datagram");
        assert_eq!(&got[..], b"chain-up");

        server.send_datagram(Bytes::from_static(b"chain-down")).unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_secs(5), client.read_datagram())
            .await
            .expect("下行 datagram 超时")
            .expect("读下行 datagram");
        assert_eq!(&got[..], b"chain-down");
    }

    /// vendor/quinn-proto 的 assume-peer patch 守卫（bd nza5s）：对端不广告
    /// max_datagram_frame_size TP（quic-go hysteria2 client 自 2026-09-01 起
    /// `OmitMaxDatagramFrameSize=true`）时，本侧**发送**上限必须按本地 path MTU 推出，
    /// 而不是像上游那样返回 None —— 否则服务端回包全被 `UnsupportedByPeer` 拒掉
    /// （hysteria2 UDP 下行断流）。0.11.19 上游仍无等价 API。
    ///
    /// 只断言发送侧：quinn 的 `datagram_receive_buffer_size(None)` 同时关掉本地接收
    /// （Go 只省略广告、仍收包），故这里不投递到对端。
    #[tokio::test]
    async fn send_side_max_datagram_when_peer_omits_tp() {
        let (server_tc, _slot) =
            build_hysteria_transport_config(&QuicConfig::default_for_hysteria());
        let mut client_tc = quinn::TransportConfig::default();
        client_tc.datagram_receive_buffer_size(None); // = 对端 OmitMaxDatagramFrameSize

        let (_client, server, _ep) =
            make_loopback_conn_pair_cfg(Some(Arc::new(server_tc)), Some(Arc::new(client_tc))).await;

        let max = server
            .inner()
            .max_datagram_size()
            .expect("assume-peer patch：对端未广告也须给出上限（上游此处返 None）");
        assert!(max > 1000, "上限须由本地 MTU 推导（1KiB 以上），实际 {max}");
        server
            .send_datagram(Bytes::from_static(b"downlink"))
            .await
            .expect("对端未广告 TP 时服务端仍须能发 datagram");
    }

    #[tokio::test]
    async fn remote_addr_populated_after_handshake() {
        // ponytail: quinn::Connection::local_ip 返 None/unspecified（端口不维护），
        // hysteria transport 只用 local_addr 做日志。仅验证 remote_addr 含真实 IP+端口。
        let (client, server, _ep) = make_loopback_conn_pair().await;
        assert_eq!(client.remote_addr().ip(), std::net::IpAddr::V4("127.0.0.1".parse().unwrap()));
        assert_eq!(server.remote_addr().ip(), std::net::IpAddr::V4("127.0.0.1".parse().unwrap()));
        assert_ne!(client.remote_addr().port(), 0);
        assert_ne!(server.remote_addr().port(), 0);
    }

    #[tokio::test]
    async fn close_with_error_no_panic() {
        let (client, _server, _ep) = make_loopback_conn_pair().await;
        client.close_with_error(0x100, "test close");
        // 不 panic 即通过
    }

    #[tokio::test]
    async fn stream_construct_via_trait() {
        // ponytail: stream roundtrip 需 quinn client/server endpoint 双向 accept_bi 调度，
        // current-thread runtime + idle_timeout(30s) 下易超时。stream 实际工作由
        // transport.open_stream 在 hysteria 切片1b 中接入。本测试仅验证 QuinnQuicStream
        // 构造不 panic + 地址字段正确。
        let (client, _server, _ep) = make_loopback_conn_pair().await;
        let (c_send, c_recv) = client.inner().open_bi().await.expect("open_bi");
        let stream =
            QuinnQuicStream::new(c_send, c_recv, client.local_addr(), client.remote_addr());
        assert_eq!(stream.local_addr(), client.local_addr());
        assert_eq!(stream.remote_addr(), client.remote_addr());
    }

    /// bd 2jxr8：QUIC 干净 FIN（`poll_read` 返回 Ok(0)）必须按 EOF 传播——
    /// `HysteriaConn` 读到 0 字节而不是 `UnexpectedEof` 错误（后者让 bridge 误判
    /// 真实 I/O 错误并 abort 对向写腿，origin 响应尾部被截断）；stream reset 仍报错。
    #[tokio::test]
    async fn clean_fin_is_eof_and_reset_stays_error() {
        use std::time::Duration;

        use tokio::io::AsyncReadExt;

        use crate::conn::{HysteriaConn, QuicStream};

        ensure_crypto_provider();

        // —— 干净 FIN：server 写尾部字节后 finish；client 读尽后必须 Ok(0) EOF ——
        let (client, server, _ep) = make_loopback_conn_pair().await;
        let (mut c_send, c_recv) = client.inner().open_bi().await.expect("open_bi");
        // quinn open_bi 懒发帧：先写一字节让 server accept_bi 收到流。
        c_send.write_all(b"x").await.expect("open stream");
        let (mut s_send, _s_recv) =
            tokio::time::timeout(Duration::from_secs(10), server.inner().accept_bi())
                .await
                .expect("accept_bi timeout")
                .expect("accept_bi");
        let tail = b"origin-close-tail-bytes";
        s_send.write_all(tail).await.expect("server write tail");
        s_send.finish().expect("server finish");

        let qs: Arc<dyn QuicStream> = Arc::new(QuinnQuicStream::new(
            c_send,
            c_recv,
            client.local_addr(),
            client.remote_addr(),
        ));
        let isc =
            Arc::new(InterStreamConn::new(qs, client.local_addr(), client.remote_addr(), false));
        let mut conn = HysteriaConn::new(isc);
        tokio::time::timeout(Duration::from_secs(10), async {
            let mut got = vec![0u8; tail.len()];
            conn.read_exact(&mut got).await.expect("read tail");
            assert_eq!(&got, &tail[..], "FIN 前的尾部字节必须完整到达");
            let mut eof = [0u8; 1];
            assert_eq!(
                conn.read(&mut eof).await.expect("clean FIN must be EOF, not error"),
                0,
                "clean FIN 必须映射为 EOF(0)，不得是 UnexpectedEof"
            );
        })
        .await
        .expect("clean FIN 读路径超时");

        // —— reset：仍是错误（不得吞成 EOF） ——
        let (client, server, _ep) = make_loopback_conn_pair().await;
        let (mut c_send, c_recv) = client.inner().open_bi().await.expect("open_bi");
        c_send.write_all(b"x").await.expect("open stream");
        let (mut s_send, _s_recv) =
            tokio::time::timeout(Duration::from_secs(10), server.inner().accept_bi())
                .await
                .expect("accept_bi timeout")
                .expect("accept_bi");
        s_send.write_all(b"partial").await.expect("write partial");
        s_send.reset(quinn::VarInt::from_u32(7)).expect("reset stream");

        let qs = QuinnQuicStream::new(c_send, c_recv, client.local_addr(), client.remote_addr());
        let mut buf = [0u8; 32];
        let err = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match qs.read(&mut buf).await {
                    Ok(0) => panic!("reset 不得被当作干净 EOF"),
                    Ok(_) => continue,
                    Err(e) => break e,
                }
            }
        })
        .await
        .expect("reset error 超时");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset, "reset 仍须是显式错误: {err:?}");
    }

    /// 集成测试：QuinnListenerFactory (server) ↔ QuinnHysteriaTransport (client) 全链路。
    ///
    /// 验证：UDP bind → QUIC accept → h3 /auth 握手 → raw bidi data stream → on_new_conn。
    /// client dial+auth 后 open_stream，server 经 on_new_conn 收到，echo 回包验证双向通信。
    #[tokio::test]
    async fn listener_factory_full_auth_and_stream_roundtrip() {
        use std::sync::Arc;

        use crate::{
            dialer::{DialDestination, HysteriaTransport},
            hysteria_transport::QuinnHysteriaTransport,
        };

        ensure_crypto_provider();

        // 自签证书
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let server_tls = rustls::server::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();

        // server: QuinnListenerFactory
        let factory = QuinnListenerFactory::new(Arc::new(server_tls));
        let proto_config = Arc::new(crate::proto_config::Config::default());
        let quic_params = Arc::new(xray_proto::xray::transport::internet::QuicParams::default());
        let masq = crate::hub::MasqType::NotFound;
        struct TestValidator;
        impl crate::hub::AuthValidator for TestValidator {
            fn validate(&self, auth: &str) -> Option<String> {
                if auth == "test-secret" { Some("user".into()) } else { None }
            }

            fn count(&self) -> usize {
                1
            }
        }
        let validator: Option<Arc<dyn crate::hub::AuthValidator>> = Some(Arc::new(TestValidator));

        let (stream_tx, mut stream_rx) =
            tokio::sync::mpsc::unbounded_channel::<Arc<InterStreamConn>>();
        let on_new_conn: Arc<dyn Fn(Arc<InterStreamConn>) + Send + Sync> = Arc::new(move |s| {
            let _ = stream_tx.send(s);
        });

        let listener = factory
            .listen(
                "127.0.0.1:0".parse().unwrap(),
                proto_config,
                quic_params,
                masq,
                validator,
                on_new_conn,
                None,
            )
            .await
            .expect("listen should succeed");
        let server_addr = listener.local_addr();

        // client: QuinnHysteriaTransport (insecure verifier for self-signed cert)
        let client_tls = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
        let transport = Arc::new(
            QuinnHysteriaTransport::new(client_tls, "0.0.0.0:0".parse().unwrap())
                .expect("transport"),
        );

        // dial + auth
        let dest = DialDestination { udp_addr: server_addr, host: "localhost".into() };
        let qc = crate::dialer::QuicConfig::default_for_hysteria();
        let conn = transport
            .dial_and_authenticate(&dest, &qc, "test-secret", 0)
            .await
            .expect("dial + auth should succeed");

        // open a data stream
        let stream = transport.open_stream(&conn).await.expect("open_stream");
        // client=true：协议要求首写带 varint(FrameTypeTCPRequest) 前缀——server 的
        // serve_hysteria_connection 读到 0x401 才会经 on_new_conn 投递（生产
        // ClientInstance::tcp 同款；client=false 裸写会被 server 当未知 frame type
        // cancel_read 掉 → 本测试超时）。
        let isc =
            Arc::new(InterStreamConn::new(stream, conn.local_addr(), conn.remote_addr(), true));

        // quinn 0.11 的 open_bi 是 lazy 的——STREAM frame 延迟到首次 write 才发出。
        // 故 client 必须先 write 再等 on_new_conn，否则 server accept_bi 永不返回。
        // 真实 hysteria client 同样在 open 后立即写 FrameTypeTCPRequest+dest。
        let payload = b"hello hysteria!";
        isc.write(payload).await.expect("client write");

        // server 经 accept_bi 收到 stream → on_new_conn
        let server_isc = tokio::time::timeout(std::time::Duration::from_secs(10), stream_rx.recv())
            .await
            .expect("server should receive stream via on_new_conn")
            .expect("channel not empty");

        // echo: server reads → server writes back → client reads
        let mut buf = vec![0u8; payload.len()];
        server_isc.read(&mut buf).await.expect("server read");
        assert_eq!(&buf, payload, "server received client payload");
        server_isc.write(&buf).await.expect("server echo write");

        let mut got = vec![0u8; payload.len()];
        isc.read(&mut got).await.expect("client read echo");
        assert_eq!(&got, payload, "echo roundtrip through QUIC + h3 auth");

        let _ = listener.close().await;
    }

    /// 集成测试：salamander UDP 混淆下的 QUIC 全链路（bd Xray-core-rust-6op）。
    ///
    /// 两端 UDP socket 都包 `[8B salt][XOR(payload, BLAKE2b-256(PSK||salt))]`：
    /// QUIC 握手（Initial/Handshake）+ h3 /auth + bidi stream echo 全部过 XOR。
    /// 不带 obfs 的零行为变化由 `listener_factory_full_auth_and_stream_roundtrip` 钉死。
    #[tokio::test]
    async fn listener_factory_salamander_obfs_roundtrip() {
        use std::sync::Arc;

        use crate::{
            dialer::{DialDestination, HysteriaTransport},
            hysteria_transport::QuinnHysteriaTransport,
            salamander_socket::{UdpObfs, parse_udp_obfs},
        };

        ensure_crypto_provider();

        // finalmask JSON → obfuscator（两端同一 PSK，对齐 Go udpmaskManager 语义）
        let fm: serde_json::Value = serde_json::from_str(
            r#"{"udp":[{"type":"salamander","settings":{"password":"obfs-secret-1"}}]}"#,
        )
        .unwrap();
        let obfs: Option<UdpObfs> = parse_udp_obfs(Some(&fm)).unwrap();
        assert!(obfs.is_some(), "salamander entry must produce an obfs config");

        // 自签证书
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let server_tls = rustls::server::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();

        // server: 带 salamander 的 QuinnListenerFactory
        let factory = QuinnListenerFactory::new(Arc::new(server_tls)).with_obfs(obfs.clone());
        let proto_config = Arc::new(crate::proto_config::Config::default());
        let quic_params = Arc::new(xray_proto::xray::transport::internet::QuicParams::default());
        struct ObfsValidator;
        impl crate::hub::AuthValidator for ObfsValidator {
            fn validate(&self, auth: &str) -> Option<String> {
                if auth == "obfs-secret" { Some("user".into()) } else { None }
            }

            fn count(&self) -> usize {
                1
            }
        }
        let validator: Option<Arc<dyn crate::hub::AuthValidator>> = Some(Arc::new(ObfsValidator));

        let (stream_tx, mut stream_rx) =
            tokio::sync::mpsc::unbounded_channel::<Arc<InterStreamConn>>();
        let on_new_conn: Arc<dyn Fn(Arc<InterStreamConn>) + Send + Sync> = Arc::new(move |s| {
            let _ = stream_tx.send(s);
        });

        let listener = factory
            .listen(
                "127.0.0.1:0".parse().unwrap(),
                proto_config,
                quic_params,
                crate::hub::MasqType::NotFound,
                validator,
                on_new_conn,
                None,
            )
            .await
            .expect("listen with salamander should succeed");
        let server_addr = listener.local_addr();

        // client: 带 salamander 的 QuinnHysteriaTransport
        let client_tls = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
        let transport = Arc::new(
            QuinnHysteriaTransport::new(client_tls, "0.0.0.0:0".parse().unwrap())
                .expect("transport")
                .with_obfs(obfs),
        );

        // dial + auth——QUIC 握手本身就在 salamander XOR 内完成
        let dest = DialDestination { udp_addr: server_addr, host: "localhost".into() };
        let qc = crate::dialer::QuicConfig::default_for_hysteria();
        let conn = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            transport.dial_and_authenticate(&dest, &qc, "obfs-secret", 0),
        )
        .await
        .expect("dial+auth should not hang under salamander")
        .expect("dial + auth through salamander should succeed");

        // bidi stream echo（双向数据均过 XOR）
        let stream = transport.open_stream(&conn).await.expect("open_stream");
        let isc =
            Arc::new(InterStreamConn::new(stream, conn.local_addr(), conn.remote_addr(), true));
        let payload = b"salamander obfs echo!";
        isc.write(payload).await.expect("client write");

        let server_isc = tokio::time::timeout(std::time::Duration::from_secs(10), stream_rx.recv())
            .await
            .expect("server should receive stream via on_new_conn")
            .expect("channel not empty");

        let mut buf = vec![0u8; payload.len()];
        server_isc.read(&mut buf).await.expect("server read");
        assert_eq!(&buf, payload);
        server_isc.write(&buf).await.expect("server echo write");

        let mut got = vec![0u8; payload.len()];
        isc.read(&mut got).await.expect("client read echo");
        assert_eq!(&got, payload, "echo roundtrip through salamander-obfuscated QUIC");

        let _ = listener.close().await;
    }

    /// 集成测试：Gecko 分片混淆（bd a9r8）——与 salamander e2e 同一床，
    /// 配置带 `packetSize` 切 Gecko 模式。QUIC Initial（长头）在 wire 上拆成
    /// 2-8 个分片帧，服务端重组后完成握手 → h3 auth → bidi echo。
    #[tokio::test]
    async fn listener_factory_gecko_obfs_roundtrip() {
        use std::sync::Arc;

        use crate::{
            dialer::{DialDestination, HysteriaTransport},
            hysteria_transport::QuinnHysteriaTransport,
            salamander_socket::{UdpObfs, parse_udp_obfs},
        };

        ensure_crypto_provider();

        // finalmask JSON → gecko 配置（packetSize 字符串区间，Go Int32Range 形态）
        let fm: serde_json::Value = serde_json::from_str(
            r#"{"udp":[{"type":"salamander","settings":{"password":"obfs-secret-1","packetSize":"512-1200"}}]}"#,
        )
        .unwrap();
        let obfs = parse_udp_obfs(Some(&fm)).unwrap();
        assert!(matches!(obfs, Some(UdpObfs::Gecko(_))), "packetSize must select gecko mode");

        // 自签证书
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let server_tls = rustls::server::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();

        let factory = QuinnListenerFactory::new(Arc::new(server_tls)).with_obfs(obfs.clone());
        let proto_config = Arc::new(crate::proto_config::Config::default());
        let quic_params = Arc::new(xray_proto::xray::transport::internet::QuicParams::default());
        struct GeckoValidator;
        impl crate::hub::AuthValidator for GeckoValidator {
            fn validate(&self, auth: &str) -> Option<String> {
                if auth == "obfs-secret" { Some("user".into()) } else { None }
            }

            fn count(&self) -> usize {
                1
            }
        }
        let validator: Option<Arc<dyn crate::hub::AuthValidator>> = Some(Arc::new(GeckoValidator));

        let (stream_tx, mut stream_rx) =
            tokio::sync::mpsc::unbounded_channel::<Arc<InterStreamConn>>();
        let on_new_conn: Arc<dyn Fn(Arc<InterStreamConn>) + Send + Sync> = Arc::new(move |s| {
            let _ = stream_tx.send(s);
        });

        let listener = factory
            .listen(
                "127.0.0.1:0".parse().unwrap(),
                proto_config,
                quic_params,
                crate::hub::MasqType::NotFound,
                validator,
                on_new_conn,
                None,
            )
            .await
            .expect("listen with gecko should succeed");
        let server_addr = listener.local_addr();

        let client_tls = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
        let transport = Arc::new(
            QuinnHysteriaTransport::new(client_tls, "0.0.0.0:0".parse().unwrap())
                .expect("transport")
                .with_obfs(obfs),
        );

        // dial + auth——QUIC 握手包（长头）在 gecko 分片内完成
        let dest = DialDestination { udp_addr: server_addr, host: "localhost".into() };
        let qc = crate::dialer::QuicConfig::default_for_hysteria();
        let conn = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            transport.dial_and_authenticate(&dest, &qc, "obfs-secret", 0),
        )
        .await
        .expect("dial+auth should not hang under gecko")
        .expect("dial + auth through gecko should succeed");

        // bidi stream echo（握手后短头包透传 + 长头路径均被行使）
        let stream = transport.open_stream(&conn).await.expect("open_stream");
        let isc =
            Arc::new(InterStreamConn::new(stream, conn.local_addr(), conn.remote_addr(), true));
        let payload = b"gecko obfs echo!";
        isc.write(payload).await.expect("client write");

        let server_isc = tokio::time::timeout(std::time::Duration::from_secs(10), stream_rx.recv())
            .await
            .expect("server should receive stream via on_new_conn")
            .expect("channel not empty");

        let mut buf = vec![0u8; payload.len()];
        server_isc.read(&mut buf).await.expect("server read");
        assert_eq!(&buf, payload);
        server_isc.write(&buf).await.expect("server echo write");

        let mut got = vec![0u8; payload.len()];
        isc.read(&mut got).await.expect("client read echo");
        assert_eq!(&got, payload, "echo roundtrip through gecko-obfuscated QUIC");

        let _ = listener.close().await;
    }

    /// 集成测试：Brutal 拥塞协商全链路（m9j）。
    ///
    /// client brutal_up=5MB/s + server brutal_down=8MB/s → 响应 CCRX=8MB/s →
    /// `UseBrutal(min(5MB/s, 8MB/s))`；server 侧对称（请求 CCRX=3MB/s）。
    /// 验证协商代码路径（头解析 + apply_negotiated + adapter 热切换）不破坏
    /// 数据面。算法选择语义由 quinn_bridge 单测钉死。
    ///
    /// 带宽取现实量级以覆盖「非钳底」路径（窗口 = 1×bps×rtt，quinn pacing 预算
    /// （GH #236）≫ MTU）。钳底路径
    /// （小带宽 × 亚毫秒 RTT）由 `listener_factory_brutal_low_bandwidth_roundtrip`
    /// 覆盖：钳底本身不再导致停滞（bd gqpck 的窗口语义桥，见 quinn_bridge.rs）。
    // 原 `#[ignore]`（"CI Linux × rustc 1.99 brutal 协商 h3 超时"）已拆（2026-11-08）：
    // 该失败在 Linux 不复现——WSL Ubuntu 上本用例连跑 10/10 通过（0.02s/次），其引用的
    // CI run 在本仓不可解析（404，且不在该日 79 条 run 内），当初三条猜测（rustc 1.99 /
    // quinn-udp GSO / 同族 dxim 单发吞包）均无证据。同族失败的真因已在兄弟用例里定位为
    // 「测试给服务端传 udp_idle_timeout=0」，见 xray-proxy-hysteria/tests/e2e.rs 的
    // hysteria_quic_loopback_udp_relay_roundtrip 注释。
    #[tokio::test]
    async fn listener_factory_brutal_negotiation_roundtrip() {
        use std::sync::Arc;

        use crate::{
            dialer::{DialDestination, HysteriaTransport, QuicConfig},
            hysteria_transport::QuinnHysteriaTransport,
        };

        ensure_crypto_provider();

        // E6（bd gqpck 取证）：quinn 的 endpoint/连接 driver I/O 失败只走 `tracing::error!`，
        // 本 crate 未装全局订阅者 ⇒ 失败现场零线索（「静默 Accept 死亡」无法与正常 close
        // 区分）。线程局部 `set_default`：本用例是 current_thread runtime，客户端/服务端任务
        // 与测试体同线程 ⇒ 事件不漏。Drop 时回显；libtest 只打印失败用例的捕获输出
        // ⇒ 成功路径零噪音。
        let e6_logs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let _e6_capture =
            tracing::subscriber::set_default(CaptureLogs(std::sync::Arc::clone(&e6_logs)));
        let _e6_dump = LogDumpOnDrop(std::sync::Arc::clone(&e6_logs));

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let server_tls = rustls::server::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();

        let factory = QuinnListenerFactory::new(Arc::new(server_tls));
        let proto_config = Arc::new(crate::proto_config::Config::default());
        // server：congestion=""（默认 brutal 协商）+ brutal_up=9MB/s / brutal_down=8MB/s。
        let quic_params = Arc::new(xray_proto::xray::transport::internet::QuicParams {
            congestion: String::new(),
            brutal_up: 9_000_000,
            brutal_down: 8_000_000,
            ..Default::default()
        });
        let masq = crate::hub::MasqType::NotFound;
        struct TestValidator;
        impl crate::hub::AuthValidator for TestValidator {
            fn validate(&self, auth: &str) -> Option<String> {
                if auth == "test-secret" { Some("user".into()) } else { None }
            }

            fn count(&self) -> usize {
                1
            }
        }
        let validator: Option<Arc<dyn crate::hub::AuthValidator>> = Some(Arc::new(TestValidator));

        let (stream_tx, mut stream_rx) =
            tokio::sync::mpsc::unbounded_channel::<Arc<InterStreamConn>>();
        let on_new_conn: Arc<dyn Fn(Arc<InterStreamConn>) + Send + Sync> = Arc::new(move |s| {
            let _ = stream_tx.send(s);
        });

        let listener = factory
            .listen(
                "127.0.0.1:0".parse().unwrap(),
                proto_config,
                quic_params,
                masq,
                validator,
                on_new_conn,
                None,
            )
            .await
            .expect("listen should succeed");
        let server_addr = listener.local_addr();

        let client_tls = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
        let transport = Arc::new(
            QuinnHysteriaTransport::new(client_tls, "0.0.0.0:0".parse().unwrap())
                .expect("transport"),
        );

        // client：brutal_up=5MB/s；请求头 CCRX（brutal_down_bps）=3MB/s。
        let dest = DialDestination { udp_addr: server_addr, host: "localhost".into() };
        let qc = QuicConfig {
            congestion: String::new(),
            brutal_up: 5_000_000,
            bbr_profile: "standard".into(),
            ..QuicConfig::default_for_hysteria()
        };
        // 15s 上限（对齐兄弟用例 `hysteria_transport.rs:442-447` 既有写法；bd gqpck）：
        // CI 高负载下服务端迟迟不应答时，不再烧满 30s QUIC 空闲窗才报
        // 「h3 recv_response: Connection error: Timeout」（真实 CI 症状，quinn_adapter.rs:2214）
        // ——失败更快、语义更准。**不放宽任何断言、不禁 ignore**。
        let conn = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            transport.dial_and_authenticate(&dest, &qc, "test-secret", 3_000_000),
        )
        .await
        .expect("no hang")
        .expect("dial + auth should succeed");

        let stream = transport.open_stream(&conn).await.expect("open_stream");
        let isc =
            Arc::new(InterStreamConn::new(stream, conn.local_addr(), conn.remote_addr(), true));
        let payload = b"hello brutal!";
        isc.write(payload).await.expect("client write");

        let server_isc = tokio::time::timeout(std::time::Duration::from_secs(10), stream_rx.recv())
            .await
            .expect("server should receive stream via on_new_conn")
            .expect("channel not empty");

        let mut buf = vec![0u8; payload.len()];
        server_isc.read(&mut buf).await.expect("server read");
        server_isc.write(&buf).await.expect("server echo write");

        let mut got = vec![0u8; payload.len()];
        isc.read(&mut got).await.expect("client read echo");
        assert_eq!(&got, payload, "echo roundtrip with Brutal negotiated both sides");

        let _ = listener.close().await;
    }

    /// 回归（bd gqpck）：**低带宽 Brutal 不得死锁**。
    ///
    /// Brutal 的窗口（= quinn pacing 预算，GH #236）= 1×bps×smoothed_rtt/ack_rate，
    /// 下限恒为 max_datagram_size（Go `brutal.go:79-90` 字面 2× 依赖 quic-go 真 pacer
    /// 兜速率，quinn 无 pacing-rate 钩子、窗口即速率闸）；而 quinn 的发送闸是严格式
    /// `in_flight + bytes_to_send >= window()`（`vendor/quinn-proto/src/connection/mod.rs`），
    /// Go 的对应闸是 `bytesInFlight <= cwnd`（天然允许再发一个包）。桥接层若原样把 cwnd
    /// 报作 window，窗口落到 MTU 下限时 quinn 一个数据报都发不出 —— Brutal 的 cwnd 不随
    /// ACK 增长 ⇒ 永久停滞（CI 真实症状：`blocked by congestion control` 空转 30s 后
    /// `client read echo: quinn read: connection lost`）。
    ///
    /// 带宽取校验下限 65536 B/s（`quic_params`：BrutalUp/Down 最小 65536）⇒
    /// 2×65536×回环 rtt 必然 < MTU（阈值 11ms）⇒ 窗口必落在下限，与 CI「smoothed_rtt
    /// 衰减到阈值以下」同构。
    #[tokio::test]
    async fn listener_factory_brutal_low_bandwidth_roundtrip() {
        use std::sync::Arc;

        use crate::{
            dialer::{DialDestination, HysteriaTransport, QuicConfig},
            hysteria_transport::QuinnHysteriaTransport,
        };

        ensure_crypto_provider();

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let server_tls = rustls::server::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();

        // 校验下限带宽（65536 B/s = 512 kbps）。
        const LOW_BPS: u64 = 65_536;

        let factory = QuinnListenerFactory::new(Arc::new(server_tls));
        let proto_config = Arc::new(crate::proto_config::Config::default());
        let quic_params = Arc::new(xray_proto::xray::transport::internet::QuicParams {
            congestion: String::new(),
            brutal_up: LOW_BPS,
            brutal_down: LOW_BPS,
            ..Default::default()
        });
        struct TestValidator;
        impl crate::hub::AuthValidator for TestValidator {
            fn validate(&self, auth: &str) -> Option<String> {
                if auth == "test-secret" { Some("user".into()) } else { None }
            }

            fn count(&self) -> usize {
                1
            }
        }
        let validator: Option<Arc<dyn crate::hub::AuthValidator>> = Some(Arc::new(TestValidator));
        let (stream_tx, mut stream_rx) =
            tokio::sync::mpsc::unbounded_channel::<Arc<InterStreamConn>>();
        let on_new_conn: Arc<dyn Fn(Arc<InterStreamConn>) + Send + Sync> = Arc::new(move |s| {
            let _ = stream_tx.send(s);
        });
        let listener = factory
            .listen(
                "127.0.0.1:0".parse().unwrap(),
                proto_config,
                quic_params,
                crate::hub::MasqType::NotFound,
                validator,
                on_new_conn,
                None,
            )
            .await
            .expect("listen should succeed");
        let server_addr = listener.local_addr();

        let client_tls = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
        let transport = Arc::new(
            QuinnHysteriaTransport::new(client_tls, "0.0.0.0:0".parse().unwrap())
                .expect("transport"),
        );
        let dest = DialDestination { udp_addr: server_addr, host: "localhost".into() };
        let qc = QuicConfig {
            congestion: String::new(),
            brutal_up: LOW_BPS,
            bbr_profile: "standard".into(),
            ..QuicConfig::default_for_hysteria()
        };

        let payload = b"hello brutal!";
        // 数据面 10s 上限：修前窗口落在 MTU 下限 ⇒ 零包可发 ⇒ 停滞到 QUIC 30s 空闲
        // 超时才报错；此处提前、明确地断言「低带宽也必须通」。
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            let conn = transport
                .dial_and_authenticate(&dest, &qc, "test-secret", LOW_BPS)
                .await
                .expect("dial + auth should succeed");
            let stream = transport.open_stream(&conn).await.expect("open_stream");
            let isc =
                Arc::new(InterStreamConn::new(stream, conn.local_addr(), conn.remote_addr(), true));
            isc.write(payload).await.expect("client write");

            let server_isc = stream_rx.recv().await.expect("server should receive stream");
            let mut buf = vec![0u8; payload.len()];
            server_isc.read(&mut buf).await.expect("server read");
            server_isc.write(&buf).await.expect("server echo write");

            let mut got = vec![0u8; payload.len()];
            isc.read(&mut got).await.expect("client read echo");
            assert_eq!(&got, payload, "echo roundtrip with low-bandwidth Brutal");
        })
        .await
        .expect("low-bandwidth Brutal must not deadlock (10s)");

        let _ = listener.close().await;
    }

    /// GH #223 客户端侧：完成 h3 握手，发 HEADERS 后按 `chunks` 与 `interval`
    /// 滴灌一字节 DATA 帧，**永不 finish body**。返回（`h3_auth` 是否以 None
    /// 收尾，墙钟耗时）。
    async fn masq_body_deadline_case(
        deadline: Duration,
        chunks: usize,
        interval: Option<Duration>,
    ) -> (bool, Duration) {
        let (client, server, _ep) = make_loopback_conn_pair().await;
        let scope_owner = xray_frame::scope::ComponentScope::new("hysteria-h3:body-deadline");
        let scope = scope_owner.downgrade();
        let masq: Arc<dyn crate::hub::MasqueradeHandler> =
            crate::hub::MasqType::NotFound.build_handler();

        let client_conn = client.inner().clone();
        #[allow(clippy::disallowed_methods, reason = "测试：h3 client 驱动任务")]
        let client_task = tokio::spawn(async move {
            let (mut driver, mut send_req) =
                h3::client::new(h3_quinn::Connection::new(client_conn)).await.unwrap();
            #[allow(clippy::disallowed_methods, reason = "测试：h3 client driver poll 任务")]
            tokio::spawn(async move {
                let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            });
            let req = http::Request::builder()
                .method("POST")
                .uri("https://localhost/upload")
                .body(())
                .unwrap();
            let mut stream = send_req.send_request(req).await.unwrap();
            let one = bytes::Bytes::from_static(b"x");
            for _ in 0..chunks {
                if stream.send_data(one.clone()).await.is_err() {
                    break; // 服务端按 body 时限收尾：本侧写失败属预期
                }
                if let Some(interval) = interval {
                    tokio::time::sleep(interval).await;
                }
            }
            let _ = stream.recv_response().await; // body 永不结束，等对端收尾
        });

        let started = xray_frame::compat::clock().now_instant();
        let quic_params = QuicParams::default();
        let res = tokio::time::timeout(
            Duration::from_secs(5),
            h3_auth(server.inner(), &None, &quic_params, &masq, "", &scope, deadline),
        )
        .await
        .expect("body 时限到期必须让 h3_auth 返回（不得无限挂住）");
        let elapsed = xray_frame::compat::clock().now_instant() - started;
        client_task.abort();
        // 返回即 release：body Vec / h3 stream / h3 server 状态全在函数栈上，随返回 drop。
        (res.is_none(), elapsed)
    }

    /// GH #223：发完 HEADERS 不发 body → 总时限到期，auth 阶段结束（连接由调用方关）。
    #[tokio::test]
    async fn masq_body_deadline_releases_stalled_request() {
        let (released, elapsed) =
            masq_body_deadline_case(Duration::from_millis(120), 0, None).await;
        assert!(released, "无 body 的请求必须按时限收尾，而非无限占住 auth task");
        assert!(elapsed < Duration::from_secs(2), "时限到期耗时应接近 deadline，实际 {elapsed:?}");
    }

    /// GH #223：逐字节滴灌不续命——时限包住整个聚合循环，不是每次读重置。
    #[tokio::test]
    async fn masq_body_deadline_not_extended_by_trickle() {
        let (released, elapsed) = masq_body_deadline_case(
            Duration::from_millis(150),
            100,
            Some(Duration::from_millis(20)),
        )
        .await;
        assert!(released, "滴灌 body 也不得延长预认证阶段");
        assert!(
            elapsed < Duration::from_secs(1),
            "滴灌下仍在总时限到期（不被每次读重置），实际 {elapsed:?}"
        );
    }

    /// e2e masquerade（bd ect）：非 hysteria 的 h3 请求 → 伪装响应。
    ///
    /// 对齐 Go `hub.go:112-117` ServeHTTP：非 auth 请求（这里 GET /，:authority=
    /// localhost ≠ hysteria）→ masqHandler。响应 status/headers/body 为
    /// `MasqType::String` 配置原样；连接不关，第二个请求仍走 masq。
    #[tokio::test]
    async fn masquerade_serves_non_auth_h3_request() {
        use std::{collections::HashMap, sync::Arc};

        ensure_crypto_provider();

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let server_tls = rustls::server::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();

        let factory = QuinnListenerFactory::new(Arc::new(server_tls));
        let masq = crate::hub::MasqType::String {
            body: "fake website".into(),
            headers: HashMap::from([("X-Masq".to_string(), "1".to_string())]),
            status_code: 200,
        };
        struct MasqValidator;
        impl crate::hub::AuthValidator for MasqValidator {
            fn validate(&self, auth: &str) -> Option<String> {
                if auth == "secret" { Some("user".into()) } else { None }
            }

            fn count(&self) -> usize {
                1
            }
        }
        let on_new_conn: Arc<dyn Fn(Arc<InterStreamConn>) + Send + Sync> = Arc::new(|_| {});
        let listener = factory
            .listen(
                "127.0.0.1:0".parse().unwrap(),
                Arc::new(crate::proto_config::Config::default()),
                Arc::new(xray_proto::xray::transport::internet::QuicParams::default()),
                masq,
                Some(Arc::new(MasqValidator)),
                on_new_conn,
                None,
            )
            .await
            .expect("listen should succeed");
        let server_addr = listener.local_addr();

        // 普通 h3 客户端：GET /，无任何 hysteria 头
        let mut client_crypto = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
        client_crypto.alpn_protocols = vec![b"h3".to_vec()];
        let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(client_crypto).unwrap(),
        )));
        let conn = ep.connect(server_addr, "localhost").unwrap().await.unwrap();
        let (mut driver, mut send_req) =
            h3::client::new(h3_quinn::Connection::new(conn)).await.unwrap();
        #[allow(clippy::disallowed_methods, reason = "测试：h3 client driver 任务")]
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        async fn get_page(
            send_req: &mut h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
        ) -> (u16, Option<String>, Vec<u8>) {
            let req =
                http::Request::builder().method("GET").uri("https://localhost/").body(()).unwrap();
            let mut stream = send_req.send_request(req).await.unwrap();
            stream.finish().await.unwrap();
            let resp = stream.recv_response().await.unwrap();
            let status = resp.status().as_u16();
            let x_masq =
                resp.headers().get("X-Masq").and_then(|v| v.to_str().ok()).map(str::to_string);
            let mut body = Vec::new();
            use bytes::Buf as _;
            while let Some(chunk) = stream.recv_data().await.unwrap() {
                body.extend_from_slice(chunk.chunk());
            }
            (status, x_masq, body)
        }

        let (status, x_masq, body) = get_page(&mut send_req).await;
        assert_eq!(status, 200, "非 auth 请求必须收到 masq 响应而非 403/断连");
        assert_eq!(x_masq.as_deref(), Some("1"));
        assert_eq!(body, b"fake website");

        // 同连接第二个请求：连接不因 masq 关闭（Go h3 server 持续 serve）
        let (status, _, body) = get_page(&mut send_req).await;
        assert_eq!((status, body.as_slice()), (200, &b"fake website"[..]));

        // GH #223 对照：body 在时限内完整送达 → masq 应答不变（新时限不误伤正常请求）
        let req =
            http::Request::builder().method("POST").uri("https://localhost/form").body(()).unwrap();
        let mut stream = send_req.send_request(req).await.unwrap();
        stream.send_data(bytes::Bytes::from_static(b"hello")).await.unwrap();
        stream.finish().await.unwrap();
        let resp = stream.recv_response().await.unwrap();
        assert_eq!(resp.status().as_u16(), 200, "时限内读完 body 必须正常走 masq");
        let mut got = Vec::new();
        use bytes::Buf as _;
        while let Some(chunk) = stream.recv_data().await.unwrap() {
            got.extend_from_slice(chunk.chunk());
        }
        assert_eq!(got, b"fake website", "body 读取时限不得改变 masq 响应体");

        let _ = listener.close().await;
    }

    /// bd 4zcki e2e：hysteria 客户端 → Rust 服务端 masquerade(proxy) → 本地 HTTP
    /// 上游。断言上游**确实收到请求**且 method/path/query/Host/body 符合 Go
    /// `ReverseProxy` 语义（rewrite_host=false → 保留客户端原始 Host）。
    #[tokio::test]
    async fn masquerade_proxy_forwards_to_upstream() {
        use std::sync::Arc;

        ensure_crypto_provider();

        let (upstream_port, seen) =
            crate::masq_proxy::test_support::start_recording_upstream().await;

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let server_tls = rustls::server::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();

        let factory = QuinnListenerFactory::new(Arc::new(server_tls));
        let masq = crate::hub::MasqType::Proxy {
            url: format!("http://127.0.0.1:{upstream_port}/base"),
            rewrite_host: false,
            insecure: false,
            x_forwarded: false,
        };
        struct MasqValidator;
        impl crate::hub::AuthValidator for MasqValidator {
            fn validate(&self, _auth: &str) -> Option<String> {
                None
            }

            fn count(&self) -> usize {
                1
            }
        }
        let on_new_conn: Arc<dyn Fn(Arc<InterStreamConn>) + Send + Sync> = Arc::new(|_| {});
        let listener = factory
            .listen(
                "127.0.0.1:0".parse().unwrap(),
                Arc::new(crate::proto_config::Config::default()),
                Arc::new(xray_proto::xray::transport::internet::QuicParams::default()),
                masq,
                Some(Arc::new(MasqValidator)),
                on_new_conn,
                None,
            )
            .await
            .expect("listen should succeed");
        let server_addr = listener.local_addr();

        let mut client_crypto = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
        client_crypto.alpn_protocols = vec![b"h3".to_vec()];
        let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(client_crypto).unwrap(),
        )));
        let conn = ep.connect(server_addr, "localhost").unwrap().await.unwrap();
        let (mut driver, mut send_req) =
            h3::client::new(h3_quinn::Connection::new(conn)).await.unwrap();
        #[allow(clippy::disallowed_methods, reason = "测试：h3 client driver 任务")]
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let req = http::Request::builder()
            .method("POST")
            .uri("https://localhost/probe?x=1")
            .body(())
            .unwrap();
        let mut stream = send_req.send_request(req).await.unwrap();
        stream.finish().await.unwrap();
        let resp = stream.recv_response().await.unwrap();
        assert_eq!(resp.status().as_u16(), 200, "上游 200 必须经反代回传");
        let mut body = Vec::new();
        use bytes::Buf as _;
        while let Some(chunk) = stream.recv_data().await.unwrap() {
            body.extend_from_slice(chunk.chunk());
        }
        assert_eq!(body, b"upstream-ok", "上游响应体必须原样回传");

        let seen = seen.lock().await;
        assert_eq!(seen.len(), 1, "上游必须收到恰好一个请求");
        assert_eq!(seen[0].method, "POST");
        assert_eq!(seen[0].path, "/base/probe", "path = joinURLPath(目标 path, 入站 path)");
        assert_eq!(seen[0].query, "x=1");
        assert_eq!(seen[0].host, "localhost", "rewrite_host=false → 保留客户端原始 Host");
        assert!(seen[0].body.is_empty(), "GET/POST 无 body 时上游收到空 body");

        let _ = listener.close().await;
    }

    /// bd 4zcki Go 对照：连 **Go 26.10.17** 的 hysteria 服务端（masq=proxy），
    /// 用非 auth 的 h3 请求打到 masquerade 面 → Go 侧反代到本地 HTTP 上游。
    ///
    /// 环境变量：`GO_HYSTERIA_ADDR`（Go hysteria 入站 `host:port`）。
    /// 上游观测由 Go 侧的 recorder 落盘（`D:/tmp/go-upstream-seen.json`），
    /// 本用例只断言响应面（Go 反代必须把上游响应原样回传）。
    #[tokio::test]
    #[ignore = "需要外部 Go hysteria 服务端（对照用）"]
    async fn go_masq_proxy_roundtrip() {
        use std::sync::Arc;

        ensure_crypto_provider();

        let addr: std::net::SocketAddr =
            std::env::var("GO_HYSTERIA_ADDR").expect("GO_HYSTERIA_ADDR").parse().expect("addr");

        let mut client_crypto = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
        client_crypto.alpn_protocols = vec![b"h3".to_vec()];
        let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(client_crypto).unwrap(),
        )));
        let conn = ep.connect(addr, "localhost").unwrap().await.unwrap();
        let (mut driver, mut send_req) =
            h3::client::new(h3_quinn::Connection::new(conn)).await.unwrap();
        #[allow(clippy::disallowed_methods, reason = "测试：h3 client driver 任务")]
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let req = http::Request::builder()
            .method("POST")
            .uri("https://localhost/probe?x=1")
            .body(())
            .unwrap();
        let mut stream = send_req.send_request(req).await.unwrap();
        stream.finish().await.unwrap();
        let resp = stream.recv_response().await.unwrap();
        assert_eq!(resp.status().as_u16(), 200, "Go 侧 masquerade(proxy) 必须把上游 200 回传");
        let mut body = Vec::new();
        use bytes::Buf as _;
        while let Some(chunk) = stream.recv_data().await.unwrap() {
            body.extend_from_slice(chunk.chunk());
        }
        assert_eq!(body, b"upstream-ok", "Go 侧上游响应体必须原样回传");
    }

    /// e2e masquerade（bd ect）：auth 密码错 → 伪装响应（非 403/断连）；
    /// 正确密码 auth → 233（正常 hysteria 流量不受 masquerade 影响）。
    ///
    /// 对齐 Go `hub.go:43-110`：AuthHTTP 校验失败不写响应直接 false → masqHandler；
    /// 校验通过 → 233 + Hysteria-* 头。
    #[tokio::test]
    async fn masquerade_covers_failed_auth_and_correct_auth_works() {
        use std::{collections::HashMap, sync::Arc};

        ensure_crypto_provider();

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let server_tls = rustls::server::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();

        let factory = QuinnListenerFactory::new(Arc::new(server_tls));
        let masq = crate::hub::MasqType::String {
            body: "masqueraded".into(),
            headers: HashMap::new(),
            status_code: 200,
        };
        struct MasqValidator2;
        impl crate::hub::AuthValidator for MasqValidator2 {
            fn validate(&self, auth: &str) -> Option<String> {
                if auth == "secret" { Some("user".into()) } else { None }
            }

            fn count(&self) -> usize {
                1
            }
        }
        let on_new_conn: Arc<dyn Fn(Arc<InterStreamConn>) + Send + Sync> = Arc::new(|_| {});
        let listener = factory
            .listen(
                "127.0.0.1:0".parse().unwrap(),
                Arc::new(crate::proto_config::Config::default()),
                Arc::new(xray_proto::xray::transport::internet::QuicParams::default()),
                masq,
                Some(Arc::new(MasqValidator2)),
                on_new_conn,
                None,
            )
            .await
            .expect("listen should succeed");
        let server_addr = listener.local_addr();

        let mut client_crypto = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
        client_crypto.alpn_protocols = vec![b"h3".to_vec()];
        let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(client_crypto).unwrap(),
        )));
        let conn = ep.connect(server_addr, "localhost").unwrap().await.unwrap();
        let (mut driver, mut send_req) =
            h3::client::new(h3_quinn::Connection::new(conn)).await.unwrap();
        #[allow(clippy::disallowed_methods, reason = "测试：h3 client driver 任务")]
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        // 错密码 POST /auth（hysteria 协议形态，:authority=hysteria）→ masq 响应
        let req = http::Request::builder()
            .method("POST")
            .uri("https://hysteria/auth")
            .header("Hysteria-Auth", "wrong-password")
            .body(())
            .unwrap();
        let mut stream = send_req.send_request(req).await.unwrap();
        stream.finish().await.unwrap();
        let resp = stream.recv_response().await.unwrap();
        assert_eq!(resp.status().as_u16(), 200, "auth 密码错必须落 masq（非 233/403/断连）");
        let mut body = Vec::new();
        use bytes::Buf as _;
        while let Some(chunk) = stream.recv_data().await.unwrap() {
            body.extend_from_slice(chunk.chunk());
        }
        assert_eq!(body, b"masqueraded");

        // 新连接：正确密码 auth → 233（正常 hysteria 流量不受影响）
        let conn2 = ep.connect(server_addr, "localhost").unwrap().await.unwrap();
        let (mut driver2, mut send_req2) =
            h3::client::new(h3_quinn::Connection::new(conn2)).await.unwrap();
        #[allow(clippy::disallowed_methods, reason = "测试：h3 client driver 任务")]
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver2.poll_close(cx)).await;
        });
        let req = http::Request::builder()
            .method("POST")
            .uri("https://hysteria/auth")
            .header("Hysteria-Auth", "secret")
            .header("Hysteria-CC-RX", "0")
            .body(())
            .unwrap();
        let mut stream = send_req2.send_request(req).await.unwrap();
        stream.finish().await.unwrap();
        let resp = tokio::time::timeout(std::time::Duration::from_secs(10), stream.recv_response())
            .await
            .expect("auth response should arrive")
            .unwrap();
        assert_eq!(resp.status().as_u16(), 233, "正确密码 auth → 233");
        assert_eq!(
            resp.headers().get("Hysteria-CC-RX").unwrap(),
            "0",
            "233 响应带 Hysteria-CC-RX（Go hub.go:103）"
        );

        let _ = listener.close().await;
    }

    // ---- jcnjb⑤：握手并发闸 + 应用层握手窗（rd8yj① 同款判据） ----

    /// 永挂式证书验证器（rd8yj 同款）：进入 `verify_server_cert` 即驻留——
    /// Initial 合法发出（服务器接纳并回飞行包）、Finished 永不到达 ⇒ 握手永远
    /// 无法完成，闸许可唯一的让出途径 = [`QUIC_HANDSHAKE_TIMEOUT`] 超时放弃。
    #[derive(Debug)]
    struct ParkedVerifier {
        entered: parking_lot::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        release: Arc<std::sync::atomic::AtomicBool>,
    }

    impl rustls::client::danger::ServerCertVerifier for ParkedVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error>
        {
            if let Some(entered) = self.entered.lock().take() {
                let _ = entered.send(());
            }
            // bd 6qf1b：本回调跑在 tokio runtime worker 上。纯 `thread::sleep` 会
            // **占住**该 worker；CI runner 只有 4 vCPU，多个 stall 型测试叠加时
            // worker 被占满 ⇒ 连 `tokio::time::timeout` 的定时器都得不到 poll，
            // 测试表现为「无 panic、无输出、挂死数十分钟」（本地核多不复现）。
            // 故在多线程 runtime 上用 `block_in_place` 让运行时补 worker。
            let multi_thread = tokio::runtime::Handle::try_current()
                .map(|h| matches!(h.runtime_flavor(), tokio::runtime::RuntimeFlavor::MultiThread))
                .unwrap_or(false);
            while !self.release.load(std::sync::atomic::Ordering::SeqCst) {
                if multi_thread {
                    tokio::task::block_in_place(|| {
                        std::thread::sleep(Duration::from_millis(20));
                    });
                } else {
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
            Err(rustls::Error::General("parked verifier released".into()))
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
                rustls::SignatureScheme::RSA_PSS_SHA256,
                rustls::SignatureScheme::RSA_PKCS1_SHA256,
            ]
        }
    }

    /// 测试收尾守卫（bd 6qf1b）：无论断言过红，Drop 都解除验证器自旋**并关闭
    /// 两端 endpoint**——否则 panic 路径下自旋虽解（ParkedVerifier 退出），
    /// `hang_ep`/`keepalive` 却走普通 Drop 而非 `close()`，quinn 驱动仍持 socket
    /// ⇒ 测试进程在退出阶段永挂。`quinn::Endpoint: Clone` 且 `close` 对 clone
    /// 生效；close 幂等（覆写同一 close flag + 对残余连接重播 Close），正常路径
    /// 清理块已显式 close，此处重复调用无副作用。
    struct CleanupGuard {
        release: Arc<std::sync::atomic::AtomicBool>,
        ep: quinn::Endpoint,
        keepalive: quinn::Endpoint,
    }

    impl Drop for CleanupGuard {
        fn drop(&mut self) {
            self.release.store(true, std::sync::atomic::Ordering::SeqCst);
            self.ep.close(0u32.into(), b"panic cleanup");
            self.keepalive.close(0u32.into(), b"panic cleanup");
        }
    }

    /// 造一个真 QUIC 监听泵（生产同构装配），返回可操作的 [`QuinnQuicListener`]。
    ///
    /// 泵已 spawn；`endpoint` 副本留在 listener 里（生产形态），泵持另一 clone。
    async fn spawn_gqpck_listener(
        label: &str,
    ) -> (QuinnQuicListener, Arc<std::sync::Mutex<Vec<String>>>) {
        let logs = Arc::new(std::sync::Mutex::new(Vec::new()));
        ensure_crypto_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let mut server_tls = rustls::server::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_server = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap();
        let mut template = quinn::ServerConfig::with_crypto(Arc::new(quic_server));
        let (tc, _slot) = build_hysteria_transport_config(&QuicConfig::default_for_hysteria());
        template.transport_config(Arc::new(tc));
        let std_sock = xray_transport::sockopt::bind_udp_endpoint(
            "127.0.0.1:0".parse().unwrap(),
            &xray_transport::sockopt::SocketOptions::default(),
        )
        .expect("bind udp endpoint");
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(template.clone()),
            std_sock,
            Arc::new(quinn::TokioRuntime),
        )
        .expect("server endpoint");

        let scope = xray_frame::scope::ComponentScope::new(format!("hysteria-quinn:{label}"));
        let closing = Arc::new(AtomicBool::new(false));
        let close_accept = Arc::new(tokio::sync::Notify::new());
        let _ = spawn_gated_hysteria_accept(
            endpoint.clone(),
            HandshakeGate::new(4),
            ConnectionGate::new(32),
            template,
            QuicConfig::default_for_hysteria(),
            None,
            Arc::new(|_| {}),
            None,
            Arc::new(xray_proto::xray::transport::internet::QuicParams::default()),
            crate::hub::MasqType::NotFound.build_handler(),
            "gqpck-secret".into(),
            Duration::from_secs(60),
            &scope,
            Arc::clone(&closing),
            Arc::clone(&close_accept),
        );
        let listener =
            QuinnQuicListener::new(endpoint, scope, closing, close_accept).expect("local_addr");
        (listener, logs)
    }

    /// 轮询等待 accept 泵退出（泵是本账本里的任务 ⇒ 退出后 in_flight 归零）。
    async fn wait_pump_exit(listener: &QuinnQuicListener) {
        for _ in 0..100 {
            if listener.scope.in_flight() == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("accept 泵在 2s 内未退出");
    }

    /// bd gqpck / H-A1 正向：`close()` 主动关 ⇒ 泵退出**不得**报「意外退出」。
    #[tokio::test(flavor = "current_thread")]
    async fn accept_pump_silent_on_explicit_close() {
        let (listener, logs) = spawn_gqpck_listener("explicit-close").await;
        let _guard = tracing::subscriber::set_default(CaptureLogs(Arc::clone(&logs)));
        listener.close().await.expect("close");
        wait_pump_exit(&listener).await;
        let got = logs.lock().unwrap();
        assert!(
            !got.iter().any(|m| m.contains("意外退出")),
            "显式 close 不得报意外退出，实际: {got:?}"
        );
    }

    /// bd gqpck / H-A1 反向（本修复核心）：endpoint 自己死（绕过 `close()`）⇒
    /// 必须 error 留痕。修复前该路径与主动 close 不可区分 ⇒ 静默（端口仍绑定、
    /// 永不 accept、零日志）。
    #[tokio::test(flavor = "current_thread")]
    async fn accept_pump_reports_unexpected_endpoint_death() {
        use std::sync::atomic::Ordering as AtomicOrdering;

        let (listener, logs) = spawn_gqpck_listener("unexpected-death").await;
        let _guard = tracing::subscriber::set_default(CaptureLogs(Arc::clone(&logs)));
        // 直接关 endpoint，**不经** listener.close()（因此不放 closing 标志）。
        listener.endpoint.close(VarInt::from_u32(0), b"simulated driver death");
        wait_pump_exit(&listener).await;
        assert!(!listener.closing.load(AtomicOrdering::Acquire), "本用例故意不置位 closing 标志");
        let got = logs.lock().unwrap();
        assert!(
            got.iter().any(|m| m.contains("意外退出")),
            "endpoint 非显式关闭导致的泵退出必须留痕，实际: {got:?}"
        );
    }

    /// GH #250：listener close 只关闸拒新，**不杀已建立 QUIC 连接**（Go
    /// `listener.Close()` 语义）。修前 `QuinnQuicListener::close` 调 `ep.close`
    /// 向所有活跃连接广播 CONNECTION_CLOSE，已建立连接被硬断。
    #[tokio::test]
    async fn listener_close_keeps_established_connection_and_rejects_new() {
        use std::sync::atomic::Ordering as AtomicOrdering;
        ensure_crypto_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let server_tls = rustls::server::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        let quic_server = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap();
        let server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_server));
        let endpoint =
            quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = endpoint.local_addr().unwrap();
        let scope = xray_frame::scope::ComponentScope::new("hysteria-quinn:close-keeps-conn");
        let closing = Arc::new(AtomicBool::new(false));
        let listener = QuinnQuicListener::new(
            endpoint.clone(),
            scope,
            Arc::clone(&closing),
            Arc::new(tokio::sync::Notify::new()),
        )
        .expect("local_addr");

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let client_tls =
            rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap(),
        ));
        let mut tc = quinn::TransportConfig::default();
        tc.max_idle_timeout(Some(quinn::IdleTimeout::from(quinn::VarInt::from_u32(30_000))));
        client_cfg.transport_config(Arc::new(tc));
        let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client_ep.set_default_client_config(client_cfg);

        // 服务端先接受一条连接（消费一次 accept 完成握手）。
        let ep_for_accept = endpoint.clone();
        #[allow(clippy::disallowed_methods, reason = "测试：QUIC server 握手任务")]
        let accept_task = tokio::spawn(async move {
            let incoming = ep_for_accept.accept().await.unwrap();
            incoming.await.unwrap()
        });
        let client_conn = client_ep.connect(addr, "localhost").unwrap().await.unwrap();
        let server_conn = accept_task.await.unwrap();

        // 关 listener：已建立连接必须存活且可收发；新握手必须失败。
        listener.close().await.expect("close");
        assert!(closing.load(AtomicOrdering::Acquire), "close 应置位 closing 标志");

        let (mut send, _recv) =
            client_conn.open_bi().await.expect("established conn still opens streams");
        send.write_all(b"alive").await.expect("write on established conn");
        send.finish().unwrap();
        let (_s, mut r) = tokio::time::timeout(Duration::from_secs(5), server_conn.accept_bi())
            .await
            .expect("server must still accept streams on established conn")
            .expect("accept_bi on established conn");
        let mut buf = [0u8; 5];
        r.read_exact(&mut buf).await.expect("read on established conn");
        assert_eq!(&buf, b"alive");

        // 关闸后的新握手：用 1s idle 的独立客户端（无 server_config 时 Initial 被静默
        // 丢弃，connect 以 idle 超时失败；与 register::tests::close_rejects_new_connections
        // 同款）。
        let mut post_tc = quinn::TransportConfig::default();
        post_tc.max_idle_timeout(Some(quinn::IdleTimeout::from(quinn::VarInt::from_u32(1_000))));
        let mut post_cfg = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(
                rustls::ClientConfig::builder()
                    .with_root_certificates({
                        let mut r = rustls::RootCertStore::empty();
                        r.add(cert.cert.der().clone()).unwrap();
                        r
                    })
                    .with_no_client_auth(),
            )
            .unwrap(),
        ));
        post_cfg.transport_config(Arc::new(post_tc));
        let mut post_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        post_ep.set_default_client_config(post_cfg);
        let post = tokio::time::timeout(
            Duration::from_secs(5),
            post_ep.connect(addr, "localhost").unwrap(),
        )
        .await
        .expect("new connect must fail within client idle timeout");
        assert!(post.is_err(), "post-close new handshake must fail");

        post_ep.close(0u32.into(), b"test done");
        client_ep.close(0u32.into(), b"test done");
        endpoint.close(0u32.into(), b"test done");
    }

    /// 行为断言（jcnjb⑤，rd8yj① 判据）：hysteria accept 泵的握手闸必须在
    /// 握手窗超时后**真实释放**许可——许可被占满整窗、窗后回到可再取。
    ///
    /// 容量 1 闸注入 [`spawn_gated_hysteria_accept`]（与 [`QuinnListenerFactory::listen`]
    /// 同一生产泵函数）；永挂验证器客户端占住唯一名额。
    /// - 删掉 try_admit 接线 ⇒ 持有探针期间许可恒可取 ⇒ 红；
    /// - 窗改大（60s）/删掉超时 ⇒ 释放探针 20s 截止拿不到 ⇒ 红。
    ///
    /// 结构纪律（rd8yj 同款）：**先清理、后断言**——panic 只允许发生在解除
    /// 验证器自旋并关闭 endpoint 之后。
    #[allow(clippy::disallowed_methods, reason = "测试耗时断言配套，非生产时钟取用")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn handshake_gate_releases_quota_after_window_timeout() {
        use std::collections::HashMap;

        ensure_crypto_provider();

        // 服务端：真证书 + h3 ALPN + hysteria transport config（生产 listen 同构）。
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let mut server_tls = rustls::server::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_server = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap();
        let mut template = quinn::ServerConfig::with_crypto(Arc::new(quic_server));
        let (tc, _slot) = build_hysteria_transport_config(&QuicConfig::default_for_hysteria());
        template.transport_config(Arc::new(tc));
        let std_sock = xray_transport::sockopt::bind_udp_endpoint(
            "127.0.0.1:0".parse().unwrap(),
            &xray_transport::sockopt::SocketOptions::default(),
        )
        .expect("bind udp endpoint");
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(template.clone()),
            std_sock,
            Arc::new(quinn::TokioRuntime),
        )
        .expect("server endpoint");
        let server_addr = endpoint.local_addr().unwrap();
        let keepalive = endpoint.clone(); // endpoint 本体 move 进 accept 泵，clone 保活
        let gate = HandshakeGate::new(1); // 容量 1：单名额可观测占用/释放
        // 账本必须在测试存活期内持有（生产 = listener 字段）：泵与监控都住在它里面。
        let accept_scope = xray_frame::scope::ComponentScope::new("hysteria-gate-test");
        let _ = spawn_gated_hysteria_accept(
            endpoint,
            Arc::clone(&gate),
            ConnectionGate::new(32),
            template,
            QuicConfig::default_for_hysteria(),
            None,
            Arc::new(|_| {}),
            None,
            Arc::new(xray_proto::xray::transport::internet::QuicParams::default()),
            crate::hub::MasqType::String {
                body: "gate-test".into(),
                headers: HashMap::new(),
                status_code: 200,
            }
            .build_handler(),
            "test-secret".into(),
            Duration::from_secs(300),
            &accept_scope,
            Arc::new(AtomicBool::new(false)),
            Arc::new(tokio::sync::Notify::new()),
        );

        // 永挂验证器客户端：占住唯一名额（entered ⇒ 服务器已接纳、许可已被占）。
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut hang_tls = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(ParkedVerifier {
                entered: parking_lot::Mutex::new(Some(entered_tx)),
                release: Arc::clone(&release),
            }))
            .with_no_client_auth();
        hang_tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut hang_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        hang_ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(hang_tls).unwrap(),
        )));
        // panic 安全收尾（bd 6qf1b）：endpoint 一旦存在即入守卫——`connect` 的
        // unwrap、15s/60s 窗 expect、观测窗后的断言，任何一条 panic 路径都由
        // Drop 关闭两端 endpoint，进程才退得出去。
        let _cleanup_guard = CleanupGuard {
            release: Arc::clone(&release),
            ep: hang_ep.clone(),
            keepalive: keepalive.clone(),
        };
        let _connecting = hang_ep.connect(server_addr, "localhost").unwrap();

        tokio::time::timeout(Duration::from_secs(60), entered_rx)
            .await
            .expect("verifier must be reached within 60s (stall not established)")
            .expect("entered channel");
        let admitted_at = std::time::Instant::now();

        // 持有探针（2s 窗）：许可必须被占（删掉 try_admit 接线 ⇒ 恒可取 ⇒ 红）。
        let mut held = true;
        while admitted_at.elapsed() < Duration::from_secs(2) {
            if gate.try_admit().is_some() {
                held = false;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // 释放观测窗口（固定 20s）：窗改大/删掉 ⇒ released_at = None。
        let mut released_at = None;
        while admitted_at.elapsed() < Duration::from_secs(20) {
            if gate.try_admit().is_some() {
                released_at = Some(std::time::Instant::now());
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // ---- 清理先行（此时不得有任何 panic）：解除自旋 + 关两端 endpoint ----
        release.store(true, std::sync::atomic::Ordering::SeqCst);
        drop(_connecting);
        tokio::time::sleep(Duration::from_millis(200)).await;
        hang_ep.close(0u32.into(), b"test done");
        keepalive.close(0u32.into(), b"test done");

        // ---- 断言（全部在清理之后）----
        assert!(held, "握手未完成期间闸许可必须被占（try_admit 接线被删 = 恒可取）");
        let released_at = released_at
            .expect("握手窗超时后名额必须被释放（连接放弃、许可归还）——闸失效或窗被改大/删掉");
        let held_for = released_at.duration_since(admitted_at);
        assert!(
            held_for >= QUIC_HANDSHAKE_TIMEOUT - Duration::from_secs(1),
            "名额仅被占 {held_for:?}（窗 = {QUIC_HANDSHAKE_TIMEOUT:?}）——提前让位 = 闸未按窗工作"
        );
    }

    /// NoVerifier: 接受任意服务端证书（仅测试用）。
    #[derive(Debug)]
    struct NoVerifier;
    impl rustls::client::danger::ServerCertVerifier for NoVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error>
        {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![
                rustls::SignatureScheme::RSA_PSS_SHA256,
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                rustls::SignatureScheme::ED25519,
                rustls::SignatureScheme::RSA_PSS_SHA384,
                rustls::SignatureScheme::RSA_PSS_SHA512,
                rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            ]
        }
    }

    /// bd ct2v4：hysteria accept 泵的已建立连接闸——满额新连接被确定性关闭，
    /// 关一条恰好归还 1 个 permit，停机（endpoint close）后无泄漏。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn established_gate_bounds_and_returns_permits() {
        ensure_crypto_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let mut server_tls = rustls::server::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_server = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap();
        let mut template = quinn::ServerConfig::with_crypto(Arc::new(quic_server));
        let (tc, _slot) = build_hysteria_transport_config(&QuicConfig::default_for_hysteria());
        template.transport_config(Arc::new(tc));
        let std_sock = xray_transport::sockopt::bind_udp_endpoint(
            "127.0.0.1:0".parse().unwrap(),
            &xray_transport::sockopt::SocketOptions::default(),
        )
        .expect("bind udp endpoint");
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(template.clone()),
            std_sock,
            Arc::new(quinn::TokioRuntime),
        )
        .expect("server endpoint");
        let addr = endpoint.local_addr().unwrap();
        let keepalive = endpoint.clone();
        let conn_gate = ConnectionGate::new(1); // 容量 1：单名额可观测占用/释放
        let scope = xray_frame::scope::ComponentScope::new("hysteria-established-gate-test");
        let _ = spawn_gated_hysteria_accept(
            endpoint,
            HandshakeGate::new(8),
            Arc::clone(&conn_gate),
            template,
            QuicConfig::default_for_hysteria(),
            None,
            Arc::new(|_| {}),
            None,
            Arc::new(xray_proto::xray::transport::internet::QuicParams::default()),
            crate::hub::MasqType::NotFound.build_handler(),
            "test-secret".into(),
            Duration::from_secs(300),
            &scope,
            Arc::new(AtomicBool::new(false)),
            Arc::new(tokio::sync::Notify::new()),
        );

        let mut client_tls = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(quinn::IdleTimeout::from(quinn::VarInt::from_u32(30_000))));
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap(),
        ));
        client_cfg.transport_config(Arc::new(transport));
        let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep.set_default_client_config(client_cfg);

        async fn wait_until(mut f: impl FnMut() -> bool, what: &str) {
            for _ in 0..250 {
                if f() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            panic!("超时未满足：{what}");
        }

        let c1 = ep.connect(addr, "localhost").unwrap().await.expect("first handshake");
        wait_until(|| conn_gate.active() == 1, "first connection admitted").await;

        // 第二条：服务端握手完成后取闸失败 ⇒ 确定性关闭（客户端可能先看到握手成功）。
        if let Ok(conn) = ep.connect(addr, "localhost").unwrap().await {
            tokio::time::timeout(Duration::from_secs(5), conn.closed())
                .await
                .expect("over-cap connection must be closed by server");
        }
        wait_until(|| conn_gate.rejected() == 1, "over-cap connection rejected").await;
        assert_eq!(conn_gate.active(), 1, "拒绝不得消耗已建立名额");

        // 关一条 ⇒ 恰好归还 1 个 permit。
        c1.close(0u32.into(), b"done");
        wait_until(|| conn_gate.active() == 0, "exactly one permit returned").await;

        // 停机竞态：再来一条在途连接，随后关 endpoint ⇒ 任务退出、permit 归零。
        let c3 = ep.connect(addr, "localhost").unwrap().await.expect("third handshake");
        wait_until(|| conn_gate.active() == 1, "third connection admitted").await;
        keepalive.close(0u32.into(), b"shutdown");
        ep.close(0u32.into(), b"test done");
        wait_until(|| conn_gate.active() == 0, "shutdown must not leak permits").await;
        drop(c3);
    }

    /// ADR-0004 §2.6 A2（transport 族关闸档，QUIC/h3 listener 站）：`close()`
    /// 关闸后拒新连接任务，**且**在途任务不由此口中止——放行后照样跑完。
    ///
    /// 反证：若 `close()` 把在途任务一起中止（或闸没关），本测试的「拒发」或
    /// 「放行后跑完」必红。
    #[tokio::test]
    async fn quinn_listener_scope_a2_gate_closes_but_keeps_in_flight() {
        use std::sync::atomic::{AtomicBool, Ordering};

        // 本测试不比 QUIC：client endpoint 只作 close() 的操作对象。
        let listener = QuinnQuicListener::new(
            quinn::Endpoint::client("127.0.0.1:0".parse().expect("addr")).expect("endpoint"),
            xray_frame::scope::ComponentScope::new("hysteria-quinn:a2-test"),
            Arc::new(AtomicBool::new(false)),
            Arc::new(tokio::sync::Notify::new()),
        )
        .expect("local_addr");

        let release = Arc::new(tokio::sync::Notify::new());
        let finished = Arc::new(AtomicBool::new(false));
        let (task_release, task_finished) = (Arc::clone(&release), Arc::clone(&finished));
        listener
            .scope
            .spawn(async move {
                task_release.notified().await;
                task_finished.store(true, Ordering::SeqCst);
            })
            .expect("新建 scope 必须受理连接任务");

        listener.close().await.expect("close");
        assert!(listener.scope.spawn(async {}).is_err(), "关闸后必须拒新连接任务");
        assert_eq!(listener.scope.in_flight(), 1, "在途连接任务关闸后仍在账本内");

        release.notify_one();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !finished.load(Ordering::SeqCst) {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("关闸不得中止在途任务：放行后必须跑完（超时 = 被 abort 或被饿死）");
    }
}
