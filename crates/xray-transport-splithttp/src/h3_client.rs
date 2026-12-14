//! SplitHTTP H3 客户端——HTTP/3 over QUIC 拨号（packet-up / stream-up / stream-one）。
//!
//! 翻译自 Go `transport/internet/splithttp/dialer.go` 中 `httpVersion=="3"` 分支，
//! 对应 Go `http3.Transport{QUICConfig, TLSClientConfig, Dial}`。
//!
//! # crate 链
//!
//! - `quinn` 0.11：QUIC 实现（rustls 0.23）
//! - `h3` 0.0.8：HTTP/3 协议层（hyperium 出品）
//! - `h3-quinn` 0.0.10：把 `quinn::Connection` 适配为 `h3::quic::Connection` trait
//!
//! # 关键 API
//!
//! - `H3Conn::connect`：建立 quinn Endpoint → connect → `h3::client::new` → spawn driver
//! - [`H3Conn::post_packet`]：packet-up 单次 POST
//! - [`H3Conn::open_stream`]：stream-down GET 下载 / 一次性 POST body
//! - [`H3Conn::open_stream_uploading`]：stream-up / stream-one POST streaming body
//!
//! # 简化点（vs Go 原版）
//!
//! - **stream-one 等价于 stream-up**：H3 没有 REALITY 流量伪装需求（REALITY 强制 H2）， 所以
//!   stream-one 用两个独立 H3 stream 实现（POST 上传 + GET 下载），与 stream-up 同。
//! - **不实现连接池**：QUIC 多路复用，一条连接开多个 RequestStream 已足够； `SendRequest` 可
//!   Clone，packet-up 多次 POST 复用同一 QUIC 连接。
//! - **driver 后台驱动**：`h3::client::new` 返回的 `ConnectionDriver` 必须 poll， spawn 后台 task
//!   持续驱动。
//! - **watfaq-rustls 兼容**：quinn 用 rustls 0.23，与 watfaq patch 全兼容（API superset）。
//!
//! # 全双工（按路径分形态）
//!
//! h3 `RequestStream` 的 `send_data` / `recv_response` / `recv_data` 都需 `&mut self`，
//! 同一 stream 的收发不能由同一 task 同时驱动。本实现按调用路径分两种形态：
//!
//! - **stream-up / stream-one**（[`H3Conn::open_stream_uploading`]）： 用 h3 官方的
//!   `RequestStream::split()` 把 stream 拆成收发两半—— 上行 task 驱动 send_half（body →
//!   `finish`）， 下行 task 驱动 recv_half（响应头 → 响应体 → 下行流）， 即**收发并发**（bd
//!   1xfap）。 其中 stream-up 的下行被 drain（丢弃），stream-one 的下行转给调用方。
//! - **packet-up**（[`H3Conn::post_packet`]）与一次性 POST body （[`H3Conn::open_stream`] 的一次性
//!   body 分支）： body 是一次性 `Bytes`，`send_data` + `finish` 之后才 `recv_response`，
//!   仍是「先发完再收」的顺序形态（body 有限 ⇒ 不与下行互等，不构成死锁）。
//! - **stream-down GET**（[`H3Conn::open_stream`] 的 GET 分支）：纯下行，无上行。

use std::{
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use bytes::{Buf, Bytes};
use futures_util::{Future, Stream, StreamExt};
use http::{Method, StatusCode, request::Request};
use rustls::ClientConfig as RustlsClientConfig;
use tokio::sync::{Mutex, mpsc};
use tokio_stream::wrappers::ReceiverStream;

use crate::{
    client::CloseSignal,
    config::{Config, RequestMeta},
    connection::{DownloadBody, download_body},
    error::{Result, SplitHttpError},
};

/// 每请求的**上行终态**（GH #43）——H3 stream-one 的上行半与下行半共享。
///
/// 上行 task（body → `send_data` → `finish`）在结束时发布终态；下行 task
/// （响应头 → 响应体）据此决定「继续等响应」还是「立即中止并报错」。
#[derive(Clone, Debug, PartialEq, Eq)]
enum UploadTerminal {
    /// 上行仍在进行。
    Pending,
    /// 上行**干净结束**（body EOF + FIN 成功）——**不**取消下行（半关闭语义：
    /// 响应仍可继续来，Go 同）。
    Finished,
    /// 上行失败（错误文本）——下行立即中止，且错误必须交给调用方的读端。
    Failed(String),
}

/// 等上行终态：`Some(错误)` = 上行失败（下行须中止）；`None` = 上行**干净结束**。
///
/// 上行 task 异常退出（未置终态）⇒ 视为失败——否则下行会永远挂在
/// `recv_response()` 上，调用方的读端无限期 pending（GH #43 的原始症状）。
async fn upload_failure(rx: &mut tokio::sync::watch::Receiver<UploadTerminal>) -> Option<String> {
    loop {
        let cur: UploadTerminal = (*rx.borrow_and_update()).clone();
        match cur {
            UploadTerminal::Failed(msg) => return Some(msg),
            UploadTerminal::Finished => return None,
            UploadTerminal::Pending => {},
        }
        if rx.changed().await.is_err() {
            return Some("upload task ended without terminal state".to_string());
        }
    }
}

/// h3 客户端能力面（生产 = [`LazyH3Conn`]；测试 = 已建好的 `Arc<H3Conn>`）。
///
/// h3 拨号函数泛型地接受 `XmuxClient<C>`（`C: H3ClientLike`）：生产路径的池单元
/// 是 [`LazyH3Conn`]（惰性建连），测试路径直接用已建好的 `Arc<H3Conn>` ✓。
pub trait H3ClientLike: Send + Sync {
    /// GET 下载流（`body = None`）/ 一次性 POST（`body = Some`）。
    fn open_stream(
        &self,
        base_uri: &str,
        session_id: &str,
        body: Option<Vec<u8>>,
        close: Option<CloseSignal>,
    ) -> impl Future<Output = Result<(DownloadBody, SocketAddr, SocketAddr)>> + Send;

    /// POST streaming body（stream-up / stream-one）。
    fn open_stream_uploading<S>(
        &self,
        base_uri: &str,
        session_id: &str,
        body_stream: S,
        upload_only: bool,
    ) -> impl Future<Output = Result<(Option<DownloadBody>, SocketAddr, SocketAddr)>> + Send
    where
        S: Stream<Item = std::io::Result<Bytes>> + Send + 'static;

    /// POST 一次性分包（packet-up）。
    ///
    /// `permit_slot`：in-flight 名额槽（bd jz351 C4），请求流终结即释（见
    /// [`H3Conn::post_packet`]）；`None` = 测试路径不占名额。
    fn post_packet(
        &self,
        base_uri: &str,
        session_id: &str,
        seq_str: &str,
        payload: Bytes,
        permit_slot: Option<crate::client::PermitSlot>,
    ) -> impl Future<Output = Result<()>> + Send;

    // 刻意**不提供** `close()`：xmux 池化后连接是**共享池单元**，逐代理连接关闭它
    // = 池单元报废（实测 h3 复用归零）。Go 的 `splitConn.onClose`（`dialer.go:409-419`）
    // 也只做 `DoneRunning()`；QUIC 连接由 quinn idle timeout / 池淘汰 / `H3Conn::drop`
    // 回收。需要关整条连接时走 [`H3Conn::close`]（Drop 路径已在用）。

    /// 是否已关闭（xmux 池的淘汰判据之一）。
    fn is_closed(&self) -> bool;
}

impl H3ClientLike for LazyH3Conn {
    async fn open_stream(
        &self,
        base_uri: &str,
        session_id: &str,
        body: Option<Vec<u8>>,
        close: Option<CloseSignal>,
    ) -> Result<(DownloadBody, SocketAddr, SocketAddr)> {
        self.get().await?.open_stream(base_uri, session_id, body, close).await
    }

    async fn open_stream_uploading<S>(
        &self,
        base_uri: &str,
        session_id: &str,
        body_stream: S,
        upload_only: bool,
    ) -> Result<(Option<DownloadBody>, SocketAddr, SocketAddr)>
    where
        S: Stream<Item = std::io::Result<Bytes>> + Send + 'static,
    {
        self.get()
            .await?
            .open_stream_uploading(base_uri, session_id, body_stream, upload_only)
            .await
    }

    async fn post_packet(
        &self,
        base_uri: &str,
        session_id: &str,
        seq_str: &str,
        payload: Bytes,
        permit_slot: Option<crate::client::PermitSlot>,
    ) -> Result<()> {
        self.get().await?.post_packet(base_uri, session_id, seq_str, payload, permit_slot).await
    }

    fn is_closed(&self) -> bool {
        crate::mux::XmuxConn::is_closed(self)
    }
}

impl H3ClientLike for Arc<H3Conn> {
    async fn open_stream(
        &self,
        base_uri: &str,
        session_id: &str,
        body: Option<Vec<u8>>,
        close: Option<CloseSignal>,
    ) -> Result<(DownloadBody, SocketAddr, SocketAddr)> {
        self.open_stream(base_uri, session_id, body, close).await
    }

    async fn open_stream_uploading<S>(
        &self,
        base_uri: &str,
        session_id: &str,
        body_stream: S,
        upload_only: bool,
    ) -> Result<(Option<DownloadBody>, SocketAddr, SocketAddr)>
    where
        S: Stream<Item = std::io::Result<Bytes>> + Send + 'static,
    {
        self.open_stream_uploading(base_uri, session_id, body_stream, upload_only).await
    }

    async fn post_packet(
        &self,
        base_uri: &str,
        session_id: &str,
        seq_str: &str,
        payload: Bytes,
        permit_slot: Option<crate::client::PermitSlot>,
    ) -> Result<()> {
        self.post_packet(base_uri, session_id, seq_str, payload, permit_slot).await
    }

    fn is_closed(&self) -> bool {
        crate::mux::XmuxConn::is_closed(self)
    }
}

/// h3 侧 xmux 池条目：**惰性**建连的 QUIC/H3 连接（bd s42cg）。
///
/// Go 的 h3 xmux 单元 = `http3.Transport`：`createHTTPClient`（`dialer.go:155-240`）
/// 只**造 transport**，QUIC 握手推迟到首次请求。Rust 的
/// [`H3Conn::connect_with_quic_params`] 是**急连**（await），而
/// [`crate::mux::XmuxManager`] 的工厂是**同步** `Fn() -> C` ⇒ 用本包装把握手推迟到
/// 首次使用（`get_or_try_init`），语义与 Go 的 lazy transport 一致 ✓。
///
/// 复用效果：同一 (dest, 配置) 的多条代理连接共用**一条 QUIC 连接**（多 stream
/// 多路复用）——即 Go xmux 的 h3 语义 ✓。
pub struct LazyH3Conn {
    /// 已建好的连接（首次使用后固定；建连失败不落缓存，下次重试）。
    inner: tokio::sync::OnceCell<Arc<H3Conn>>,
    /// 建连参数（工厂捕获，握手时用）。
    config: Arc<Config>,
    addr: SocketAddr,
    server_name: String,
    tls: RustlsClientConfig,
    quic_params: Option<xray_transport::memory_settings::QuicParamsConfig>,
    sockopt: xray_transport::sockopt::SocketOptions,
    /// 池层注入的「建连失败」回调（bd gfech）。与 h2
    /// [`crate::client::DefaultDialerClient`] 同语义：建连失败 ⇒ 归还本次取用预约 +
    /// 标记该池单元不可复用。缺了它，缺省 `maxConcurrency=1` 下每个建连失败的单元
    /// 都仍算「占用中」且 `is_closed()` 为 false ⇒ 池被僵尸单元占满、永不复用。
    dial_failure: parking_lot::Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl LazyH3Conn {
    /// 构造池条目（不建连——握手推迟到首次 [`Self::get`]）。
    #[must_use]
    pub fn new(
        config: Arc<Config>,
        addr: SocketAddr,
        server_name: String,
        tls: RustlsClientConfig,
        quic_params: Option<xray_transport::memory_settings::QuicParamsConfig>,
        sockopt: xray_transport::sockopt::SocketOptions,
    ) -> Self {
        Self {
            inner: tokio::sync::OnceCell::new(),
            config,
            addr,
            server_name,
            tls,
            quic_params,
            sockopt,
            dial_failure: parking_lot::Mutex::new(None),
        }
    }

    /// 已建立的连接（未建立则 `None`）——关闭路径同步取用（对齐 Go
    /// `splitConn.onClose → tr.Close()`：连接已建则显式关，未建则无需关）。
    #[must_use]
    pub fn peek(&self) -> Option<&Arc<H3Conn>> {
        self.inner.get()
    }

    /// 通知池层「本次建连失败」（bd gfech；池层在单元入池时注入回调）。
    ///
    /// 只在**建连失败**触发：建连成功后的请求级失败会把连接标 closed
    /// （`H3Conn::mark_closed`）⇒ 池按 `is_closed()` 剪枝，无需再动预约账本。
    fn notify_dial_failure(&self) {
        let hook = self.dial_failure.lock().clone();
        if let Some(hook) = hook {
            hook();
        }
    }

    /// 取（必要时建立）QUIC/H3 连接。
    pub async fn get(&self) -> Result<Arc<H3Conn>> {
        let conn = self
            .inner
            .get_or_try_init(|| async {
                H3Conn::connect_with_quic_params(
                    self.config.clone(),
                    self.addr,
                    &self.server_name,
                    self.tls.clone(),
                    self.quic_params.as_ref(),
                    &self.sockopt,
                )
                .await
            })
            .await
            .cloned();
        if conn.is_err() {
            self.notify_dial_failure();
        }
        conn
    }
}

impl crate::mux::XmuxConn for LazyH3Conn {
    fn is_closed(&self) -> bool {
        self.inner.get().is_some_and(|c| (**c).is_closed())
    }

    fn set_dial_failure_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        *self.dial_failure.lock() = Some(hook);
    }
}

/// h3 SendRequest 类型别名（h3-quinn 适配）。
///
/// `h3::client::new(h3_quinn::Connection)` 返回的 `SendRequest<h3_quinn::OpenStreams, Bytes>`。
pub type H3SendRequest = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

/// h3 RequestStream 类型别名。
pub type H3RequestStream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

/// 缺省空闲超时（Go `common/net/net.go:14` `ConnIdleTimeout = 300s`；H3 dialer
/// `dialer.go:174-176` 在 `quicParams.maxIdleTimeout == 0` 时兜底此值）。
///
/// quinn 缺省 idle 仅 30s——长下载/长空闲会话被早抬重付握手。
const DEFAULT_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// 缺省 keep-alive 周期（Go `common/net/net.go:17` `QuicgoH3KeepAlivePeriod = 10s`；
/// H3 dialer `dialer.go:177-183` 在 quicParams 与 xmux 都未给值时兜底此值）。
const DEFAULT_KEEP_ALIVE_PERIOD: Duration = Duration::from_secs(10);

/// H3 缺省流接收窗（bd wz2b W4：quinn 缺省流收窗 1.25MB，高 BDP 下速率被钉成
/// 1.25MB/RTT@169ms≈7.4MB/s；本常量取 16MiB 覆盖它）。客户端与服务端（bd 4bd2i）同口径。
pub(crate) const DEFAULT_H3_STREAM_RECEIVE_WINDOW: u64 = 16 * 1024 * 1024;
/// H3 缺省连接接收窗（与 h2 族同值）。服务端必须显式设——quinn 缺省
/// `receive_window = VarInt::MAX`（连接级无上限）。
pub(crate) const DEFAULT_H3_CONNECTION_RECEIVE_WINDOW: u64 = 32 * 1024 * 1024;

/// H3 QUIC 0-RTT 开关环境变量（bd fgzb）：设为 `0`/`false`/`off`/`no` 禁用，
/// 未设或其他值 = 开启（对齐 Go `dialer.go:243` `tr.DialEarly`）。
const ZERO_RTT_ENV: &str = "XRAY_H3_ZERO_RTT";

/// [`ZERO_RTT_ENV`] 取值解析（纯函数，单测钉语义）。
///
/// 0-RTT 的 early data 无防重放保证（见 `xray_transport_quic::zero_rtt` 模块文档）；
/// transport 层无法判断请求幂等性（packet-up 是 POST 代理数据流），故给运行时开关，
/// 默认开。
fn zero_rtt_flag(env: Option<&str>) -> bool {
    !env.map(str::trim)
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "0" | "false" | "off" | "no"))
}

/// 0-RTT 是否启用（进程级缓存 env 读取，连接建立属冷路径）。
fn h3_zero_rtt_enabled() -> bool {
    static ENABLED: std::sync::LazyLock<bool> =
        std::sync::LazyLock::new(|| zero_rtt_flag(std::env::var(ZERO_RTT_ENV).ok().as_deref()));
    *ENABLED
}

/// H3 连接空闲超时（Go `dialer.go:174-176` 语义）。
///
/// - `quicParams.maxIdleTimeout != 0` → 该值（负数 = 禁用 idle 超时）
/// - 0/缺省 → [`DEFAULT_MAX_IDLE_TIMEOUT`]
fn h3_max_idle_timeout(
    quic_params: Option<&xray_transport::memory_settings::QuicParamsConfig>,
) -> Option<Duration> {
    let secs = quic_params.map_or(0, |qp| qp.max_idle_timeout);
    let secs = if secs == 0 { DEFAULT_MAX_IDLE_TIMEOUT.as_secs() as i64 } else { secs };
    (secs > 0).then(|| Duration::from_secs(secs.unsigned_abs()))
}

/// H3 keep-alive 周期（Go `dialer.go:177-183` 三级兜底语义）。
///
/// - `quicParams.keepAlivePeriod != 0` → 该值（负数 = 禁用）
/// - 0 + `xmux.hKeepAlivePeriod != 0` → xmux 值（负数 = 禁用）
/// - 0 + 0 → [`DEFAULT_KEEP_ALIVE_PERIOD`]
fn h3_keep_alive_period(
    config: &Config,
    quic_params: Option<&xray_transport::memory_settings::QuicParamsConfig>,
) -> Option<Duration> {
    let mut secs = quic_params.map_or(0, |qp| qp.keep_alive_period);
    if secs == 0 {
        secs = config.xmux.as_ref().map_or(0, |x| x.h_keep_alive_period);
    }
    let secs = if secs == 0 { DEFAULT_KEEP_ALIVE_PERIOD.as_secs() as i64 } else { secs };
    (secs > 0).then(|| Duration::from_secs(secs.unsigned_abs()))
}

/// 构造 H3 客户端 quinn `TransportConfig`（窗口 + idle + keepalive + CC）。
///
/// 抽出为纯函数以便单测钉住缺省值（quinn `TransportConfig` 无 getter）。
///
/// # Errors
///
/// - 窗口 / idle 超时超出 quinn `VarInt` 边界
/// - CC 配置非法（见 [`apply_splithttp_cc`]）
fn build_h3_transport_config(
    config: &Config,
    quic_params: Option<&xray_transport::memory_settings::QuicParamsConfig>,
) -> Result<quinn::TransportConfig> {
    // bd wz2b W4：None/0（quicParams 缺省）原不设 → quinn 缺省流收窗 1.25MB
    // （STREAM_RWND）高 BDP 钉 1.25MB/RTT@169ms≈7.4MB/s。缺省显式 16/32MB
    // （quic crate config.rs 同款），quicParams 显式值仍优先。
    //
    // bd x0f0r W2：Go `dialer.go:165-170` 同时消费 `Max*Window`（quic-go 的窗口
    // 动态增长**上限**，Initial 只是起点）。quinn 的 `stream_receive_window` /
    // `receive_window` 语义正是「上限」，故 Max>0 时优先 Max，其次 Initial。
    let (mut stream_win, mut conn_win) =
        (DEFAULT_H3_STREAM_RECEIVE_WINDOW, DEFAULT_H3_CONNECTION_RECEIVE_WINDOW);
    if let Some(qp) = quic_params {
        if qp.init_stream_receive_window > 0 {
            stream_win = qp.init_stream_receive_window;
        }
        if qp.max_stream_receive_window > 0 {
            stream_win = qp.max_stream_receive_window;
        }
        if qp.init_connection_receive_window > 0 {
            conn_win = qp.init_connection_receive_window;
        }
        if qp.max_connection_receive_window > 0 {
            conn_win = qp.max_connection_receive_window;
        }
    }
    let mut transport_config = quinn::TransportConfig::default();
    // Go `dialer.go:168` MaxIncomingStreams（对端可发起的双向流上限；0 = 不动 quinn 缺省 100）。
    if let Some(n) = quic_params.map(|qp| qp.max_incoming_streams).filter(|n| *n > 0) {
        let n = u64::try_from(n).map_err(|_| {
            SplitHttpError::Hyper("maxIncomingStreams out of u64 range".to_string())
        })?;
        transport_config.max_concurrent_bidi_streams(
            quinn::VarInt::from_u64(n)
                .map_err(|e| SplitHttpError::Hyper(format!("maxIncomingStreams VarInt: {e}")))?,
        );
    }
    transport_config.stream_receive_window(
        quinn::VarInt::from_u64(stream_win)
            .map_err(|e| SplitHttpError::Hyper(format!("stream_window VarInt: {e}")))?,
    );
    transport_config.receive_window(
        quinn::VarInt::from_u64(conn_win)
            .map_err(|e| SplitHttpError::Hyper(format!("conn_window VarInt: {e}")))?,
    );
    // bd zru2：Go H3 缺省 idle 300s / keep-alive 10s（quinn 缺省 idle 30s 且无 PING，
    // 长下载被早抬重付握手）。负数走 None = quinn 禁用。
    match h3_max_idle_timeout(quic_params) {
        Some(d) => transport_config.max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(d)
                .map_err(|e| SplitHttpError::Hyper(format!("maxIdleTimeout: {e}")))?,
        )),
        None => transport_config.max_idle_timeout(None),
    };
    transport_config.keep_alive_interval(h3_keep_alive_period(config, quic_params));
    // Go `dialer.go:221` `quic.Transport{DisableGSO: quicParams.DisableGSO}`；quinn 对位旋钮
    // 是 `TransportConfig::enable_segmentation_offload`（缺省开）。
    if quic_params.is_some_and(|qp| qp.disable_gso) {
        transport_config.enable_segmentation_offload(false);
    }
    // CC 接线（Go dialer.go:161-164 + 239-246）：quicParams 缺省也默认 BBR。
    let cc_slot =
        xray_transport_quic::congestion_swappable::install_swappable_cc(&mut transport_config);
    apply_splithttp_cc(&cc_slot, quic_params)?;
    Ok(transport_config)
}

/// 按 splithttp H3 语义应用拥塞控制——转调上浮实现
/// [`apply_quic_params_cc`](xray_transport_quic::congestion_swappable::apply_quic_params_cc)
/// （G7：全仓唯一 CC 翻译件，Go 对齐语义见其文档）。
fn apply_splithttp_cc(
    slot: &xray_transport_quic::congestion_swappable::HysteriaCCSlot,
    quic_params: Option<&xray_transport::memory_settings::QuicParamsConfig>,
) -> Result<()> {
    use xray_transport_quic::congestion_swappable::{CcSemantics, apply_quic_params_cc};

    apply_quic_params_cc(slot, quic_params, CcSemantics::SplitHttpH3)
        .map_err(|e| SplitHttpError::Hyper(e.to_string()))
}

/// H3 客户端：封装 quinn + h3 SendRequest。
///
/// 持有 config + SendRequest（Mutex 保护，&mut self 用）+ quinn Connection（取地址）。
pub struct H3Conn {
    /// splithttp 配置引用（用于构造 RequestMeta）。
    pub config: Arc<Config>,
    send_req: Mutex<H3SendRequest>,
    quinn_conn: quinn::Connection,
    closed: AtomicBool,
}

impl Drop for H3Conn {
    fn drop(&mut self) {
        // 最后一个 Arc<H3Conn> 引用 drop = 没有任何流/泵/调用方再使用此连接。
        // 此时必须显式发 CONNECTION_CLOSE：客户端 quinn Endpoint 的句柄在
        // connect_with_quic_params 返回前已 drop，Endpoint drop 不会终结连接，
        // 服务端只能干等 connIdle 300s——loopback 高速率下 300s 窗口内任务与
        // 缓冲堆积成 RSS 主泄漏（对齐 Go AfterFunc{conn.Context}→tr.Close()）。
        if !self.closed.load(Ordering::Relaxed) {
            self.closed.store(true, Ordering::Relaxed);
            self.quinn_conn.close(quinn::VarInt::from_u32(0), b"client conn dropped");
        }
    }
}

impl H3Conn {
    /// 建立 H3 连接。
    ///
    /// 1. ALPN 设置 `h3`
    /// 2. 创建 quinn Endpoint（bind 0.0.0.0:0 或 `::`:0）
    /// 3. connect 到目标地址
    /// 4. `h3::client::new` 包装为 h3 连接
    /// 5. spawn driver 后台 task
    ///
    /// CC 接线（对应 Go `splithttp/dialer.go:161-164` + `:239-246`，上游
    /// v26.3.27 PR #5711）：装可热切换 CC 工厂后按 `apply_splithttp_cc` 语义应用
    /// ——`quicParams` 缺省也默认 BBR(standard)，对齐 Go H3 默认 BBR。
    ///
    /// 窗口/idle/keepalive 等 `QuicParamsConfig` 字段映射 quinn [`quinn::TransportConfig`]：
    ///
    /// - `init_stream_receive_window` / `init_connection_receive_window` → 流/连接初始接收窗口
    /// - `max_idle_timeout` → `max_idle_timeout`（秒；0 缺省 300s）
    /// - `keep_alive_period` → `keep_alive_interval`（秒；0 时取 `xmux.hKeepAlivePeriod`， 两者都 0
    ///   缺省 10s；负数 = 禁用）
    ///
    /// `None`/字段 0 时窗口缺省显式 16MB 流窗/32MB 连接窗（bd wz2b W4，quinn 默认
    /// 流收窗 1.25MB 高 BDP 钉）；idle/keepalive 缺省 300s/10s（bd zru2，对齐 Go
    /// `common/net/net.go:14,17`——quinn 缺省 idle 30s 且无 PING）；CC 默认 BBR。
    ///
    /// 0-RTT（bd fgzb，Go `tr.DialEarly` 对位）：进程级共享会话票缓存 +
    /// quinn `into_0rtt`，同一 server 第二连起尝试 early data；无票转普通握手、
    /// 被拒自动降级 1-RTT，均不断连。early data 无防重放保证，`XRAY_H3_ZERO_RTT=
    /// 0|false|off|no` 禁用（默认开，机制详见 `xray_transport_quic::zero_rtt`）。
    ///
    /// 注：`UdpHop`（端口轮换）等需要自管 UDP socket 的特性本切片不接入——
    /// splithttp H3 路径继承 register.rs 的 quinn Endpoint 创建，不做包级劫持。
    ///
    /// # Errors
    ///
    /// - [`SplitHttpError::Hyper`]：quinn endpoint / connect / h3 new 失败
    /// - CC 配置非法（未知 congestion / 未知 bbrProfile / force-brutal 无带宽 /
    ///   带宽字符串解析失败）——对齐 Go conf 层 Build() 硬错语义
    pub async fn connect_with_quic_params(
        config: Arc<Config>,
        addr: SocketAddr,
        server_name: &str,
        mut tls: RustlsClientConfig,
        quic_params: Option<&xray_transport::memory_settings::QuicParamsConfig>,
        sockopt: &xray_transport::sockopt::SocketOptions,
    ) -> Result<Arc<Self>> {
        // QUIC 客户端构造期一次性 ALPN 配置（冷路径，非数据面分块拷贝）
        #[allow(
            clippy::disallowed_methods,
            reason = "ALPN 冷路径一次性构造（每 endpoint 一次），非数据面热路径"
        )]
        let alpn_h3 = b"h3".to_vec();
        tls.alpn_protocols = vec![alpn_h3];
        // 0-RTT 前置：进程级共享票缓存 + enable_early_data + **同一语义配置复用
        // 同一 Arc<ClientConfig>**（rustls 票与 verifier 实例身份绑定，见
        // zero_rtt::shared_client_config 文档——不复用则 0-RTT 永不命中）。
        // 必须在 try_from 前调用。
        let tls = xray_transport_quic::zero_rtt::shared_client_config(server_name, tls);
        let mut quic_cfg = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls)
                .map_err(|e| SplitHttpError::Hyper(format!("QuicClientConfig: {e}")))?,
        ));

        // 把 QuicParamsConfig 注入 quinn::TransportConfig（窗口 + idle + keepalive + CC）。
        quic_cfg.transport_config(Arc::new(build_h3_transport_config(&config, quic_params)?));

        let bind: SocketAddr = if addr.is_ipv4() {
            "0.0.0.0:0".parse().expect("valid bind addr")
        } else {
            "[::]:0".parse().expect("valid bind addr")
        };
        let std_sock = xray_transport::sockopt::bind_udp_endpoint(bind, sockopt)
            .map_err(|e| SplitHttpError::Hyper(format!("quinn Endpoint: {e}")))?;
        let mut endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            std_sock,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(|e| SplitHttpError::Hyper(format!("quinn Endpoint: {e}")))?;
        endpoint.set_default_client_config(quic_cfg);

        // 0-RTT 拨号（Go dialer.go:243 `tr.DialEarly` 对位）：
        // - 有票 → early data 立即可发；被拒时 quinn 把缓冲 early data 自动转 1-RTT
        //   重发（ZeroRttAccepted=false），连接照常建立。
        // - 无票 → FullHandshake 分支对还回的 Connecting 普通 await。
        // 两条降级路径都不断连（红线）；重放风险与开关见 XRAY_H3_ZERO_RTT。
        let connecting = endpoint
            .connect(addr, server_name)
            .map_err(|e| SplitHttpError::Hyper(format!("quinn connect initiate: {e}")))?;
        let conn = if h3_zero_rtt_enabled() {
            match xray_transport_quic::zero_rtt::start_0rtt(connecting) {
                xray_transport_quic::zero_rtt::ZeroRttDial::EarlyData(conn, accepted) => {
                    // ZeroRttAccepted 是纯观察 future，后台 task 只记日志；server_name
                    // 转 owned 以满足 spawn 的 'static（&str 参数活不过函数体）。
                    let server_name = server_name.to_string();
                    #[allow(
                        clippy::disallowed_methods,
                        reason = "②豁免（bd kwevg · §3.5.6）：QUIC 0-RTT 结果观察任务（仅记日志）；一次性观察随 accept 结果自终，无数据面职责，不迁托管口"
                    )]
                    tokio::spawn(async move {
                        let accepted = accepted.await;
                        crate::hot_log!(
                            DEBUG,
                            "zero_rtt_accepted={accepted} addr={addr} server_name={server_name} QUIC 0-RTT outcome"
                        );
                    });
                    conn
                },
                xray_transport_quic::zero_rtt::ZeroRttDial::FullHandshake(connecting) => connecting
                    .await
                    .map_err(|e| SplitHttpError::Hyper(format!("quinn connect: {e}")))?,
            }
        } else {
            connecting.await.map_err(|e| SplitHttpError::Hyper(format!("quinn connect: {e}")))?
        };

        let quinn_conn = h3_quinn::Connection::new(conn.clone());
        let (mut driver, send_req) = h3::client::new(quinn_conn)
            .await
            .map_err(|e| SplitHttpError::Hyper(format!("h3::client::new: {e}")))?;

        #[allow(
            clippy::disallowed_methods,
            reason = "②豁免（bd kwevg · §3.5.6）：h3 连接 driver 关闭任务（驱动 poll_close）；连接关闭即驱动完成自终（关闭语义本体），不迁托管口"
        )]
        tokio::spawn(async move {
            let _ = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        crate::hot_log!(
            DEBUG,
            "addr={addr} server_name={server_name} H3 connection established with QuicParams"
        );

        Ok(Arc::new(Self {
            config,
            send_req: Mutex::new(send_req),
            quinn_conn: conn,
            closed: AtomicBool::new(false),
        }))
    }

    /// 连接是否已关闭（**池可见判据**）。
    ///
    /// = 本地 closed 标志 ∨ **QUIC 连接已关闭**（`quinn_conn.close_reason()` 非空：
    /// 对端 CONNECTION_CLOSE / idle 超时 / 传输故障 / driver 终止）。
    ///
    /// 只看本地标志时，远端已关闭的连接会继续留在池里被反复选中（GH #41）——
    /// 请求接连失败而不是 promptly 剪枝 + 重新拨号。
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed) || self.quinn_conn.close_reason().is_some()
    }

    /// 该 h3 错误是否**连接致命**（共享连接已死 ⇒ 池条目须剪枝，GH #41）。
    ///
    /// 判据（h3 0.0.8 的 `StreamError` 各变体带 `#[non_exhaustive]`，crate 外
    /// **不可直接匹配** ⇒ 用「连接状态 + 错误措辞」双判据）：
    ///
    /// 1. QUIC 连接已关闭（`close_reason()` 非空）⇒ 致命（权威判据）；
    /// 2. h3 措辞为连接级（`Connection error` / `Remote is closing`）⇒ 致命 （覆盖「h3
    ///    已判连接级、quinn 尚未落 close_reason」的窗口）。
    ///
    /// 流级错误（RST_STREAM / 应用级流错误 / 本地 body 读失败）⇒ **不**致命：
    /// 共享连接仍健康，不得因此剪枝池条目。
    fn is_connection_fatal(&self, err: &h3::error::StreamError) -> bool {
        if self.quinn_conn.close_reason().is_some() {
            return true;
        }
        let text = err.to_string();
        text.contains("Connection error") || text.contains("Remote is closing")
    }

    /// 显式关闭 QUIC 连接。对齐 Go `dialer.go:229-231`
    /// `context.AfterFunc(conn.Context(), func() { tr.Close(); pktConn.Close() })`：
    /// 代理连接结束即关连接 + 释放 UDP socket（Rust 侧 H3Conn 与 QUIC 连接一一
    /// 对应，无 xmux 复用）。不发此关闭时连接只能等 30s idle timeout，期间
    /// endpoint driver 与连接状态（约 MB 级缓冲）持续驻留（bd s12 泄漏根因之一）。
    pub fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.quinn_conn.close(quinn::VarInt::from_u32(0), b"client conn dropped");
    }

    fn mark_closed(&self) {
        self.closed.store(true, Ordering::Relaxed);
    }

    /// 取 remote/local 地址。
    fn addrs(&self) -> (SocketAddr, SocketAddr) {
        let remote = self.quinn_conn.remote_address();
        // quinn Connection::local_ip() 可能 None（虽然实际上有），fallback 用 unspecified
        let local = self
            .quinn_conn
            .local_ip()
            .map(|ip| SocketAddr::new(ip, 0))
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
        (remote, local)
    }

    /// 把 [`RequestMeta`] 转 `http::Request<()>`（body 通过 `send_data` 发送）。
    fn build_h3_request(meta: &RequestMeta) -> Result<Request<()>> {
        let method = Method::from_bytes(meta.method.as_bytes())
            .map_err(|e| SplitHttpError::InvalidUrl(format!("method {e}")))?;
        let mut builder = Request::builder().method(method).uri(&meta.uri);
        for (name, value) in &meta.headers {
            builder = builder.header(name, value);
        }
        if !meta.cookies.is_empty() {
            let cookie_str =
                meta.cookies.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; ");
            builder = builder.header("Cookie", cookie_str);
        }
        builder.body(()).map_err(|e| SplitHttpError::InvalidUrl(format!("body {e}")))
    }

    /// packet-up：单次 POST。请求流终结（`finish()`，payload 全部交给 QUIC 发送
    /// 队列 ≈ Go httptrace WroteRequest）即释 in-flight 名额槽，200 校验 + 响应
    /// drain 在 POST 任务内继续（不占名额，泵可继续投递——bd jz351 C4）。
    ///
    /// 对应 `DefaultDialerClient::post_packet`。
    pub async fn post_packet(
        self: &Arc<Self>,
        base_uri: &str,
        session_id: &str,
        seq_str: &str,
        payload: Bytes,
        permit_slot: Option<crate::client::PermitSlot>,
    ) -> Result<()> {
        // Bytes clone = 引用计数（重放/请求构造共享同一块，不再深拷贝）
        let meta = self.config.build_packet_request_meta(
            base_uri,
            session_id,
            seq_str,
            payload.clone(),
        )?;
        let req = Self::build_h3_request(&meta)?;

        let mut send_req = self.send_req.lock().await;
        let mut stream = send_req.send_request(req).await.map_err(|e| {
            if self.is_connection_fatal(&e) {
                self.mark_closed();
            }
            SplitHttpError::Hyper(format!("h3 send_request: {e}"))
        })?;
        drop(send_req);

        stream.send_data(payload).await.map_err(|e| {
            if self.is_connection_fatal(&e) {
                self.mark_closed();
            }
            SplitHttpError::Hyper(format!("h3 send_data: {e}"))
        })?;
        stream.finish().await.map_err(|e| {
            if self.is_connection_fatal(&e) {
                self.mark_closed();
            }
            SplitHttpError::Hyper(format!("h3 finish: {e}"))
        })?;

        // 请求流已终结 ⇒ 即释名额（`Option::take` 幂等）；失败路径（上方各
        // map_err 早退）未 take，slot 随调用方任务结束 drop 兜底释放——名额守恒。
        if let Some(slot) = permit_slot {
            slot.lock().take();
        }

        let resp = stream.recv_response().await.map_err(|e| {
            if self.is_connection_fatal(&e) {
                self.mark_closed();
            }
            SplitHttpError::Hyper(format!("h3 recv_response: {e}"))
        })?;
        if resp.status() != StatusCode::OK {
            return Err(SplitHttpError::BadStatus(resp.status().as_u16()));
        }
        // drain response body
        #[allow(clippy::redundant_pattern_matching)] // 存量清零批次
        while let Some(_) = stream.recv_data().await.map_err(|e| {
            if self.is_connection_fatal(&e) {
                self.mark_closed();
            }
            SplitHttpError::Hyper(format!("h3 recv_data drain: {e}"))
        })? {}
        Ok(())
    }

    /// GET 下载流（stream-down）/ 一次性 POST body。
    ///
    /// 对应 `DefaultDialerClient::open_stream`。
    ///
    /// - `body = None` → GET
    /// - `body = Some` → POST 一次性 body
    pub async fn open_stream(
        self: &Arc<Self>,
        base_uri: &str,
        session_id: &str,
        body: Option<Vec<u8>>,
        close: Option<CloseSignal>,
    ) -> Result<(DownloadBody, SocketAddr, SocketAddr)> {
        let meta = self.config.build_stream_request_meta(base_uri, session_id, body.clone())?;
        let req = Self::build_h3_request(&meta)?;
        let has_body = body.is_some();

        let mut send_req = self.send_req.lock().await;
        let mut stream = send_req.send_request(req).await.map_err(|e| {
            self.mark_closed();
            SplitHttpError::Hyper(format!("h3 send_request: {e}"))
        })?;
        drop(send_req);

        // body 消费给 send_data：Bytes::from 零拷贝接管 Vec 堆（原
        // copy_from_slice 是纯二次拷贝，AUDIT-PERF-006/F2）
        if let Some(b) = body {
            stream.send_data(Bytes::from(b)).await.map_err(|e| {
                if self.is_connection_fatal(&e) {
                    self.mark_closed();
                }
                SplitHttpError::Hyper(format!("h3 send_data: {e}"))
            })?;
        }
        stream.finish().await.map_err(|e| {
            if self.is_connection_fatal(&e) {
                self.mark_closed();
            }
            SplitHttpError::Hyper(format!("h3 finish: {e}"))
        })?;

        let (remote, local) = self.addrs();
        if !has_body {
            // stream-down GET：发出即返回（对齐 Go `DefaultDialerClient::OpenStream`
            // 的 gotConn 语义——只等连接建立，响应在后台 goroutine 处理）。
            // server 端对 GET 立即回 200 headers（hub.go WriteHeader+Flush），数据
            // 后续流式；非 200 仅记日志、读端 EOF。旧实现同步 `recv_response`
            // 会阻塞 dial：packet-up 的 POST 上传任务在 GET 之后才 spawn，而
            // server 的 GET/POST 建流时序需要请求先行发出——顺序死锁，dial
            // 挂到外层超时（CF/QUIC 面本身放行 quinn，与本 bug 无关）。
            let reader = spawn_h3_lazy_reader(self.clone(), stream, close);
            return Ok((reader, remote, local));
        }

        // body = Some（一次性 POST）：对齐 Go `PostPacket`，同步等响应。
        let resp = stream.recv_response().await.map_err(|e| {
            if self.is_connection_fatal(&e) {
                self.mark_closed();
            }
            SplitHttpError::Hyper(format!("h3 recv_response: {e}"))
        })?;
        if resp.status() != StatusCode::OK {
            // 非 200 = **应用级**错误（流级）⇒ 不污染共享 QUIC 连接（GH #41）。
            return Err(SplitHttpError::BadStatus(resp.status().as_u16()));
        }

        let reader = spawn_h3_recv_reader(self.clone(), stream);
        Ok((reader, remote, local))
    }

    /// POST streaming body（stream-up / stream-one）。
    ///
    /// 对应 `DefaultDialerClient::open_stream_uploading`。
    ///
    /// - `upload_only = true` → POST 完即弃，返 None（stream-up）
    /// - `upload_only = false` → 额外开 GET 下载流（stream-one；H3 下与 stream-up 等价， 因 H3 无
    ///   REALITY 流量伪装需求）
    ///
    /// # 上行 / 下行终态耦合（GH #43）
    ///
    /// 上行（body → `send_data` → `finish`）与下行（响应头 → 响应体）由**每请求
    /// 共享的终态通道**（`UploadTerminal`）耦合：
    ///
    /// - 上行 body 读失败 / `send_data` 失败 / `finish` 失败 ⇒ 发布终态错误 ⇒
    ///   下行任务**立即**中止（不再挂在 `recv_response()` 上），且调用方的下载读端
    ///   收到**错误**（不是无限期 pending，也不是伪装成正常 EOF）。
    /// - 上行**干净 EOF**（body 结束 + FIN 成功）⇒ 终态 `Finished`，**不**取消下行
    ///   （半关闭语义：响应仍可继续来，Go 同）。
    /// - 调用方丢弃下载读端 ⇒ 下行任务立即退出（不滞留）。
    ///
    /// 连接级 / 流级错误分离：**只有** QUIC 连接致命错误才把共享连接标 closed
    /// （`mark_closed`）；流级错误（RST_STREAM / 非 200 / 本地 body 读失败）不污染
    /// 共享连接（GH #41）。
    pub async fn open_stream_uploading<S>(
        self: &Arc<Self>,
        base_uri: &str,
        session_id: &str,
        body_stream: S,
        upload_only: bool,
    ) -> Result<(Option<DownloadBody>, SocketAddr, SocketAddr)>
    where
        S: Stream<Item = std::io::Result<Bytes>> + Send + 'static,
    {
        // 1. POST streaming body
        let post_meta =
            self.config.build_stream_request_meta(base_uri, session_id, Some(Vec::new()))?;
        let post_req = Self::build_h3_request(&post_meta)?;
        let mut send_req = self.send_req.lock().await;
        let upload_stream = send_req.send_request(post_req).await.map_err(|e| {
            if self.is_connection_fatal(&e) {
                self.mark_closed();
            }
            SplitHttpError::Hyper(format!("h3 send_request upload: {e}"))
        })?;
        drop(send_req);

        // H12：stream-one = 单 stream 全双工（Go dialer.go:469-479）——POST 的
        // 响应即下行。此前 upload_only=false 额外开 GET 流（双 stream），服务端
        // 多出一条连接，语义从 1 连接变 2 连接。
        let (data_tx, data_rx) = tokio::sync::mpsc::channel::<std::io::Result<Bytes>>(16);

        // 每请求共享的**上行终态**（GH #43）：上行失败必须能唤醒下行。
        let (term_tx, term_rx) = tokio::sync::watch::channel(UploadTerminal::Pending);

        // **收发并发**（bd 1xfap）：h3 的 `RequestStream` 收发共用 `&mut self`
        // （`send_data`/`recv_response`/`recv_data` 都要 `&mut`）——单 task 顺序两段
        // （先发完 body 再读响应）在 xhttp stream-one 的真实形态下是死路：上传是
        // **活流**（客户端不会先关写向），body 永不结束 ⇒ 永远读不到响应 ⇒ 下行
        // 永挂（curl 超时）。Go 侧是并发收发：`OpenStream` 起 goroutine 跑
        // `client.Do(req)`，http3 transport 另起 task 发 body，响应头一到即可读。
        //
        // 按 h3 官方 `RequestStream::split()` 拆成收发两半（服务端
        // `serve_h3_request` 同款）：上行 task 驱动 send_half（body → finish），
        // 下行 task 驱动 recv_half（响应头 → 响应体 → 下行流）。
        let (mut send_half, mut recv_half) = upload_stream.split();

        // spawn 上传任务：循环 read body_stream → send_data → finish
        let this = self.clone();
        let me_for_closed = Arc::downgrade(&this);
        #[allow(
            clippy::disallowed_methods,
            reason = "②豁免（bd kwevg · §3.5.6）：数据面逐包泵（坑约束⑫零改动红线）——H3 上行 body 发送任务；随 body EOF/连接断开自终，停机不拆在途泵，不迁托管口"
        )]
        tokio::spawn(async move {
            let mut body_stream = Box::pin(body_stream);
            let mut terminal = UploadTerminal::Pending;
            while let Some(chunk) = body_stream.next().await {
                match chunk {
                    Ok(b) => {
                        if let Err(e) = send_half.send_data(b).await {
                            // 只有连接致命错误才标连接 closed；流级错误不污染共享连接。
                            if let Some(c) = me_for_closed.upgrade() {
                                if c.is_connection_fatal(&e) {
                                    c.mark_closed();
                                }
                            }
                            terminal = UploadTerminal::Failed(format!("upload send_data: {e}"));
                            break;
                        }
                    },
                    Err(e) => {
                        // 本地 body 读失败 = **流级**（本端管道/上游错误）⇒ 不标连接
                        // closed（GH #41：流级错误不得毒化共享连接）。
                        terminal = UploadTerminal::Failed(format!("upload body read: {e}"));
                        break;
                    },
                }
            }
            if matches!(terminal, UploadTerminal::Pending) {
                // 干净 EOF：必须 FIN 成功才算上行完成。FIN 失败 = 上行侧终态错误
                // （Go 半关闭语义：写向关闭失败即上传失败），必须通知下行半。
                match send_half.finish().await {
                    Ok(()) => terminal = UploadTerminal::Finished,
                    Err(e) => {
                        if let Some(c) = me_for_closed.upgrade() {
                            if c.is_connection_fatal(&e) {
                                c.mark_closed();
                            }
                        }
                        terminal = UploadTerminal::Failed(format!("upload finish: {e}"));
                    },
                }
            }
            // 发布终态（下行 task 据此中止或继续）；下行已退出时 send 失败可忽略。
            let _ = term_tx.send(terminal);
        });

        // spawn 下行任务：响应头校验 + 响应体 → 下行流（与上行并发，见上）。
        let this = self.clone();
        let me_for_closed = Arc::downgrade(&this);
        let mut term_rx = term_rx;
        #[allow(
            clippy::disallowed_methods,
            reason = "②豁免（bd kwevg · §3.5.6）：数据面逐包泵（坑约束⑫零改动红线）——H3 下行响应读取任务；随响应流 EOF/连接断开自终，停机不拆在途泵，不迁托管口"
        )]
        tokio::spawn(async move {
            // 读端被丢弃的信号（仅 stream-one 有读端；stream-up 无读端 ⇒ 恒挂起，
            // 否则 drain 会立刻退出、响应体被 drop）。
            let tx_probe = data_tx.clone();
            let reader_gone = async move {
                if upload_only {
                    std::future::pending::<()>().await;
                } else {
                    tx_probe.closed().await;
                }
            };
            tokio::pin!(reader_gone);

            // 响应头：与上行终态**并发**等待（GH #43）——上行失败必须能唤醒本任务，
            // 否则 `recv_response()` 永远挂着，调用方的读端无限期 pending。
            let mut upload_finished = false;
            let resp = {
                let resp_fut = recv_half.recv_response();
                tokio::pin!(resp_fut);
                loop {
                    let got = if upload_finished {
                        // 上行已干净结束：只等响应（半关闭语义）。
                        tokio::select! {
                            r = &mut resp_fut => Some(r),
                            _ = &mut reader_gone => return,
                        }
                    } else {
                        tokio::select! {
                            r = &mut resp_fut => Some(r),
                            f = upload_failure(&mut term_rx) => {
                                match f {
                                    Some(msg) => {
                                        let _ = data_tx
                                            .send(Err(std::io::Error::other(msg)))
                                            .await;
                                        return;
                                    },
                                    None => {
                                        upload_finished = true;
                                        None
                                    },
                                }
                            },
                            _ = &mut reader_gone => return,
                        }
                    };
                    if let Some(r) = got {
                        break r;
                    }
                }
            };
            // 响应头校验（对齐 DefaultDialerClient：非 200 → 报错给读端；**不**标
            // 连接 closed——非 200 是应用级错误，共享连接仍健康，GH #41）。
            match resp {
                Ok(resp) if resp.status() == StatusCode::OK => {},
                Ok(resp) => {
                    let _ = data_tx
                        .send(Err(std::io::Error::other(format!(
                            "unexpected response status: {}",
                            resp.status()
                        ))))
                        .await;
                    return;
                },
                Err(e) => {
                    if this.is_connection_fatal(&e) {
                        if let Some(c) = me_for_closed.upgrade() {
                            c.mark_closed();
                        }
                    }
                    // 上行失败**先于**本流复位发布（终态在 send_half 析构前写入）
                    // ⇒ 此时读到的多半是「流被复位」的次生错误；优先上报**原始上行
                    // 错误**（GH #43：调用方须看到真正的失败原因）。
                    let msg = match &*term_rx.borrow_and_update() {
                        UploadTerminal::Failed(msg) => msg.clone(),
                        _ => format!("h3 recv_response: {e}"),
                    };
                    let _ = data_tx.send(Err(std::io::Error::other(msg))).await;
                    return;
                },
            }
            if upload_only {
                // stream-up：drain 响应（h3 协议要求收完否则连接异常）。无读端可上报
                // ⇒ 错误只留痕（对齐 Go `io.Copy(io.Discard, resp.Body)` 的同位忽略，
                // 但不再与干净 EOF 无从区分，bd qetcn）。
                //
                // 注：`recv_data()` 是**逐块** future（一次调用取一块）⇒ 每轮新建，
                // 不可复用同一个 future（复用过 ⇒ h3 侧 "async fn resumed after
                // completion" panic）。
                loop {
                    let chunk = if upload_finished {
                        recv_half.recv_data().await
                    } else {
                        tokio::select! {
                            d = recv_half.recv_data() => d,
                            f = upload_failure(&mut term_rx) => {
                                match f {
                                    Some(msg) => {
                                        crate::hot_log!(
                                            tracing::Level::WARN,
                                            "error={msg} stream-up upload failed, stop draining response"
                                        );
                                        return;
                                    },
                                    None => {
                                        upload_finished = true;
                                        continue;
                                    },
                                }
                            },
                        }
                    };
                    match chunk {
                        Ok(Some(_)) => {},
                        Ok(None) => break,
                        Err(e) => {
                            crate::hot_log!(
                                tracing::Level::DEBUG,
                                "stream-up drain recv_data: {e}"
                            );
                            break;
                        },
                    }
                }
            } else {
                // stream-one：响应数据即下行流，转发给调用方。**错误必须交给读端**
                // （对齐 Go `wrc.Set(resp.Body)`：body 读失败 → Read 返错），吞成 EOF
                // 会把截断的代理流当正常结束（bd qetcn）。
                loop {
                    let got = if upload_finished {
                        tokio::select! {
                            d = recv_half.recv_data() => Some(d),
                            _ = &mut reader_gone => return,
                        }
                    } else {
                        tokio::select! {
                            d = recv_half.recv_data() => Some(d),
                            f = upload_failure(&mut term_rx) => {
                                match f {
                                    Some(msg) => {
                                        let _ = data_tx
                                            .send(Err(std::io::Error::other(msg)))
                                            .await;
                                        return;
                                    },
                                    None => {
                                        // 上行干净结束 ≠ 下行结束：继续读响应。此处若
                                        // 结束循环会 drop recv 半 → h3 发 STOP_SENDING，
                                        // 服务端刚写的下行帧被重置（半关闭方向的尾巴丢失；
                                        // GH #43 同族，CI 上 h3_stream_one_* 偶发空下行）。
                                        upload_finished = true;
                                        continue;
                                    },
                                }
                            },
                            _ = &mut reader_gone => return,
                        }
                    };
                    let Some(chunk) = got else { break };
                    match chunk {
                        Ok(Some(mut buf)) => {
                            let len = buf.remaining();
                            if data_tx.send(Ok(buf.copy_to_bytes(len))).await.is_err() {
                                break;
                            }
                        },
                        Ok(None) => break,
                        Err(e) => {
                            if let Some(c) = me_for_closed.upgrade() {
                                if c.is_connection_fatal(&e) {
                                    c.mark_closed();
                                }
                            }
                            // 同上：优先上报原始上行错误（GH #43）。
                            let msg = match &*term_rx.borrow_and_update() {
                                UploadTerminal::Failed(msg) => msg.clone(),
                                _ => format!("h3 recv_data: {e}"),
                            };
                            let _ = data_tx.send(Err(std::io::Error::other(msg))).await;
                            break;
                        },
                    }
                }
            }
        });

        let (remote, local) = self.addrs();
        if upload_only {
            return Ok((None, remote, local));
        }
        Ok((Some(download_body(ReceiverStream::new(data_rx))), remote, local))
    }
}

/// 把 h3 `RequestStream` 的 `recv_data` 循环转为 `Box<dyn AsyncRead>`。
///
/// 用 `tokio::sync::mpsc::channel` + `tokio_util::io::StreamReader` 适配：
/// 1. spawn 一个 task 循环调 `stream.recv_data().await`
/// 2. 把 `Bytes` 通过 channel 发出
/// 3. `ReceiverStream` 包装 channel 为 `Stream<Item=io::Result<Bytes>>`
/// 4. `StreamReader` 把 Stream 转 AsyncRead
///
/// 必须用 channel 是因为 h3 `RequestStream` 的 `send_data`/`recv_data` 都需 `&mut self`，
/// 不能拆分到两个 task（spawn 单向接收任务 + 主任务发送是安全的）。
fn spawn_h3_recv_reader<S, B>(
    this: std::sync::Arc<H3Conn>,
    mut stream: h3::client::RequestStream<S, B>,
) -> DownloadBody
where
    h3::client::RequestStream<S, B>: Send,
    S: h3::quic::RecvStream + 'static,
    B: Buf + 'static,
{
    let (tx, rx) = mpsc::channel::<std::io::Result<Bytes>>(8);
    #[allow(
        clippy::disallowed_methods,
        reason = "②豁免（bd kwevg · §3.5.6）：数据面逐包泵（坑约束⑫零改动红线）——H3 下行接收任务（send_data/recv_data 均需 &mut self 故必须单 task）；随连接断开自终，停机不拆在途泵，不迁托管口"
    )]
    tokio::spawn(async move {
        loop {
            match stream.recv_data().await {
                Ok(Some(mut buf)) => {
                    let len = buf.remaining();
                    let bytes = buf.copy_to_bytes(len);
                    if tx.send(Ok(bytes)).await.is_err() {
                        return; // 接收端 drop，结束
                    }
                },
                Ok(None) => return,
                Err(e) => {
                    // 连接致命错误 ⇒ 池条目须剪枝（GH #41）；流级错误不标。
                    if this.is_connection_fatal(&e) {
                        this.mark_closed();
                    }
                    let _ = tx.send(Err(std::io::Error::other(e.to_string()))).await;
                    return;
                },
            }
        }
    });
    download_body(ReceiverStream::new(rx))
}

/// stream-down GET 的 lazy 读端（对齐 Go `WaitReadCloser` 语义）。
///
/// dial 调用方不被响应头阻塞：spawn 的后台任务先收响应头——200 则进入
/// `recv_data` 数据循环；非 200 仅记日志并结束（读端 EOF，对齐 Go
/// `"unexpected status"` 分支）；错误则 `mark_closed` + EOF。数据经 channel
/// 转发，转换方式与 [`spawn_h3_recv_reader`] 相同。
///
/// `close` 信号到达（[`crate::connection::SplitConn`] drop）即退出——drop
/// `RequestStream` 触发 quinn 停止接收。整条 QUIC 连接**不**在代理连接结束时关闭
/// （xmux 池化，见 [`H3ClientLike`] 注释）：由 quinn idle timeout / 池淘汰 /
/// [`H3Conn`] drop 回收。
fn spawn_h3_lazy_reader<S, B>(
    this: std::sync::Arc<H3Conn>,
    mut stream: h3::client::RequestStream<S, B>,
    close: Option<CloseSignal>,
) -> DownloadBody
where
    h3::client::RequestStream<S, B>: Send,
    S: h3::quic::RecvStream + Send + 'static,
    B: Buf + Send + 'static,
{
    let (tx, rx) = mpsc::channel::<std::io::Result<Bytes>>(8);
    let mut close_fut: Pin<Box<dyn Future<Output = ()> + Send>> = match close {
        Some(rx) => Box::pin(async move {
            let _ = rx.await;
        }),
        None => Box::pin(std::future::pending()),
    };
    #[allow(
        clippy::disallowed_methods,
        reason = "②豁免（bd kwevg · §3.5.6）：数据面逐包泵（坑约束⑫零改动红线）——H3 懒读任务（收响应头 + 数据循环）；随数据流 EOF/连接断开自终，停机不拆在途泵，不迁托管口"
    )]
    tokio::spawn(async move {
        tokio::select! {
            _ = &mut close_fut => (),
            resp = stream.recv_response() => {
                match resp {
                    Ok(resp) if resp.status() == StatusCode::OK => {}
                    Ok(resp) => {
                        crate::hot_log!(DEBUG, "status={} unexpected GET status", resp.status());
                        return;
                    }
                    Err(e) => {
                        // 连接致命错误 ⇒ 池条目须剪枝（GH #41）；流级错误不标。
                        if this.is_connection_fatal(&e) {
                            this.mark_closed();
                        }
                        // GET 失败 = 下载腿死，一次性留痕（任务随即 return；u0pe2）。
                        crate::hot_log!(tracing::Level::WARN, "error={e} GET recv_response failed");
                        return;
                    }
                }
                loop {
                    tokio::select! {
                        _ = &mut close_fut => return,
                        data = stream.recv_data() => {
                            match data {
                                Ok(Some(mut buf)) => {
                                    let len = buf.remaining();
                                    let bytes = buf.copy_to_bytes(len);
                                    if tx.send(Ok(bytes)).await.is_err() {
                                        return; // 接收端 drop，结束
                                    }
                                }
                                Ok(None) => return,
                                Err(e) => {
                                    // 连接致命错误 ⇒ 池条目须剪枝（GH #41）。
                                    if this.is_connection_fatal(&e) {
                                        this.mark_closed();
                                    }
                                    let _ = tx
                                        .send(Err(std::io::Error::other(
                                            e.to_string(),
                                        )))
                                        .await;
                                    return;
                                }
                            }
                        }
                    }
                }
            }
        }
    });
    download_body(ReceiverStream::new(rx))
}

#[cfg(test)]
mod tests {
    // H3 端到端测试在 tests/mock_h3_server.rs 集成测试覆盖（mock h3::server）。
    // 单元测试需要真实网络 + QUIC + TLS，留集成测试。

    use std::time::Duration;

    use xray_transport_quic::congestion_swappable::HysteriaCCSlot;

    use super::{
        apply_splithttp_cc, build_h3_transport_config, h3_keep_alive_period, h3_max_idle_timeout,
    };
    use crate::config::{Config, XmuxConfig};

    /// 从 finalmask.quicParams JSON 形态解析 QuicParamsConfig（走生产同款解析）。
    fn qp_from_json(
        congestion: &str,
        extra: &str,
    ) -> xray_transport::memory_settings::QuicParamsConfig {
        let body = format!(r#"{{"congestion":"{congestion}"{extra}}}"#);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        xray_transport::memory_settings::parse_quic_params_config(Some(&v))
            .unwrap()
            .expect("quicParams present")
    }

    /// Go dialer.go:161-164：quicParams 缺省 → 兜底 standard profile + 空 congestion → BBR。
    ///
    /// bd hfb94：BBR 装的是 **quinn 内建 BBR**（走槽位 fallback 通道以拿全保真事件），
    /// 故探针用 `is_bbr()` 而非 `has_active()`（后者只表示 hysteria active 算法）。
    #[test]
    fn splithttp_cc_none_defaults_to_bbr() {
        let slot = HysteriaCCSlot::new();
        apply_splithttp_cc(&slot, None).unwrap();
        assert!(slot.is_bbr(), "quicParams None must install BBR (PR #5711)");
    }

    /// Go dialer.go:240 `case "", "bbr"`：两臂都装 BBR。
    #[test]
    fn splithttp_cc_empty_and_bbr_install_bbr() {
        for congestion in ["", "bbr", "BBR"] {
            let slot = HysteriaCCSlot::new();
            let qp = qp_from_json(congestion, r#","bbrProfile":"aggressive""#);
            apply_splithttp_cc(&slot, Some(&qp)).unwrap();
            assert!(slot.is_bbr(), "congestion={congestion:?} must install BBR");
            assert!(!slot.has_active(), "BBR 不走 hysteria active 通道（bd hfb94）");
        }
    }

    /// Go dialer.go:239 `case "reno"` 空 case 体：不装任何算法（保持 quinn 默认 CUBIC）。
    #[test]
    fn splithttp_cc_reno_is_noop() {
        let slot = HysteriaCCSlot::new();
        let qp = qp_from_json("reno", "");
        apply_splithttp_cc(&slot, Some(&qp)).unwrap();
        assert!(!slot.has_active());
        assert_eq!(slot.current_window(), 1452, "placeholder window must remain");
    }

    /// Go dialer.go:242-243 `case "force-brutal"`：Brutal(brutalUp, compensation 开关)。
    /// 窗口语义（无 RTT 样本 = 10240 下限）由 quinn_bridge 同款断言钉死。
    #[test]
    fn splithttp_cc_force_brutal_installs_brutal() {
        let slot = HysteriaCCSlot::new();
        let qp = qp_from_json(
            "force-brutal",
            r#","brutalUp":"1 mbps","brutalDisableLossCompensation":true"#,
        );
        apply_splithttp_cc(&slot, Some(&qp)).unwrap();
        assert!(slot.has_active());
        assert_eq!(slot.current_window(), 10_240, "Brutal floor without RTT samples");
    }

    /// Go conf :248-251：force-brutal 且 up==0 → `"force-brutal requires up"` 硬错。
    #[test]
    fn splithttp_cc_force_brutal_requires_up() {
        let slot = HysteriaCCSlot::new();
        let qp = qp_from_json("force-brutal", "");
        let err = apply_splithttp_cc(&slot, Some(&qp)).unwrap_err();
        assert!(err.to_string().contains("force-brutal requires up"), "{err}");
        assert!(!slot.has_active());
    }

    /// Go dialer.go:244-245 `default: panic`——conf 白名单收 `"brutal"` 但 splithttp
    /// dialer switch 无此臂；未知值同样 panic。Rust 安全化为 Err。
    #[test]
    fn splithttp_cc_brutal_and_unknown_rejected() {
        for congestion in ["brutal", "vegas"] {
            let slot = HysteriaCCSlot::new();
            let qp = qp_from_json(congestion, r#","brutalUp":"1 mbps""#);
            let err = apply_splithttp_cc(&slot, Some(&qp)).unwrap_err();
            assert!(
                err.to_string().contains("unknown congestion control"),
                "congestion={congestion:?}: {err}"
            );
            assert!(!slot.has_active());
        }
    }

    /// Go conf :225-226：未知 bbrProfile → `"unknown bbr profile"` 硬错。
    #[test]
    fn splithttp_cc_bad_bbr_profile_rejected() {
        let slot = HysteriaCCSlot::new();
        let qp = qp_from_json("bbr", r#","bbrProfile":"turbo""#);
        assert!(apply_splithttp_cc(&slot, Some(&qp)).is_err());
        assert!(!slot.has_active());
    }

    /// Go conf :229-243：带宽字符串解析失败硬错（Up/Down 都验，不论 congestion 取值）。
    #[test]
    fn splithttp_cc_bad_bandwidth_rejected() {
        for (congestion, extra) in
            [("bbr", r#","brutalUp":"abc""#), ("bbr", r#","brutalDown":"abc""#)]
        {
            let slot = HysteriaCCSlot::new();
            let qp = qp_from_json(congestion, extra);
            assert!(apply_splithttp_cc(&slot, Some(&qp)).is_err(), "{extra}");
        }
    }

    /// Go conf :238-243：带宽 >0 但 <65536 B/s → 硬错（"1 k" = 1024/8 = 128 B/s）。
    #[test]
    fn splithttp_cc_bandwidth_below_floor_rejected() {
        for key in ["brutalUp", "brutalDown"] {
            let slot = HysteriaCCSlot::new();
            let qp = qp_from_json("force-brutal", &format!(r#","{key}":"1 k""#));
            let err = apply_splithttp_cc(&slot, Some(&qp)).unwrap_err();
            assert!(err.to_string().contains("65536"), "{key}: {err}");
        }
    }

    /// 验证 [`H3Conn::connect_with_quic_params`] 中 QuicParams 字段能成功构造成
    /// quinn `TransportConfig`（不发起网络连接）。
    ///
    /// 对应 Go `dialer.go:162-279` 中 `streamSettings.QuicParams` → quic.Config 路径。
    /// 我们直接构造 `quinn::TransportConfig` + 走 mini pipeline，确保 `VarInt` 转换
    /// 等边界值不出错。
    #[test]
    fn quic_params_into_transport_config_succeeds() {
        // 用 quinn re-export 的 VarInt（quinn::VarInt = proto::VarInt）
        let qp = xray_transport::memory_settings::QuicParamsConfig {
            init_stream_receive_window: 65536,
            max_stream_receive_window: 0,
            init_connection_receive_window: 1_048_576,
            max_connection_receive_window: 0,
            max_idle_timeout: 30,
            keep_alive_period: 10,
            disable_path_mtu_discovery: true,
            max_incoming_streams: 100,
            ..Default::default()
        };
        let mut tc = quinn::TransportConfig::default();
        // setter：stream_receive_window / receive_window / max_idle_timeout / keep_alive_interval
        // 走 quinn::TransportConfig，无 get 用；只验可调用不 panic。
        tc.stream_receive_window(quinn::VarInt::from_u64(qp.init_stream_receive_window).unwrap());
        tc.receive_window(quinn::VarInt::from_u64(qp.init_connection_receive_window).unwrap());
        tc.max_idle_timeout(Some(
            std::time::Duration::from_secs(qp.max_idle_timeout as u64).try_into().unwrap(),
        ));
        tc.keep_alive_interval(Some(std::time::Duration::from_secs(qp.keep_alive_period as u64)));
        // VarInt 边界：2^62 - 1 应通过；2^63 应失败。
        let max_v = quinn::VarInt::from_u64((1u64 << 62) - 1);
        assert!(max_v.is_ok(), "max VarInt must succeed");
        let overflow = quinn::VarInt::from_u64(1u64 << 63);
        assert!(overflow.is_err(), "VarInt overflow must fail");
    }

    /// bd zru2：缺省 idle 300s / keepalive 10s（Go `common/net/net.go:14,17` + H3
    /// dialer `dialer.go:174-183`）。quicParams 存在但两字段 0 时同样走缺省。
    #[test]
    fn h3_idle_and_keepalive_defaults() {
        let cfg = Config::default();
        assert_eq!(h3_max_idle_timeout(None), Some(Duration::from_secs(300)));
        assert_eq!(h3_keep_alive_period(&cfg, None), Some(Duration::from_secs(10)));

        let qp = qp_from_json("bbr", "");
        assert_eq!(h3_max_idle_timeout(Some(&qp)), Some(Duration::from_secs(300)));
        assert_eq!(h3_keep_alive_period(&cfg, Some(&qp)), Some(Duration::from_secs(10)));
    }

    /// Go dialer.go:174-183 覆盖优先级：quicParams 优先；keepalive 次取
    /// `xmux.hKeepAlivePeriod`；负数 = 禁用（quinn `None`）。
    #[test]
    fn h3_idle_and_keepalive_overrides() {
        let xmux30 = Some(XmuxConfig { h_keep_alive_period: 30, ..Default::default() });
        let cfg = Config { xmux: xmux30, ..Default::default() };

        let qp = qp_from_json("bbr", r#","maxIdleTimeout":60,"keepAlivePeriod":20"#);
        assert_eq!(h3_max_idle_timeout(Some(&qp)), Some(Duration::from_secs(60)));
        assert_eq!(
            h3_keep_alive_period(&cfg, Some(&qp)),
            Some(Duration::from_secs(20)),
            "quicParams.keepAlivePeriod 优先于 xmux"
        );

        // quicParams keepAlivePeriod 缺省 → 落 xmux 30s
        let qp_no_ka = qp_from_json("bbr", r#","maxIdleTimeout":60"#);
        assert_eq!(h3_keep_alive_period(&cfg, Some(&qp_no_ka)), Some(Duration::from_secs(30)));

        // 负数 = 禁用
        let qp_neg = qp_from_json("bbr", r#","maxIdleTimeout":-1,"keepAlivePeriod":-1"#);
        assert_eq!(h3_max_idle_timeout(Some(&qp_neg)), None);
        assert_eq!(h3_keep_alive_period(&cfg, Some(&qp_neg)), None);

        let cfg_neg = Config {
            xmux: Some(XmuxConfig { h_keep_alive_period: -1, ..Default::default() }),
            ..Default::default()
        };
        assert_eq!(h3_keep_alive_period(&cfg_neg, None), None, "xmux 负数 = 禁用");
    }

    /// 缺省值必须真的落到 quinn `TransportConfig`（无 getter，用 Debug 输出回读字段）。
    #[test]
    fn h3_transport_config_wires_idle_and_keepalive() {
        let cfg = Config::default();

        let dbg = format!("{:?}", build_h3_transport_config(&cfg, None).unwrap());
        assert!(dbg.contains("max_idle_timeout: Some(300000)"), "{dbg}");
        assert!(dbg.contains("keep_alive_interval: Some(10s)"), "{dbg}");

        let qp = qp_from_json("bbr", r#","maxIdleTimeout":60,"keepAlivePeriod":20"#);
        let dbg = format!("{:?}", build_h3_transport_config(&cfg, Some(&qp)).unwrap());
        assert!(dbg.contains("max_idle_timeout: Some(60000)"), "{dbg}");
        assert!(dbg.contains("keep_alive_interval: Some(20s)"), "{dbg}");
    }

    /// bd x0f0r W2：`maxStreamReceiveWindow` / `maxConnectionReceiveWindow` /
    /// `maxIncomingStreams` 必须真的落进 quinn `TransportConfig`（Go
    /// `dialer.go:165-170` 同面），且 Max 优先于 Initial（quinn 该字段是窗口上限）。
    #[test]
    fn h3_transport_config_wires_max_windows_and_incoming_streams() {
        let cfg = Config::default();
        let qp = qp_from_json(
            "bbr",
            r#","initStreamReceiveWindow":16384,"maxStreamReceiveWindow":4194304,
                "initConnectionReceiveWindow":16384,"maxConnectionReceiveWindow":8388608,
                "maxIncomingStreams":256"#,
        );
        let dbg = format!("{:?}", build_h3_transport_config(&cfg, Some(&qp)).unwrap());
        assert!(dbg.contains("stream_receive_window: 4194304"), "{dbg}");
        assert!(dbg.contains("receive_window: 8388608"), "{dbg}");
        assert!(dbg.contains("max_concurrent_bidi_streams: 256"), "{dbg}");

        // 只给 Initial（无 Max）→ Initial 生效；缺省 → 16/32MB + quinn 缺省流上限。
        let qp_init = qp_from_json("bbr", r#","initStreamReceiveWindow":1048576"#);
        let dbg = format!("{:?}", build_h3_transport_config(&cfg, Some(&qp_init)).unwrap());
        assert!(dbg.contains("stream_receive_window: 1048576"), "{dbg}");
        assert!(dbg.contains("max_concurrent_bidi_streams: 100"), "0 = 不动 quinn 缺省: {dbg}");
    }

    /// bd gfech 回归：h3 池单元（惰性建连）必须转发池层的「建连失败」回调。
    ///
    /// 旧实现 `XmuxConn for LazyH3Conn` 只实现 `is_closed`（hook 走 trait 缺省空实现）
    /// ⇒ 建连失败后预约恒为 1、`is_closed()` 恒 false ⇒ 缺省 `maxConcurrency=1` 下
    /// 该单元永久「占用中」，永不复用，池被僵尸单元占满。
    ///
    /// 建连失败用非法 `quicParams`（窗口超 VarInt 边界）确定性触发：不碰网络、
    /// 不依赖超时。
    #[tokio::test]
    async fn lazy_h3_connect_failure_releases_pool_reservation() {
        use std::sync::Arc;

        use crate::mux::XmuxManager;

        // 池层工厂里是裸 `rustls::ClientConfig::builder()`：依赖进程级 provider，
        // 不自装则 `--exact` 单跑 panic（全量只是碰巧被别的用例先装好）。
        xray_common::ensure_default_crypto_provider();

        let mut qp = qp_from_json("", "");
        qp.init_stream_receive_window = u64::MAX;

        let manager = XmuxManager::new(XmuxConfig::default(), move || {
            let tls = rustls::ClientConfig::builder()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth();
            crate::h3_client::LazyH3Conn::new(
                Arc::new(Config::default()),
                "127.0.0.1:443".parse().expect("literal addr"),
                "example.com".to_string(),
                tls,
                Some(qp.clone()),
                xray_transport::sockopt::SocketOptions::default(),
            )
        });

        let client = manager.get_xmux_client();
        assert_eq!(client.reserved(), 1, "取用即预约（池层记账）");
        assert!(client.conn.get().await.is_err(), "非法 quicParams 必须让建连失败");
        assert_eq!(client.reserved(), 0, "建连失败必须归还预约（否则该单元永不复用）");
    }

    /// bd fgzb：`XRAY_H3_ZERO_RTT` 开关语义——未设/空/其他值 = 开（对齐 Go
    /// DialEarly），显式 `0|false|off|no`（含空白）= 禁。
    #[test]
    fn zero_rtt_flag_semantics() {
        assert!(super::zero_rtt_flag(None), "unset = enabled");
        assert!(super::zero_rtt_flag(Some("")), "empty = enabled");
        assert!(super::zero_rtt_flag(Some("1")), "1 = enabled");
        assert!(super::zero_rtt_flag(Some("true")), "true = enabled");
        for off in ["0", "false", "off", "no", " 0 ", "FALSE"] {
            assert!(!super::zero_rtt_flag(Some(off)), "{off:?} = disabled");
        }
    }
}
