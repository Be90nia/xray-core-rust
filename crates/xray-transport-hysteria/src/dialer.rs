//! Hysteria dialer —— outbound 编排（对应 Go `transport/internet/hysteria/dialer.go`）。
//!
//! # IO 边界（trait + stub）
//!
//! Go `Dial()` 依赖：
//! - `http3.Transport.RoundTrip` —— HTTP/3 auth 握手（POST /auth 带 Hysteria-Auth 头）
//! - `quic.Transport.DialEarly` —— QUIC 早期连接
//! - `internet.DialSystem` —— UDP socket
//! - `UdpmaskManager.WrapPacketConnClient` —— UDP masking（可选）
//! - `tls.Config.GetTLSConfig` —— TLS 配置
//!
//! Rust 端用 trait 抽象以上依赖。本模块仅定义 trait + 编排框架（编排函数
//! 返回 [`HysteriaError::ConnectionClosed`] stub）。等上层（quinn/h3/rustls
//! adapter）接入后，trait 实现注入即可激活。

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use parking_lot::Mutex;
use xray_common::net::{address::Address, port::Port};
use xray_proto::xray::transport::internet::{QuicParams, UdpHop as ProtoUdpHop};

use crate::{
    config::Status,
    conn::{InterStreamConn, QuicConn, QuicStream, UdpSessionManager},
    error::{HysteriaError, Result},
    proto_config::Config,
};

/// 写入 TCPRequest 的地址部分；首包 frame type 由 `InterStreamConn` 自动添加。
fn write_tcp_request_body(addr: &str) -> Vec<u8> {
    crate::conn::write_tcp_request_body(addr)
}
/// Dial 目标（对应 Go `net.Destination`）。
#[derive(Clone, Debug)]
pub struct DialDestination {
    /// UDP 地址（hysteria 强制 UDP）。
    pub udp_addr: SocketAddr,
    /// 原始 host（用于 TLS SNI）。
    pub host: String,
}

/// QUIC 配置（对应 Go `*quic.Config`）。
///
/// ponytail: 不引入 quinn-proto 类型，用本地结构。上层 adapter 转换。
#[derive(Clone, Debug)]
pub struct QuicConfig {
    pub initial_stream_receive_window: u64,
    pub max_stream_receive_window: u64,
    pub initial_connection_receive_window: u64,
    pub max_connection_receive_window: u64,
    pub max_idle_timeout_ms: u64,
    pub keep_alive_period_ms: u64,
    pub disable_path_mtu_discovery: bool,
    pub enable_datagrams: bool,
    pub max_datagram_frame_size: u64,
    pub max_incoming_streams: i64,
    /// 拥塞控制算法（对应 Go `quic.Config.CongestionControl` / QuicParams.congestion）。
    /// "bbr" → BBR；"reno" → 保持默认；""/"brutal"/"force-brutal" → auth 后按
    /// Brutal 协商结果切换（见 congestion::quinn_bridge::apply_negotiated）。
    pub congestion: String,
    /// Brutal 上行带宽（bps，对应 QuicParams.brutal_up）。
    pub brutal_up: u64,
    /// BBR profile（对应 QuicParams.bbr_profile）。
    pub bbr_profile: String,
    /// Brutal 关闭丢泡补偿（Go v2.12.2 QuicParams.brutalDisableLossCompensation）。
    pub brutal_disable_loss_compensation: bool,
    /// 禁用 UDP GSO 批量发包（Go `quicParams.DisableGSO`，hysteria dialer.go:146 /
    /// hub.go:337 `quic.Transport{DisableGSO: ...}`）→ quinn
    /// `TransportConfig::enable_segmentation_offload(false)`（bd rruui G7 真接）。
    pub disable_gso: bool,
}

impl QuicConfig {
    /// 从 `QuicParams` 构造（对应 Go `dialer.go` 中 quicConfig 构造逻辑）。
    pub fn from_params(p: &QuicParams) -> Self {
        Self {
            initial_stream_receive_window: if p.init_stream_receive_window == 0 {
                8_388_608
            } else {
                p.init_stream_receive_window
            },
            max_stream_receive_window: if p.max_stream_receive_window == 0 {
                8_388_608
            } else {
                p.max_stream_receive_window
            },
            initial_connection_receive_window: if p.init_conn_receive_window == 0 {
                8_388_608 * 5 / 2
            } else {
                p.init_conn_receive_window
            },
            max_connection_receive_window: if p.max_conn_receive_window == 0 {
                8_388_608 * 5 / 2
            } else {
                p.max_conn_receive_window
            },
            // QuicParams 秒 → quinn 毫秒（Go dialer.go:90-91 `* time.Second`）
            max_idle_timeout_ms: if p.max_idle_timeout <= 0 {
                30_000
            } else {
                (p.max_idle_timeout as u64) * 1000
            },
            keep_alive_period_ms: p.keep_alive_period.max(0) as u64 * 1000,
            disable_path_mtu_discovery: p.disable_path_mtu_discovery,
            enable_datagrams: true,
            max_datagram_frame_size: crate::config::DATAGRAM_RECEIVE_WINDOW as u64,
            max_incoming_streams: if p.max_incoming_streams == 0 {
                1024
            } else {
                p.max_incoming_streams
            },
            congestion: p.congestion.clone(),
            brutal_up: p.brutal_up,
            bbr_profile: p.bbr_profile.clone(),
            brutal_disable_loss_compensation: p.brutal_disable_loss_compensation,
            disable_gso: p.disable_gso,
        }
    }

    /// 默认（无 quicParams 时使用）。
    pub fn default_for_hysteria() -> Self {
        let p = QuicParams {
            bbr_profile: "standard".into(),
            udp_hop: Some(ProtoUdpHop::default()),
            ..QuicParams::default()
        };
        Self::from_params(&p)
    }
}

/// QUIC conn/stream future（`Pin<Box<dyn Future>>`，ponytail 不引 async_trait）。
type QuicConnFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<Arc<dyn QuicConn>>> + Send>>;
type QuicStreamFuture = std::pin::Pin<
    Box<dyn std::future::Future<Output = std::io::Result<Arc<dyn QuicStream>>> + Send>,
>;

/// QUIC + HTTP/3 transport 抽象（对应 Go `http3.Transport` + `quic.Transport`）。
///
/// 上层（quinn/h3 adapter）实现此 trait。dialer 内部用此 trait 完成：
/// - TLS 握手 + QUIC DialEarly
/// - HTTP/3 POST /auth 握手 + 接收响应
#[allow(dead_code)] // Go http3.Transport 抽象对位，quinn_adapter 实现保留（dial 收口批接线）
pub trait HysteriaTransport: Send + Sync {
    /// 执行 dial + HTTP/3 auth 握手，返回已认证的 QUIC conn。
    fn dial_and_authenticate(
        &self,
        dest: &DialDestination,
        quic_config: &QuicConfig,
        auth_token: &str,
        brutal_down_bps: u64,
    ) -> QuicConnFuture;

    /// 在已认证的 conn 上打开新 stream（对应 Go `conn.OpenStream()`）。
    fn open_stream(&self, conn: &Arc<dyn QuicConn>) -> QuicStreamFuture;
}

/// Dialer 工厂（对应 Go `Dial` 函数）。
///
/// 完整编排：
/// 1. 解析 TLS config（上层注入）
/// 2. 查 client cache（按 dest + stream settings）
/// 3. 未命中 → 新建 client → dial QUIC + HTTP/3 auth
/// 4. 根据 datagram flag 调 tcp（OpenStream）或 udp（UdpSessionManager.create_session）
///
/// 当前 stub：trait 方法返回 NotImplemented。等 transport 注入后激活。
pub trait HysteriaDialerFactory: Send + Sync {
    /// Dial TCP-style 连接（对应 Go `Dial` with datagram=false）。
    fn dial_tcp(
        &self,
        dest: &DialDestination,
        config: &Config,
        quic_params: &QuicParams,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Arc<InterStreamConn>>> + Send>>;

    /// Dial UDP-style session（对应 Go `Dial` with datagram=true）。
    fn dial_udp(
        &self,
        dest: &DialDestination,
        config: &Config,
        quic_params: &QuicParams,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Arc<crate::conn::InterConn>>> + Send>,
    >;
}

/// 单飞拨号状态（给与 leader 同代际的 waiters 共享失败，不各自串行重拨）。
#[derive(Default)]
struct DialState {
    /// 每完成一次拨号尝试（成功/失败）递增；waiter 用「排队时读到的代际」判定
    /// 是否复用 leader 的结果。
    epoch: u64,
    /// 最近一次失败：代际 + kind + 消息。`io::Error` 不可 Clone，waiters 按同一
    /// kind/消息各自重建（保留错误类型与文案）。
    last_failure: Option<(u64, std::io::ErrorKind, String)>,
}

/// 客户端实例（对应 Go `*client`）。
pub struct HysteriaClient {
    dest: DialDestination,
    config: Arc<Config>,
    quic_params: Arc<QuicParams>,
    transport: Arc<dyn HysteriaTransport>,
    conn: Mutex<Option<Arc<dyn QuicConn>>>,
    udp_sm: Mutex<Option<Arc<UdpSessionManager>>>,
    status: Mutex<Status>,
    /// 已退役（服务器地址变更后被移出缓存）：拒绝后续拨号，见 [`Self::retire`]。
    retired: AtomicBool,
    /// 单飞拨号锁（GH #220）：同一时刻只有一个 leader 执行 QUIC+auth 握手，
    /// 其余 caller 排队复用其结果（tokio 锁按请求序放行，leader 被取消时
    /// 锁随 future 释放，waiter 可顶上重拨）。
    dial_lock: tokio::sync::Mutex<()>,
    /// 拨号代际 + 最近失败快照，见 [`DialState`]。
    dial_state: Mutex<DialState>,
}

impl std::fmt::Debug for HysteriaClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HysteriaClient")
            .field("dest", &self.dest)
            .field("status", &self.status.lock().clone())
            .finish_non_exhaustive()
    }
}

impl HysteriaClient {
    /// 构造。
    pub fn new(
        dest: DialDestination,
        config: Arc<Config>,
        quic_params: Arc<QuicParams>,
        transport: Arc<dyn HysteriaTransport>,
    ) -> Self {
        Self {
            dest,
            config,
            quic_params,
            transport,
            conn: Mutex::new(None),
            udp_sm: Mutex::new(None),
            status: Mutex::new(Status::Null),
            retired: AtomicBool::new(false),
            dial_lock: tokio::sync::Mutex::new(()),
            dial_state: Mutex::new(DialState::default()),
        }
    }

    /// 当前状态（对应 Go `client.status()` 的 `<-conn.Context().Done()` 判活）。
    ///
    /// bd uc63p：判活改为 quinn `Connection` 自身状态——`close_reason()` 非 None 表示
    /// 连接已关闭（对端 close / idle 超时 / 传输错误）。原实现直接返回手写 `status` 位
    /// （只在 dial 时置 Active、手动 close 置 Inactive）⇒ 死连接仍报 Active，后续拨号
    /// 一直复用它直到应用层失败，**永不自动重拨**（Go 在 conn context 结束时即重拨）。
    pub fn status(&self) -> Status {
        let g = self.conn.lock();
        let Some(conn) = g.as_ref() else {
            return Status::Null;
        };
        match conn.as_quinn_connection() {
            Some(q) if q.close_reason().is_none() => Status::Active,
            Some(_) => Status::Inactive,
            // 非 quinn 实现（测试替身）无判活来源，退回手写位。
            None => *self.status.lock(),
        }
    }

    /// 关闭（对应 Go `client.close()`）。
    pub fn close(&self) {
        if let Some(conn) = self.conn.lock().take() {
            conn.close_with_error(crate::config::CLOSE_ERR_CODE_OK, "");
        }
        self.udp_sm.lock().take();
        *self.status.lock() = Status::Null;
    }

    /// 退役：关闭连接并拒绝后续拨号（GH #241）。
    ///
    /// 由 [`ClientManager`] 在服务器解析地址变更时调用。在途 stream/UDP 会话随
    /// QUIC 连接关闭而结束（不 drain——QUIC close 是即时的）；持有旧 `Arc` 的
    /// 迟来拨号立即拿到 [`HysteriaError::Retired`]，不再重连旧地址；下一次经
    /// `ClientManager` 的拨号走新地址的新 client。
    pub fn retire(&self) {
        self.retired.store(true, Ordering::Release);
        self.close();
    }

    /// 进行 QUIC + auth 握手（对应 Go `client.dial()`）。
    ///
    /// 单飞（GH #220）：并发 caller 中只有一个 leader 拨号，其余排队后复用其
    /// 结果——等锁期间 leader 接通即走 Active 快路径；leader 失败则同代际
    /// waiter 共享同一错误（不各自串行重拨），新 caller 读到新代际照常重试。
    /// 取消 leader 的 future 会随 guard drop 释放锁，waiter 顶上成为新 leader。
    pub async fn ensure_connected(&self) -> Result<()> {
        if self.retired.load(Ordering::Acquire) {
            return Err(HysteriaError::Retired);
        }
        match self.status() {
            Status::Active => return Ok(()),
            Status::Inactive => self.close(),
            Status::Null => {},
        }
        let seen_epoch = self.dial_state.lock().epoch;
        let _leader = self.dial_lock.lock().await;
        // 排队期间状态可能已变：退役直接拒；leader 已接通则复用。
        if self.retired.load(Ordering::Acquire) {
            return Err(HysteriaError::Retired);
        }
        match self.status() {
            Status::Active => return Ok(()),
            Status::Inactive => self.close(),
            Status::Null => {},
        }
        // 排队期间有 leader 完成过一次尝试且失败：共享同一错误，不重新拨号。
        let shared_failure = self.dial_state.lock().last_failure.clone();
        if let Some((epoch, kind, msg)) = shared_failure {
            if epoch != seen_epoch {
                return Err(HysteriaError::Io(std::io::Error::new(kind, msg)));
            }
        }
        let quic_config = QuicConfig::from_params(&self.quic_params);
        let dialed = self
            .transport
            .dial_and_authenticate(
                &self.dest,
                &quic_config,
                &self.config.auth,
                self.quic_params.brutal_down,
            )
            .await;
        let mut state = self.dial_state.lock();
        state.epoch = state.epoch.saturating_add(1);
        match dialed {
            // 拨号期间被退役（GH #241）：新连接无人持有，立即关掉，不发布。
            Ok(conn) if self.retired.load(Ordering::Acquire) => {
                conn.close_with_error(crate::config::CLOSE_ERR_CODE_OK, "");
                Err(HysteriaError::Retired)
            },
            Ok(conn) => {
                state.last_failure = None;
                *self.conn.lock() = Some(conn);
                *self.status.lock() = Status::Active;
                Ok(())
            },
            Err(e) => {
                state.last_failure = Some((state.epoch, e.kind(), e.to_string()));
                Err(HysteriaError::Io(e))
            },
        }
    }

    /// 建立 TCP stream（对应 Go `client.tcp()`），首包由
    /// `InterStreamConn` 写入 frame type，地址体由本函数唯一生成。
    pub async fn tcp(&self, addr: &Address, port: Port) -> Result<Arc<InterStreamConn>> {
        self.ensure_connected().await?;
        let conn = self.conn.lock().clone().ok_or(HysteriaError::ConnectionClosed)?;
        let stream = self.transport.open_stream(&conn).await.map_err(HysteriaError::Io)?;
        let isc =
            Arc::new(InterStreamConn::new(stream, conn.local_addr(), conn.remote_addr(), true));
        let addr = format!("{}:{}", addr, port.value());
        isc.write(&write_tcp_request_body(&addr)).await.map_err(HysteriaError::Io)?;
        // 服务端 TCPResponse 帧（status + msg + padding）延迟到首个读消费（bd pcvxs）：
        // 对齐 Go client requestDone/responseDone 流水线——TCPRequest 写出后不等
        // 响应即可发应用首包（TTFB 1×RTT）；不消费会让响应帧泄漏进代理字节流，
        // 首个 TLS 握手失败。拒绝错误在首个读 fail-visible（不吞、不降级）。
        isc.defer_tcp_response().await;
        Ok(isc)
    }

    /// 建立 UDP session（对应 Go `client.udp()`）。
    pub async fn udp(&self) -> Result<Arc<crate::conn::InterConn>> {
        self.ensure_connected().await?;
        let conn = self.conn.lock().clone().ok_or(HysteriaError::ConnectionClosed)?;
        let local = conn.local_addr();
        let remote = conn.remote_addr();
        // ponytail: parking_lot guard 不能跨 await 持有（!Send）。
        // GH #227：manager 在 start 完成前已发布（首个 caller 仍可能持锁期间就可见），
        // 故不能靠「首次创建」决定是否 start——每次都以幂等、取消安全的 start() 对齐，
        // 首个 caller 在 start 中被取消后，后续 caller 会重新驱动启动。
        let mgr = {
            let mut g = self.udp_sm.lock();
            if let Some(m) = g.as_ref() {
                Arc::clone(m)
            } else {
                let m = UdpSessionManager::new(
                    std::time::Duration::from_secs(self.config.udp_idle_timeout.max(0) as u64),
                    None,
                );
                *g = Some(Arc::clone(&m));
                m
            }
        };
        mgr.start(Arc::clone(&conn), local, remote).await;
        mgr.create_session(conn, local, remote).await
    }
}

/// client 缓存上限（按解析地址计）。同一 host 只留最新解析地址，上限是跨 host
/// 的兜底，防止调用方用多个 SNI 灌爆缓存（GH #241）。
pub const MAX_CLIENTS: usize = 4;

/// 缓存条目：client + 最近使用序号（上限淘汰用）。
struct CachedClient {
    client: Arc<HysteriaClient>,
    last_used: u64,
}

/// 客户端管理器（对应 Go `clientManager`）。
///
/// 按 dest + config 缓存 HysteriaClient，避免重复 dial。
///
/// ## 淘汰策略（GH #241）
///
/// - **DNS 应答变化**：同一 host 出现新解析地址时，该 host 的旧地址条目立即退役 （关 QUIC 连接 + 清
///   UDP 会话）并移出缓存——轮换不累积 client。
/// - **上限**：条目数达 [`MAX_CLIENTS`] 时淘汰最久未用的条目（同样走退役）。
pub struct ClientManager {
    clients: Mutex<std::collections::HashMap<String, CachedClient>>,
    transport: Arc<dyn HysteriaTransport>,
    /// 单调递增使用序号（LRU 淘汰用；不取墙钟——免 Clock 端口，拨号路径更省）。
    seq: std::sync::atomic::AtomicU64,
}

impl std::fmt::Debug for ClientManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientManager")
            .field("client_count", &self.clients.lock().len())
            .finish_non_exhaustive()
    }
}

impl ClientManager {
    pub fn new(transport: Arc<dyn HysteriaTransport>) -> Self {
        Self {
            clients: Mutex::new(std::collections::HashMap::new()),
            transport,
            seq: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// 下一次使用序号（单调递增，LRU 序）。
    fn tick(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed)
    }

    /// 取或建 client（对应 Go `Dial` 中 clientManager.m 查找逻辑）。
    pub fn get_or_create(
        &self,
        dest: DialDestination,
        config: Arc<Config>,
        quic_params: Arc<QuicParams>,
    ) -> Arc<HysteriaClient> {
        let key = format!("{}|{}", dest.host, dest.udp_addr);
        let mut g = self.clients.lock();
        if let Some(c) = g.get_mut(&key) {
            c.last_used = self.tick();
            return Arc::clone(&c.client);
        }
        let client = Arc::new(HysteriaClient::new(
            dest.clone(),
            config,
            quic_params,
            Arc::clone(&self.transport),
        ));
        // 同一 host 的旧解析地址：退役并移出（新地址已就绪，旧连接不再有未来拨号）
        let host_prefix = format!("{}|", dest.host);
        g.retain(|k, v| {
            let stale = k != &key && k.starts_with(&host_prefix);
            if stale {
                v.client.retire();
            }
            !stale
        });
        // 跨 host 兜底上限：淘汰最久未用条目
        while g.len() >= MAX_CLIENTS {
            let Some(oldest) = g.iter().min_by_key(|(_, v)| v.last_used).map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some(v) = g.remove(&oldest) {
                v.client.retire();
            }
        }
        g.insert(key, CachedClient { client: Arc::clone(&client), last_used: self.tick() });
        client
    }

    /// 当前 client 数。
    #[allow(clippy::len_without_is_empty)] // len 语义为连接计数
    pub fn len(&self) -> usize {
        self.clients.lock().len()
    }
}

/// Dialer Factory 默认 stub（返回 ConnectionClosed 表示未实现）。
#[derive(Debug, Default)]
pub struct StubDialerFactory;

impl HysteriaDialerFactory for StubDialerFactory {
    fn dial_tcp(
        &self,
        _dest: &DialDestination,
        _config: &Config,
        _quic_params: &QuicParams,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Arc<InterStreamConn>>> + Send>>
    {
        Box::pin(async { Err(HysteriaError::ConnectionClosed) })
    }

    fn dial_udp(
        &self,
        _dest: &DialDestination,
        _config: &Config,
        _quic_params: &QuicParams,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Arc<crate::conn::InterConn>>> + Send>,
    > {
        Box::pin(async { Err(HysteriaError::ConnectionClosed) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_config_from_params_defaults() {
        let p = QuicParams::default();
        let cfg = QuicConfig::from_params(&p);
        assert_eq!(cfg.initial_stream_receive_window, 8_388_608);
        assert_eq!(cfg.max_stream_receive_window, 8_388_608);
        assert_eq!(cfg.initial_connection_receive_window, 20_971_520);
        assert_eq!(cfg.max_connection_receive_window, 20_971_520);
        assert_eq!(cfg.max_idle_timeout_ms, 30_000);
        assert!(cfg.enable_datagrams);
        assert_eq!(cfg.max_datagram_frame_size, crate::config::DATAGRAM_RECEIVE_WINDOW as u64);
        assert_eq!(cfg.max_incoming_streams, 1024);
    }

    #[test]
    fn quic_config_from_params_explicit() {
        let p = QuicParams {
            init_stream_receive_window: 100_000,
            max_stream_receive_window: 200_000,
            init_conn_receive_window: 300_000,
            max_conn_receive_window: 400_000,
            max_idle_timeout: 60,
            keep_alive_period: 5,
            disable_path_mtu_discovery: true,
            max_incoming_streams: 256,
            ..QuicParams::default()
        };
        let cfg = QuicConfig::from_params(&p);
        assert_eq!(cfg.initial_stream_receive_window, 100_000);
        assert_eq!(cfg.max_stream_receive_window, 200_000);
        assert_eq!(cfg.initial_connection_receive_window, 300_000);
        assert_eq!(cfg.max_connection_receive_window, 400_000);
        assert_eq!(cfg.max_idle_timeout_ms, 60_000);
        assert_eq!(cfg.keep_alive_period_ms, 5_000);
        assert!(cfg.disable_path_mtu_discovery);
        assert_eq!(cfg.max_incoming_streams, 256);
    }

    #[test]
    fn quic_config_default_for_hysteria() {
        let cfg = QuicConfig::default_for_hysteria();
        assert!(cfg.enable_datagrams);
        assert_eq!(cfg.max_datagram_frame_size, crate::config::DATAGRAM_RECEIVE_WINDOW as u64);
    }

    #[test]
    fn stub_dialer_returns_connection_closed() {
        let factory = StubDialerFactory;
        let dest = DialDestination {
            udp_addr: "127.0.0.1:443".parse().unwrap(),
            host: "example.com".into(),
        };
        let config = Arc::new(crate::proto_config::default_config());
        let qp = Arc::new(QuicParams::default());

        let r =
            tokio::runtime::Runtime::new().unwrap().block_on(factory.dial_tcp(&dest, &config, &qp));
        assert!(matches!(r, Err(HysteriaError::ConnectionClosed)));
    }

    #[test]
    fn client_status_initial_null() {
        // 用 NoopTransport 验证 client 状态机
        struct NoopTransport;
        impl HysteriaTransport for NoopTransport {
            fn dial_and_authenticate(
                &self,
                _dest: &DialDestination,
                _quic_config: &QuicConfig,
                _auth_token: &str,
                _brutal_up_bps: u64,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = std::io::Result<Arc<dyn QuicConn>>> + Send>,
            > {
                Box::pin(async { Err(std::io::Error::other("stub")) })
            }

            fn open_stream(
                &self,
                _conn: &Arc<dyn QuicConn>,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = std::io::Result<Arc<dyn QuicStream>>> + Send>,
            > {
                Box::pin(async { Err(std::io::Error::other("stub")) })
            }
        }
        let dest = DialDestination {
            udp_addr: "127.0.0.1:443".parse().unwrap(),
            host: "example.com".into(),
        };
        let client = HysteriaClient::new(
            dest,
            Arc::new(crate::proto_config::default_config()),
            Arc::new(QuicParams::default()),
            Arc::new(NoopTransport),
        );
        assert_eq!(client.status(), Status::Null);
    }

    #[tokio::test]
    async fn client_manager_dedupes_by_dest() {
        struct NoopTransport;
        impl HysteriaTransport for NoopTransport {
            fn dial_and_authenticate(
                &self,
                _: &DialDestination,
                _: &QuicConfig,
                _: &str,
                _: u64,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = std::io::Result<Arc<dyn QuicConn>>> + Send>,
            > {
                Box::pin(async { Err(std::io::Error::other("")) })
            }

            fn open_stream(
                &self,
                _: &Arc<dyn QuicConn>,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = std::io::Result<Arc<dyn QuicStream>>> + Send>,
            > {
                Box::pin(async { Err(std::io::Error::other("")) })
            }
        }
        let mgr = ClientManager::new(Arc::new(NoopTransport));
        let dest = DialDestination {
            udp_addr: "127.0.0.1:443".parse().unwrap(),
            host: "example.com".into(),
        };
        let cfg = Arc::new(crate::proto_config::default_config());
        let qp = Arc::new(QuicParams::default());
        let c1 = mgr.get_or_create(dest.clone(), Arc::clone(&cfg), Arc::clone(&qp));
        let c2 = mgr.get_or_create(dest, cfg, qp);
        assert!(Arc::ptr_eq(&c1, &c2));
        assert_eq!(mgr.len(), 1);
    }

    /// 无实现 transport（拨号即 IO 错误），供 client 缓存用例。
    struct NoConnectionTransport;
    impl HysteriaTransport for NoConnectionTransport {
        fn dial_and_authenticate(
            &self,
            _: &DialDestination,
            _: &QuicConfig,
            _: &str,
            _: u64,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = std::io::Result<Arc<dyn QuicConn>>> + Send>,
        > {
            Box::pin(async { Err(std::io::Error::other("no connection")) })
        }

        fn open_stream(
            &self,
            _: &Arc<dyn QuicConn>,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = std::io::Result<Arc<dyn QuicStream>>> + Send>,
        > {
            Box::pin(async { Err(std::io::Error::other("no connection")) })
        }
    }

    /// 记录 `close_with_error` 次数与 `receive_datagram` 次数的 QUIC conn 替身。
    struct RecordingConn {
        closes: Arc<std::sync::atomic::AtomicUsize>,
        recvs: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl QuicConn for RecordingConn {
        fn send_datagram(
            &self,
            _: bytes::Bytes,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send>>
        {
            Box::pin(async { Ok(()) })
        }

        fn receive_datagram(
            &self,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = std::io::Result<bytes::Bytes>> + Send>,
        > {
            self.recvs.fetch_add(1, Ordering::SeqCst);
            // 泵保持存活（模拟连接未断），否则泵退出会置 closed 让后续 create_session 失败。
            Box::pin(async { std::future::pending::<std::io::Result<bytes::Bytes>>().await })
        }

        fn close_with_error(&self, _code: u64, _reason: &str) {
            self.closes.fetch_add(1, Ordering::AcqRel);
        }

        fn local_addr(&self) -> SocketAddr {
            "127.0.0.1:1".parse().unwrap()
        }

        fn remote_addr(&self) -> SocketAddr {
            "127.0.0.1:2".parse().unwrap()
        }
    }

    fn dest_for(host: &str, addr: &str) -> DialDestination {
        DialDestination { udp_addr: addr.parse().unwrap(), host: host.into() }
    }

    /// GH #241：同一 host 换解析地址 → 旧 client 退役（关连接 + 清 UDP 会话）并移出缓存。
    #[tokio::test]
    async fn client_manager_evicts_previous_address_for_same_host() {
        let mgr = ClientManager::new(Arc::new(NoConnectionTransport));
        let cfg = Arc::new(crate::proto_config::default_config());
        let qp = Arc::new(QuicParams::default());

        let old = mgr.get_or_create(
            dest_for("hy.example", "127.0.0.1:443"),
            Arc::clone(&cfg),
            Arc::clone(&qp),
        );
        let closes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        *old.conn.lock() = Some(Arc::new(RecordingConn {
            closes: Arc::clone(&closes),
            recvs: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }));
        *old.udp_sm.lock() = Some(UdpSessionManager::new(std::time::Duration::from_secs(60), None));

        let new = mgr.get_or_create(
            dest_for("hy.example", "127.0.0.2:443"),
            Arc::clone(&cfg),
            Arc::clone(&qp),
        );

        assert!(!Arc::ptr_eq(&old, &new), "新地址必须是新 client");
        assert_eq!(mgr.len(), 1, "DNS 轮换不得累积 client");
        assert_eq!(closes.load(Ordering::Acquire), 1, "旧 client 的 QUIC 连接必须被关闭");
        assert!(old.udp_sm.lock().is_none(), "旧 client 的 UDP 会话泵必须被清掉");
        assert!(
            matches!(old.ensure_connected().await, Err(HysteriaError::Retired)),
            "退役 client 不得重连旧地址"
        );
        assert!(Arc::ptr_eq(
            &new,
            &mgr.get_or_create(dest_for("hy.example", "127.0.0.2:443"), cfg, qp)
        ));
    }

    /// 上限兜底：跨 host 灌入超过 `MAX_CLIENTS` 个地址时缓存不增长。
    #[tokio::test]
    async fn client_manager_bounds_entries() {
        let mgr = ClientManager::new(Arc::new(NoConnectionTransport));
        let cfg = Arc::new(crate::proto_config::default_config());
        let qp = Arc::new(QuicParams::default());
        for i in 0..(MAX_CLIENTS + 3) {
            let host = format!("h{i}.example");
            let addr = format!("127.0.0.{}:443", i + 1);
            mgr.get_or_create(dest_for(&host, &addr), Arc::clone(&cfg), Arc::clone(&qp));
        }
        assert_eq!(mgr.len(), MAX_CLIENTS);
    }

    /// 可控 transport：记录 dial 次数；`hang_first` 让首个 dial 永久挂起（leader
    /// 取消用例）；`fail_kind` 让每次 dial 以该 kind 失败。
    struct ScriptedTransport {
        dials: Arc<std::sync::atomic::AtomicUsize>,
        delay: std::time::Duration,
        started: Arc<tokio::sync::Notify>,
        hang_first: bool,
        fail_kind: Option<std::io::ErrorKind>,
    }

    impl ScriptedTransport {
        fn with(
            delay: std::time::Duration,
            hang_first: bool,
            fail_kind: Option<std::io::ErrorKind>,
        ) -> Arc<Self> {
            Arc::new(Self {
                dials: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                delay,
                started: Arc::new(tokio::sync::Notify::new()),
                hang_first,
                fail_kind,
            })
        }

        fn dials(&self) -> usize {
            self.dials.load(Ordering::SeqCst)
        }
    }

    impl HysteriaTransport for ScriptedTransport {
        fn dial_and_authenticate(
            &self,
            _: &DialDestination,
            _: &QuicConfig,
            _: &str,
            _: u64,
        ) -> QuicConnFuture {
            let dials = Arc::clone(&self.dials);
            let started = Arc::clone(&self.started);
            let delay = self.delay;
            let hang_first = self.hang_first;
            let fail_kind = self.fail_kind;
            Box::pin(async move {
                let n = dials.fetch_add(1, Ordering::SeqCst) + 1;
                if hang_first && n == 1 {
                    started.notify_one();
                    std::future::pending::<()>().await;
                }
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                match fail_kind {
                    Some(kind) => Err(std::io::Error::new(kind, "handshake failed")),
                    None => Ok(Arc::new(RecordingConn {
                        closes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                        recvs: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                    }) as Arc<dyn QuicConn>),
                }
            })
        }

        fn open_stream(&self, _: &Arc<dyn QuicConn>) -> QuicStreamFuture {
            Box::pin(async { Err(std::io::Error::other("stub")) })
        }
    }

    fn client_with(transport: Arc<ScriptedTransport>) -> Arc<HysteriaClient> {
        Arc::new(HysteriaClient::new(
            dest_for("hy.example", "127.0.0.1:443"),
            Arc::new(crate::proto_config::default_config()),
            Arc::new(QuicParams::default()),
            transport,
        ))
    }

    /// 并发 N 个 caller 起跑（barrier 保证同时进入 ensure_connected）。
    async fn run_concurrent(client: &Arc<HysteriaClient>, n: usize) -> Vec<Result<()>> {
        let barrier = Arc::new(tokio::sync::Barrier::new(n));
        let mut tasks = Vec::new();
        for _ in 0..n {
            let c = Arc::clone(client);
            let b = Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                b.wait().await;
                c.ensure_connected().await
            }));
        }
        let mut out = Vec::new();
        for t in tasks {
            out.push(t.await.expect("task"));
        }
        out
    }

    /// GH #220：Null client 上并发 caller 只触发一次 QUIC+auth 握手。
    #[tokio::test]
    async fn concurrent_ensure_connected_dials_once() {
        let transport = ScriptedTransport::with(std::time::Duration::from_millis(100), false, None);
        let client = client_with(Arc::clone(&transport));

        let results = run_concurrent(&client, 8).await;

        assert!(results.into_iter().all(|r| r.is_ok()), "并发 caller 应全部接通");
        assert_eq!(transport.dials(), 1, "并发 caller 只允许一次 dial");
        assert_eq!(client.status(), Status::Active);
    }

    /// GH #220：对端关闭后替换拨号同样单飞（恰好一次替换 dial）。
    #[tokio::test]
    async fn replacement_dial_after_close_dials_once() {
        let transport = ScriptedTransport::with(std::time::Duration::from_millis(100), false, None);
        let client = client_with(Arc::clone(&transport));
        client.ensure_connected().await.expect("首次拨号");
        assert_eq!(transport.dials(), 1);

        // 模拟对端关闭：替身无 quinn 句柄，status() 退回手写判活位。
        *client.status.lock() = Status::Inactive;

        let results = run_concurrent(&client, 8).await;

        assert!(results.into_iter().all(|r| r.is_ok()), "替换拨号应全部接通");
        assert_eq!(transport.dials(), 2, "替换拨号只允许一次");
    }

    /// GH #220：leader 失败时同代际 waiters 共享同一错误（不各自串行重拨），
    /// 之后的新 caller 照常重试。
    #[tokio::test]
    async fn dial_failure_shared_by_waiters_and_retryable() {
        let transport = ScriptedTransport::with(
            std::time::Duration::from_millis(100),
            false,
            Some(std::io::ErrorKind::TimedOut),
        );
        let client = client_with(Arc::clone(&transport));

        let results = run_concurrent(&client, 6).await;

        assert_eq!(transport.dials(), 1, "失败也只拨一次（waiters 共享 leader 的结果）");
        for r in results {
            let err = r.expect_err("握手必须失败");
            assert!(
                matches!(&err, HysteriaError::Io(e) if e.kind() == std::io::ErrorKind::TimedOut),
                "waiters 共享 leader 的错误类型: {err}"
            );
            assert!(err.to_string().contains("handshake failed"), "错误文案共享: {err}");
        }
        // 新代际的调用可以重试（失败不被缓存成永久黑名单）。
        assert!(client.ensure_connected().await.is_err());
        assert_eq!(transport.dials(), 2, "失败后的新调用可重试");
    }

    /// GH #220：leader future 被取消后锁随 guard 释放，waiter 顶上重拨，
    /// client 不留在僵死的「正在连」态。
    #[tokio::test]
    async fn cancelled_leader_allows_waiter_retry() {
        let transport = ScriptedTransport::with(std::time::Duration::ZERO, true, None);
        let client = client_with(Arc::clone(&transport));
        let leader = tokio::spawn({
            let c = Arc::clone(&client);
            async move { c.ensure_connected().await }
        });
        transport.started.notified().await; // leader 已进入握手
        leader.abort();
        let _ = leader.await; // guard 随被取消的 future 释放

        tokio::time::timeout(std::time::Duration::from_secs(5), client.ensure_connected())
            .await
            .expect("取消 leader 后 waiter 必须能顶上重试")
            .expect("重试应成功");
        assert_eq!(transport.dials(), 2, "取消后重拨恰一次");
        assert_eq!(client.status(), Status::Active);
    }

    /// GH #227：首次 `udp()` 在 `start()` 中被取消后，后续 caller 不能在已发布但
    /// 未启动的 manager 上永久跳过启动。此处把「已发布、未 start」的 manager 直接
    /// 放进 `udp_sm` 复现取消后的现场，下一次 `udp()` 必须驱动泵启动且只启动一次。
    #[tokio::test]
    async fn udp_starts_published_manager_after_cancelled_startup() {
        let client = client_with(ScriptedTransport::with(std::time::Duration::ZERO, false, None));
        let recvs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        *client.conn.lock() = Some(Arc::new(RecordingConn {
            closes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            recvs: Arc::clone(&recvs),
        }));
        *client.status.lock() = Status::Active;
        // 首次 caller 已把 manager 写进 udp_sm，但 start() 被取消（尚未启动）。
        *client.udp_sm.lock() =
            Some(UdpSessionManager::new(std::time::Duration::from_secs(60), None));

        client.udp().await.expect("udp");
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while recvs.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("已发布的 manager 必须被 start() 真正启动（datagram 泵收到调用）");

        client.udp().await.expect("second udp");
        tokio::task::yield_now().await;
        assert_eq!(recvs.load(Ordering::SeqCst), 1, "重复 udp() 不得重复启动泵（start 幂等）");
    }

    /// bd pcvxs：可编排的 QuicStream 替身——写记录、读从下行队列弹出，空时挂起。
    #[derive(Debug)]
    struct ScriptedQuicStream {
        down: parking_lot::Mutex<std::collections::VecDeque<u8>>,
        up: parking_lot::Mutex<Vec<Vec<u8>>>,
        notify: tokio::sync::Notify,
        local: SocketAddr,
        remote: SocketAddr,
    }

    impl ScriptedQuicStream {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                down: parking_lot::Mutex::new(std::collections::VecDeque::new()),
                up: parking_lot::Mutex::new(Vec::new()),
                notify: tokio::sync::Notify::new(),
                local: "127.0.0.1:1234".parse().unwrap(),
                remote: "127.0.0.1:443".parse().unwrap(),
            })
        }

        fn push_down(&self, bytes: &[u8]) {
            self.down.lock().extend(bytes.iter().copied());
            self.notify.notify_waiters();
        }

        fn writes(&self) -> Vec<Vec<u8>> {
            self.up.lock().clone()
        }
    }

    impl QuicStream for ScriptedQuicStream {
        fn read<'a>(
            &'a self,
            buf: &'a mut [u8],
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<usize>> + Send + 'a>>
        {
            Box::pin(async move {
                loop {
                    {
                        let mut down = self.down.lock();
                        if !down.is_empty() {
                            let n = buf.len().min(down.len());
                            for (slot, b) in buf[..n].iter_mut().zip(down.drain(..n)) {
                                *slot = b;
                            }
                            return Ok(n);
                        }
                    }
                    self.notify.notified().await;
                }
            })
        }

        fn write<'a>(
            &'a self,
            buf: &'a [u8],
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<usize>> + Send + 'a>>
        {
            Box::pin(async move {
                self.up.lock().push(buf.to_vec());
                Ok(buf.len())
            })
        }

        fn poll_write(
            &self,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.up.lock().push(buf.to_vec());
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn cancel_read(&self, _code: u64) {}

        fn close(
            &self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send>>
        {
            Box::pin(async { Ok(()) })
        }

        fn local_addr(&self) -> SocketAddr {
            self.local
        }

        fn remote_addr(&self) -> SocketAddr {
            self.remote
        }
    }

    /// 无数据面行为的 QuicConn 替身（只承载 open_stream）。
    struct IdleQuicConn;

    impl QuicConn for IdleQuicConn {
        fn send_datagram(
            &self,
            _: bytes::Bytes,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send>>
        {
            Box::pin(async { Ok(()) })
        }

        fn receive_datagram(
            &self,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = std::io::Result<bytes::Bytes>> + Send>,
        > {
            Box::pin(std::future::pending())
        }

        fn close_with_error(&self, _: u64, _: &str) {}

        fn local_addr(&self) -> SocketAddr {
            "127.0.0.1:1".parse().unwrap()
        }

        fn remote_addr(&self) -> SocketAddr {
            "127.0.0.1:2".parse().unwrap()
        }
    }

    /// 每次 dial 都给同一脚本流。
    struct StreamTransport(Arc<ScriptedQuicStream>);

    impl HysteriaTransport for StreamTransport {
        fn dial_and_authenticate(
            &self,
            _: &DialDestination,
            _: &QuicConfig,
            _: &str,
            _: u64,
        ) -> QuicConnFuture {
            Box::pin(async { Ok(Arc::new(IdleQuicConn) as Arc<dyn QuicConn>) })
        }

        fn open_stream(&self, _: &Arc<dyn QuicConn>) -> QuicStreamFuture {
            let stream = Arc::clone(&self.0) as Arc<dyn QuicStream>;
            Box::pin(async move { Ok(stream) })
        }
    }

    fn client_with_stream(stream: Arc<ScriptedQuicStream>) -> Arc<HysteriaClient> {
        Arc::new(HysteriaClient::new(
            dest_for("hy.example", "127.0.0.1:443"),
            Arc::new(crate::proto_config::default_config()),
            Arc::new(QuicParams::default()),
            Arc::new(StreamTransport(stream)),
        ))
    }

    /// bd pcvxs：`tcp()` 写完 TCPRequest 即返回，不等 TCPResponse——应用首包在
    /// 响应帧到达前就能发出（Go requestDone/responseDone 流水线），首个读再消费
    /// 响应帧并返回其后的负载。
    #[tokio::test]
    async fn tcp_pipelines_first_write_before_tcp_response() {
        use tokio::io::AsyncReadExt;

        let stream = ScriptedQuicStream::new();
        let client = client_with_stream(Arc::clone(&stream));
        let isc = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.tcp(&Address::new_domain("example.com"), Port::new(80)),
        )
        .await
        .expect("tcp() 不得等待 TCPResponse（阻塞即回归 2×RTT）")
        .expect("tcp()");
        // 首包 = FrameTypeTCPRequest(0x401) + 地址体；此时没有任何 TCPResponse。
        assert_eq!(stream.writes().len(), 1, "TCPRequest 已写出");
        assert_eq!(stream.writes()[0][..2], [0x44, 0x01], "首包带 TCPRequest frame type");

        // 应用首包立即流水线发出（不依赖响应帧）。
        isc.write(b"first-app-bytes").await.expect("first write");
        let writes = stream.writes();
        assert_eq!(writes.len(), 2, "应用首包必须先于 TCPResponse 写出");
        assert_eq!(writes[1], b"first-app-bytes");

        // 响应帧 + 负载到达后，首个读消费响应并返回负载。
        let mut response = vec![0u8, 0, 0];
        response.extend_from_slice(b"reply");
        stream.push_down(&response);

        let mut conn = crate::conn::HysteriaConn::new(Arc::clone(&isc));
        let mut got = [0u8; 5];
        tokio::time::timeout(std::time::Duration::from_secs(2), conn.read_exact(&mut got))
            .await
            .expect("read timeout")
            .expect("read reply");
        assert_eq!(&got, b"reply", "TCPResponse 帧被消费，负载原样返回");
    }

    /// bd pcvxs：服务端拒绝（status!=0）仍必须在首个读 fail-visible，且后续读
    /// 保持同一错误（不跳过响应校验直接读负载）。
    #[tokio::test]
    async fn tcp_response_rejection_surfaces_on_read_and_stays_failed() {
        use tokio::io::AsyncReadExt;

        let stream = ScriptedQuicStream::new();
        // 拒绝帧：status=1 + msg "blocked" + pad_len=0；随后跟一段负载字节，证明
        // 失败后不会把它当正常数据吐出。
        let mut response = vec![1u8, 7];
        response.extend_from_slice(b"blocked");
        response.push(0);
        response.extend_from_slice(b"LEAKED");
        stream.push_down(&response);

        let client = client_with_stream(Arc::clone(&stream));
        // tcp() 本身已返回（写请求不阻塞）；旧实现此处已 Err，新实现延迟到读。
        let isc = client
            .tcp(&Address::new_domain("example.com"), Port::new(80))
            .await
            .expect("tcp() returns without awaiting response");
        let mut conn = crate::conn::HysteriaConn::new(isc);
        let mut buf = [0u8; 16];
        let err = conn.read(&mut buf).await.expect_err("rejection must surface on read");
        assert!(err.to_string().contains("blocked"), "错误须带服务端 msg: {err}");
        let err2 = conn.read(&mut buf).await.expect_err("failure must stay fail-closed");
        assert!(err2.to_string().contains("blocked"), "后续读保持同一错误: {err2}");
        // 不得越过响应帧读到后面的负载。
        assert!(buf.iter().all(|&b| b == 0), "拒绝后不得泄漏负载字节");
    }
}
