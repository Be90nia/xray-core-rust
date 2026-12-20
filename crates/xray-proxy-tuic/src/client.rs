//! TUIC v5 客户端（切片1：TCP relay + 连接池复用）。
//!
//! API：
//! - [`TuicClient::connect`]：与远端 QUIC server 建立连接并完成认证（复用连接池）
//! - [`TuicClient::dial`]：对目标地址发起 TCP relay（复用已有 QUIC 连接上的 bi-stream）
//! - [`TuicClient::dial_udp`]：分配 UDP 关联，返回 [`TuicUdpAssoc`]（UDP relay 句柄）
//!
//! ## HTTP/3 传输
//!
//! TUIC v5 客户端在 QUIC 握手时同时提供 ALPN `h3` 与 `tuic`，
//! 实现 HTTP/3 伪装（camouflage）——服务端只看到合法 H3 流量，
//! 这是 TUIC 官方推荐的 h3 传输模式。
//! 完整 HTTP/3 帧封装（real-h3 mode）未实现，ALPN 协商已足够。
//!
//! ## 连接池
//!
//! 通过 [`crate::pool::QuinnConnectionPool`] 复用 QUIC 连接，避免每次 dial 新建 endpoint。
//! 连接池 key = (server_addr, server_name, alpn) + **连接身份**（认证身份 + TLS 策略 +
//! 连接级传输策略，GH #24）——已认证的 TUIC 连接只在身份完全相同的调用方之间复用。
//!
//! ## 认证与 endpoint 生命周期（GH #23/#24）
//!
//! - **认证在建链内部完成**：TUIC 认证是连接作用域的一次性握手（服务端把首条 uni stream 当
//!   `Authenticate` 校验一次），故复用已认证连接时**不得**再发
//!   `Authenticate`——每个新建连接（含重连）各自认证一次。
//! - **endpoint 与连接同生共死**：建链方把 [`quinn::Endpoint`] 连同连接交给连接池 （drop ≠
//!   close：句柄 drop 不发 close，池因此必须显式持有 endpoint 才能在 clear/remove
//!   时显式关闭连接与释放 socket）。

use std::{
    net::{SocketAddr, ToSocketAddrs},
    sync::{Arc, LazyLock},
};

use bytes::{BufMut, BytesMut};
use skeleton_infra::fx::{FxScope, Spawned};
use uuid::Uuid;
use xray_frame::LogFacade;

use crate::{
    error::{Result, TuicError},
    pool::{
        ConnectionIdentity, MultiplexedConnection, PoolKey, QuicConnectionOwner,
        QuinnConnectionPool, ReconnectingConnection, TransportIdentity,
    },
    protocol::{
        address::Address,
        command::{TOKEN_LEN, type_code},
    },
    udp::{TuicUdpAssoc, UniRespRouter},
};

/// 客户端诊断门面（nn8os 2b 同型处置：tracing 宏 → LogFacade——本项目工具链上
/// `disallowed_macros` 对 proc-macro 不认任何 allow（fn/stmt/文件顶三形态实测
/// 无效），迁移为唯一关红路径。域 = "tuic"，target `xray_frame::tuic` +
/// mask_secrets。只在心跳停止/拥塞回落告警分支发射（非逐包热路径）。
static CLIENT_LOG: LazyLock<LogFacade> = LazyLock::new(|| LogFacade::new("tuic", vec![]));

/// 拥塞控制算法（官方 tuic-client `congestion_control`）。
///
/// `Bbr`/`Cubic`/`NewReno` 为 quinn 内建实现；`HysteriaBbr`/`HysteriaBrutal`
/// 为 hysteria 翻译版算法（s8ti），经共享
/// [`HysteriaCCSlot`](xray_transport_quic::congestion_swappable::HysteriaCCSlot)
/// 通道预装 TransportConfig，建链即生效。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CongestionControl {
    /// BBR（官方默认，Itsusinn/tuic config.rs `CongestionControl::Bbr`）。
    #[default]
    Bbr,
    /// CUBIC。
    Cubic,
    /// New Reno——quinn 无内置实现，构建时回落 CUBIC。
    NewReno,
    /// hysteria 翻译版 BBR（quic-go 完整状态机：bandwidth sampler + windowed filter）。
    HysteriaBbr,
    /// hysteria Brutal 固定带宽发送器（窗口 = 1×bps×rtt/ack_rate，即 quinn pacing 预算，GH #236）。
    ///
    /// TUIC v5 协议无 Hysteria-CC-RX/TX 协商头，带宽只能本地配置
    /// （[`TuicConnectOptions::brutal_up_bps`]）；未配置（0）时回落 BBR，
    /// 对齐 hysteria `min(up, down)=0` 语义。
    HysteriaBrutal,
}

impl CongestionControl {
    /// 解析配置名（大小写不敏感）。未知值 → `None`（由配置层报错）。
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "bbr" => Some(Self::Bbr),
            "cubic" => Some(Self::Cubic),
            "new_reno" | "newreno" => Some(Self::NewReno),
            "hysteria_bbr" => Some(Self::HysteriaBbr),
            "hysteria_brutal" => Some(Self::HysteriaBrutal),
            _ => None,
        }
    }

    /// 稳定编号（池复用边界用，GH #24）。
    ///
    /// 拥塞控制在建链时装进 `TransportConfig`——复用连接等于静默继承先建链者
    /// 的算法，故不同算法必须是不同的复用边界。编号只在本进程内比较。
    #[must_use]
    pub fn tag(self) -> u8 {
        match self {
            Self::Bbr => 0,
            Self::Cubic => 1,
            Self::NewReno => 2,
            Self::HysteriaBbr => 3,
            Self::HysteriaBrutal => 4,
        }
    }
}

/// UDP relay 模式（官方 tuic-client `udp_relay_mode`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UdpRelayMode {
    /// native：QUIC DATAGRAM，保留 UDP 不可靠语义（官方默认）。
    #[default]
    Native,
    /// quic：每包一个 bi-stream（可靠有序）。
    Quic,
}

impl UdpRelayMode {
    /// 解析配置名（大小写不敏感）。未知值 → `None`（由配置层报错）。
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "native" => Some(Self::Native),
            "quic" => Some(Self::Quic),
            _ => None,
        }
    }
}

/// TUIC outbound 连接选项（对应官方 tuic-client relay 配置子集，bd 7p0）。
///
/// 默认值对齐官方：`congestion_control=bbr`、`udp_relay_mode=native`、`heartbeat=3s`。
#[derive(Debug, Clone)]
pub struct TuicConnectOptions {
    /// 拥塞控制算法。
    pub congestion_control: CongestionControl,
    /// 心跳周期（官方默认 3s）。
    pub heartbeat: std::time::Duration,
    /// UDP relay 模式。
    ///
    /// 决定 [`TuicUdpAssoc::send`]/[`TuicUdpAssoc::recv`]（quic uni-stream）与
    /// [`TuicUdpAssoc::send_native`]/[`TuicUdpAssoc::recv_native`]（QUIC DATAGRAM）
    /// 哪个作为 dispatcher UDP 分支的承载方式。
    pub udp_relay_mode: UdpRelayMode,
    /// Brutal 上行带宽（bps）。仅 [`CongestionControl::HysteriaBrutal`] 消费；
    /// 0（默认）= 未配置 → 回落 BBR。
    pub brutal_up_bps: u64,
    /// QUIC 端点 UDP socket 选项（缓冲调谐消费；默认空 = Go quic-go `wrapConn`
    /// 8MB 下限语义，见 [`xray_transport::sockopt::bind_udp_endpoint`]）。
    pub sockopt: xray_transport::sockopt::SocketOptions,
}

impl Default for TuicConnectOptions {
    fn default() -> Self {
        Self {
            congestion_control: CongestionControl::Bbr,
            heartbeat: std::time::Duration::from_secs(3),
            udp_relay_mode: UdpRelayMode::Native,
            brutal_up_bps: 0,
            sockopt: xray_transport::sockopt::SocketOptions::default(),
        }
    }
}

/// TUIC 客户端。包装已认证的 quinn 连接，支持连接池复用。
#[derive(Clone)]
pub struct TuicClient {
    /// 复用的 QUIC 连接（通过连接池管理）。
    multiplexed: MultiplexedConnection,
    /// 连接池引用（close 摘除池条目 / 重连接线源）。
    pool: QuinnConnectionPool,
    /// 连接参数（用于重连/摘除池条目时重建 key）。
    key: PoolKey,
    /// UUID（认证用）。
    #[allow(dead_code)] // Go 对齐配置面字段
    uuid: Uuid,
    /// 密码（认证用）。
    #[allow(dead_code)] // Go 对齐配置面字段
    password: String,
    /// quic 模式 UDP 响应路由（per-connection uni-stream pump）。
    router: UniRespRouter,
    /// native 模式收包信箱（同连接各 assoc 共用；见 `crate::udp::DgramInbox`）。
    dgram_inbox: crate::udp::DgramInbox,
    /// 组件内自持托管 scope（B6，bd t975）：心跳等后台任务经此 spawn——
    /// 生命周期记账 + client 释放兜底 abort；不接 close，闸关不可达。
    fx: Arc<FxScope>,
}

/// TUIC TCP relay 流（双向，分两半）。
///
/// ponytail: quinn 0.11 SendStream/RecvStream 不直接 impl tokio AsyncRead/AsyncWrite
/// （错误类型是 quinn::WriteError/ReadError，不是 io::Error），所以不强行 wrap。
/// 调用方直接用 `send`/`recv` 的 async 方法（write_all / read 等）。
pub struct TuicConn {
    /// 发送流（写入数据到代理）。
    pub send: quinn::SendStream,
    /// 接收流（从代理读取数据）。
    pub recv: quinn::RecvStream,
}

impl TuicConn {
    /// 拆分为 send/recv 两半。
    pub fn into_split(self) -> (quinn::SendStream, quinn::RecvStream) {
        (self.send, self.recv)
    }
}

impl TuicClient {
    /// 与 TUIC server 建立 QUIC 连接并完成认证（复用连接池）。
    ///
    /// 流程：
    /// 1. 连接池查 key，无则新建 endpoint + connect
    /// 2. export_keying_material 生成 token
    /// 3. open_uni → 写入 Authenticate 帧
    ///
    /// `password` 经 TLS keying material exporter 派生 token，不直接传输。
    pub async fn connect(
        server: impl ToSocketAddrs,
        server_name: &str,
        uuid: Uuid,
        password: &str,
        rustls_config: Arc<rustls::ClientConfig>,
        pool: QuinnConnectionPool,
    ) -> Result<Self> {
        Self::connect_with(
            server,
            server_name,
            uuid,
            password,
            rustls_config,
            TuicConnectOptions::default(),
            pool,
        )
        .await
    }

    /// [`connect`](Self::connect) 的完整版：带连接选项（拥塞控制/心跳/UDP relay 模式）。
    ///
    /// 复用边界（GH #24）：pool key 含**连接身份**（UUID + 口令指纹 + TLS 策略身份 +
    /// 拥塞控制/带宽/socket 选项指纹）——不同身份的调用方各建各的连接，绝不共用一条
    /// 已认证连接（服务端只认首条 uni stream 的 `Authenticate`，第二个身份在已认证
    /// 连接上再发 `Authenticate` 属协议误用）。
    pub async fn connect_with(
        server: impl ToSocketAddrs,
        server_name: &str,
        uuid: Uuid,
        password: &str,
        rustls_config: Arc<rustls::ClientConfig>,
        options: TuicConnectOptions,
        pool: QuinnConnectionPool,
    ) -> Result<Self> {
        let server_addr = server
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| std::io::Error::other("to_socket_addrs returned empty"))?;

        // 构造连接池 key（目标 + ALPN + 连接身份）
        let identity = ConnectionIdentity::new(
            uuid,
            password,
            &rustls_config,
            TransportIdentity {
                congestion_tag: options.congestion_control.tag(),
                brutal_up_bps: options.brutal_up_bps,
                sockopt_tag: crate::pool::sockopt_fingerprint(&options.sockopt),
            },
        );
        let key = PoolKey::new(server_addr, server_name, &effective_alpn(&rustls_config), identity);

        // 构造重连包装
        let reconnect = ReconnectingConnection::new(pool.clone(), key.clone());

        // 获取或新建连接（**认证在建链内部完成**——复用已认证连接不得再发 Authenticate）
        let pooled = reconnect
            .get_or_reconnect(|| {
                let rustls_config = rustls_config.clone();
                let server_name = server_name.to_string();
                let options = options.clone();
                let password = password.to_string();
                async move {
                    Self::create_quic_connection(
                        server_addr,
                        &server_name,
                        rustls_config,
                        uuid,
                        &password,
                        options,
                    )
                    .await
                }
            })
            .await?;

        // uni 响应路由**随连接**（每条连接一个）：路由泵 `accept_uni` 是连接级的，
        // 同连接再 spawn 一个泵会把回包分流到两个泵（跨 assoc 错投，GH #24）。
        let router = pooled.router.clone();
        let multiplexed = MultiplexedConnection::new(pooled);

        Ok(Self {
            multiplexed,
            pool,
            key,
            uuid,
            password: password.to_string(),
            router,
            dgram_inbox: crate::udp::DgramInbox::default(),
            fx: Arc::new(FxScope::new()),
        })
    }

    /// 内部：新建 QUIC 连接 + 完成 TUIC 认证（无池复用路径）。
    ///
    /// GH #23：返回 [`QuicConnectionOwner`]——连接 + **endpoint 所有者** + TLS 策略锚。
    /// endpoint 必须随连接一起交出：quinn 的 endpoint 句柄是 driver/socket 的所有者
    /// （句柄 drop ≠ `Endpoint::close`），池据此才能在 clear/remove 时显式关闭连接并
    /// 让 socket 生命周期可控。
    ///
    /// GH #24：认证在建链内部完成——TUIC 认证是**连接作用域**的一次性握手，复用
    /// 已认证连接时不得再发 `Authenticate`（服务端只认首条 uni stream）。
    ///
    /// `options` 只消费建链相关字段（拥塞控制/带宽/socket 选项）；心跳周期与 UDP
    /// relay 模式由客户端层使用。
    async fn create_quic_connection(
        server_addr: SocketAddr,
        server_name: &str,
        rustls_config: Arc<rustls::ClientConfig>,
        uuid: Uuid,
        password: &str,
        options: TuicConnectOptions,
    ) -> Result<QuicConnectionOwner> {
        // TUIC v5 要求 ALPN；仅在未配置时用默认 [h3, tuic]，用户 alpn 不覆盖（bd 7p0）
        let mut effective = (*rustls_config).clone();
        if effective.alpn_protocols.is_empty() {
            effective.alpn_protocols = effective_alpn(&rustls_config);
        }
        let effective = Arc::new(effective);

        let quinn_client_cfg = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(effective).map_err(|e| {
                TuicError::Io(std::io::Error::other(format!("quinn rustls client convert: {e}")))
            })?,
        ));
        let mut transport = quinn::TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(TUIC_DATAGRAM_RECV_BUFFER));
        // bd wp9o：quinn 缺省 1.25MB 流收窗高 BDP 钉——显式 16MB 流窗 + 32MB 连接窗。
        apply_default_windows(&mut transport);
        apply_congestion_to_transport(
            &mut transport,
            options.congestion_control,
            options.brutal_up_bps,
        );
        let mut quinn_client_cfg = quinn_client_cfg;
        quinn_client_cfg.transport_config(Arc::new(transport));

        // 本地 endpoint bind 族必须匹配目标族：域名解析出 IPv6（如 [::1]/AAAA）
        // 时 v4 socket 无法发送 v6 包，quinn 会静默重传直至挂死
        let local_bind: std::net::SocketAddr = if server_addr.is_ipv6() {
            std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0))
        } else {
            std::net::SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0))
        };
        let std_sock = xray_transport::sockopt::bind_udp_endpoint(local_bind, &options.sockopt)
            .map_err(|e| TuicError::Io(std::io::Error::other(format!("endpoint bind: {e}"))))?;
        let mut endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            std_sock,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(|e| TuicError::Io(std::io::Error::other(format!("endpoint bind: {e}"))))?;
        endpoint.set_default_client_config(quinn_client_cfg);

        let conn = endpoint
            .connect(server_addr, server_name)
            .map_err(|e| TuicError::Io(std::io::Error::other(format!("quinn connect: {e}"))))?
            .await?;

        // 认证：连接作用域的一次性握手（token = TLS exporter(label=uuid 16 原始字节,
        // context=password)）。官方 EAimTY/tuic v5 语义
        // (tuic-server 1.0.0 tuic/src/model/authenticate.rs) 用 uuid.as_ref() 取 16 原始
        // 字节；之前误用 uuid.to_string() 的 36 字节带连字符字符串，服务端校验
        // AuthFailed → 连接被关 → 整个 TCP relay 无响应。
        authenticate(&conn, uuid, password).await?;

        // per-connection 响应路由由连接池在条目建立时 spawn（**每条连接一个泵**，
        // GH #24）——路由泵 `accept_uni` 是连接级的，多泵会把回包分流。

        Ok(QuicConnectionOwner { endpoint, conn, tls_policy: rustls_config })
    }

    /// 对目标地址发起 TCP relay。
    ///
    /// 通过 bi stream 写入 Connect 命令，之后 stream 即 TCP relay 通道。
    pub async fn dial(&self, target: Address) -> Result<TuicConn> {
        let (mut send, recv) = self.multiplexed.open_bi().await?;
        let cmd = crate::protocol::Command::Connect(target);
        let mut buf = BytesMut::with_capacity(cmd.encoded_len());
        cmd.write_to(&mut buf);
        send.write_all(&buf).await?;
        Ok(TuicConn { send, recv })
    }

    /// 发送心跳（QUIC datagram——TUIC v5 SPEC：Heartbeat 经 datagram 承载，
    /// 不占用 stream；mock server datagram 分支对非 PACKET 帧忽略）。
    pub async fn heartbeat(&self) -> Result<()> {
        let mut buf = BytesMut::with_capacity(2);
        buf.put_u8(crate::protocol::VERSION);
        buf.put_u8(type_code::HEARTBEAT);
        self.send_datagram(buf.freeze())
    }

    /// 启动周期心跳任务（bd eim）：TUIC v5 需要心跳维持 NAT 映射。
    ///
    /// 任务每 `period` 发送一次 Heartbeat（uni stream），连接关闭后自动退出。
    /// 官方 tuic client 默认 3s（`heartbeat` 配置项），此处由调用方传入。
    /// 返回 `Some(Spawned)` 句柄供需要取消时 abort；拒发（scope 关闸 / 无
    /// runtime，bd 4l6c6）已计数+留痕并回 `None`（心跳不启动、不 panic）。
    pub fn start_heartbeat(self: &Arc<Self>, period: std::time::Duration) -> Option<Spawned<()>> {
        let client = Arc::clone(self);
        xray_frame::compat::spawn_tracked_graceful(
            &self.fx,
            &CLIENT_LOG,
            "tuic heartbeat",
            async move {
                loop {
                    tokio::time::sleep(period).await;
                    if let Err(e) = client.heartbeat().await {
                        CLIENT_LOG.debug(format!("tuic heartbeat stopped: {e}"));
                        break;
                    }
                }
            },
        )
    }

    /// 关闭共享池连接并从池中摘除（GH #25 共享关闭语义）。
    ///
    /// TUIC 连接是**共享**的池资源：同 key 的其他 [`TuicClient`] 用的是同一条
    /// QUIC 连接——本调用会一并断开它们，下一次 dial 重新建链。需要「只释放本
    /// 客户端」时不要调用本方法（drop 客户端的租约即可，池条目在空闲 TTL 后
    /// 被淘汰）。
    pub fn close(&self, error_code: quinn::VarInt, reason: &[u8]) {
        self.multiplexed.close(error_code, reason);
        self.pool.remove(&self.key);
    }

    /// 共享底层 quinn 连接（高级用户可用）。
    #[must_use]
    pub fn quinn_conn(&self) -> &quinn::Connection {
        &self.multiplexed.pooled.conn
    }

    /// 分配 UDP 关联（assoc_id），返回 UDP relay 句柄。
    ///
    /// `assoc_id` 由调用方指定（客户端负责任意分配），同一关联内 UDP 包共用
    /// 一个逻辑会话。后续调用 [`TuicUdpAssoc::send`]/[`TuicUdpAssoc::recv`]
    /// （quic uni-stream 模式）或 [`TuicUdpAssoc::send_native`]/
    /// [`TuicUdpAssoc::recv_native`]（native datagram 模式）收发 UDP 包。
    #[must_use]
    pub fn dial_udp(&self, assoc_id: u16) -> TuicUdpAssoc {
        TuicUdpAssoc::new(
            self.multiplexed.pooled.conn.clone(),
            assoc_id,
            self.router.clone(),
            Arc::clone(&self.dgram_inbox),
        )
    }

    /// 本连接上已注册的 assoc 收包信箱数（活跃关联数）。
    ///
    /// 诊断/测试探针（GH #26：关联句柄释放后必须归零）。
    #[doc(hidden)]
    #[must_use]
    pub fn registered_assocs(&self) -> usize {
        self.router.registered()
    }

    /// 发送 QUIC DATAGRAM（native UDP 模式）。
    pub fn send_datagram(&self, data: bytes::Bytes) -> Result<()> {
        self.multiplexed.send_datagram(data)
    }

    /// 接收 QUIC DATAGRAM（native UDP 模式）。
    pub async fn recv_datagram(&self) -> Result<bytes::Bytes> {
        self.multiplexed.recv_datagram().await
    }
}

/// 有效 ALPN（未配置时用 TUIC v5 缺省 `[h3, tuic]`，bd 7p0）。
///
/// 池 key 必须用**有效** ALPN（建链时协商的），否则「未配置 ALPN」与
/// 「显式配置 `[h3, tuic]`」会落进同一个 key 却在链路上协商不同协议集。
fn effective_alpn(rustls_config: &rustls::ClientConfig) -> Vec<Vec<u8>> {
    if rustls_config.alpn_protocols.is_empty() {
        vec![b"h3".to_vec(), b"tuic".to_vec()]
    } else {
        rustls_config.alpn_protocols.clone()
    }
}

/// 建链后的**一次性** TUIC 认证（GH #24）。
///
/// token = TLS exporter(label = uuid 16 原始字节, context = password)，经首条
/// uni stream 的 `Authenticate` 命令帧发送。
///
/// **只在建链时调用一次**：TUIC 认证是连接作用域的——服务端把首条 uni stream
/// 当 `Authenticate` 校验一次，随后进入已认证命令循环；复用已认证连接时再发
/// `Authenticate` 是协议误用（服务端不会二次认证，第二个逻辑客户端因此拿不到
/// 自己的认证态）。
async fn authenticate(conn: &quinn::Connection, uuid: Uuid, password: &str) -> Result<()> {
    let mut token = [0u8; TOKEN_LEN];
    conn.export_keying_material(&mut token, uuid.as_bytes(), password.as_bytes())
        .map_err(|_| TuicError::KeyingMaterialExport)?;
    let mut uni = conn.open_uni().await?;
    let cmd = crate::protocol::Command::Authenticate { uuid_bytes: *uuid.as_bytes(), token };
    let mut buf = BytesMut::with_capacity(cmd.encoded_len());
    cmd.write_to(&mut buf);
    uni.write_all(&buf).await?;
    let _ = uni.finish();
    Ok(())
}

/// QUIC DATAGRAM 接收缓冲大小（client / server 同值）。
///
/// native（DATAGRAM）UDP 模式按 spec 把大 UDP 载荷切成 ~1200B 的 datagram 片，
/// 到达端必须能一次收下整组片才能重组——旧值 8KB 装不下一个 64KB UDP 载荷的
/// 分片组（≈55 片 × 1200B ≈ 64KB），突发到达即被 quinn **静默丢 datagram**
/// → 对端重组永不完成 → 大包超时（bd j7de2 F4）。
/// 取 256KB = 最大 UDP 载荷（65507B）的 4 倍，留突发裕量。
pub const TUIC_DATAGRAM_RECV_BUFFER: usize = 256 * 1024;

/// 把 CC 配置预装进 TransportConfig（s8ti）。
///
/// - `Bbr`/`Cubic`/`NewReno`：quinn 内建工厂直装（与 s8ti 前行为逐字节一致： bbr → BBR、cubic →
///   CUBIC、new_reno 显式降级 CUBIC 不静默——票 ieik）， 返回 `None`；
/// - `HysteriaBbr`/`HysteriaBrutal`：装可热切换共享槽
///   [`HysteriaCCSlot`](xray_transport_quic::congestion_swappable::HysteriaCCSlot) 并预载算法——TUIC
///   协议无 Hysteria-CC-RX/TX 协商头，无 auth 后热切换事件， 建链前预载即最终算法；返回
///   `Some(slot)` 供测试/遥测探针。
///
/// Brutal 带宽 `brutal_up_bps` 未配置（0）时回落 BBR，对齐 hysteria
/// `min(up, down)=0` 时选 BBR 的协商语义。Brutal 窗口 = 1×bps×rtt/ack_rate（quinn pacing 预算）：
/// 回环/亚毫秒 RTT 下带宽必须 MB/s 级，否则窗口被钳到 1 MTU（见
/// congestion_swappable::quinn_bridge 契约测试）。
/// 服务端对称复用（inbound `build_server_config`），见 crate::inbound。
pub(crate) fn apply_congestion_to_transport(
    transport: &mut quinn::TransportConfig,
    congestion_control: CongestionControl,
    brutal_up_bps: u64,
) -> Option<Arc<xray_transport_quic::congestion_swappable::HysteriaCCSlot>> {
    use xray_transport_quic::congestion_swappable as cc;

    match congestion_control {
        // —— 既有三臂：quinn 内建，零行为变化 ——
        CongestionControl::Bbr => {
            transport.congestion_controller_factory(Arc::new(
                quinn_proto::congestion::BbrConfig::default(),
            ));
            None
        },
        CongestionControl::Cubic => {
            transport.congestion_controller_factory(Arc::new(
                quinn_proto::congestion::CubicConfig::default(),
            ));
            None
        },
        CongestionControl::NewReno => {
            CLIENT_LOG.warn("tuic: quinn has no NewReno, falling back to CUBIC");
            transport.congestion_controller_factory(Arc::new(
                quinn_proto::congestion::CubicConfig::default(),
            ));
            None
        },
        // —— s8ti：hysteria 翻译版算法经共享槽预装 ——
        CongestionControl::HysteriaBbr => {
            let slot = cc::install_swappable_cc(transport);
            cc::apply_bbr(&slot, cc::bbr::Profile::Standard);
            Some(slot)
        },
        CongestionControl::HysteriaBrutal => {
            let slot = cc::install_swappable_cc(transport);
            if brutal_up_bps == 0 {
                CLIENT_LOG.warn("tuic: hysteria_brutal without brutal_up_bps, falling back to BBR");
                cc::apply_bbr(&slot, cc::bbr::Profile::Standard);
            } else {
                cc::apply_brutal(&slot, brutal_up_bps, false);
            }
            Some(slot)
        },
    }
}

/// 缺省流接收窗（bd wp9o：quinn 缺省流收窗 1.25MB STREAM_RWND 高 BDP 钉——
/// wz2b W4 窗钉族、QUIC 族最后缺口；与 quic-h3 缺省同值，见
/// xray-transport-quic config.rs::build_transport_config）。
const DEFAULT_STREAM_RECEIVE_WINDOW: u64 = 16 * 1024 * 1024;
/// 缺省连接接收窗（与 quic-h3 同值）。
const DEFAULT_CONNECTION_RECEIVE_WINDOW: u64 = 32 * 1024 * 1024;

/// 显式设置 quinn 流控窗（bd wp9o）。TUIC 协议不承载 quicSettings 显式窗字段，
/// inbound/outbound 统一走 16MB 流窗 + 32MB 连接窗（quic-h3 缺省对齐）。
pub(crate) fn apply_default_windows(transport: &mut quinn::TransportConfig) {
    if let Ok(v) = quinn::VarInt::try_from(DEFAULT_STREAM_RECEIVE_WINDOW) {
        transport.stream_receive_window(v);
    }
    if let Ok(v) = quinn::VarInt::try_from(DEFAULT_CONNECTION_RECEIVE_WINDOW) {
        transport.receive_window(v);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// 官方 tuic-client 默认值：congestion_control=bbr、udp_relay_mode=native、heartbeat=3s。
    /// 依据 Itsusinn/tuic（官方实现后继）crates/tuic-client/src/config.rs Relay 默认。
    #[test]
    fn connect_options_defaults_match_official() {
        let o = TuicConnectOptions::default();
        assert_eq!(o.congestion_control, CongestionControl::Bbr);
        assert_eq!(o.udp_relay_mode, UdpRelayMode::Native);
        assert_eq!(o.heartbeat, Duration::from_secs(3));
    }

    #[test]
    fn congestion_control_from_name() {
        assert_eq!(CongestionControl::from_name("bbr"), Some(CongestionControl::Bbr));
        assert_eq!(CongestionControl::from_name("CUBIC"), Some(CongestionControl::Cubic));
        assert_eq!(CongestionControl::from_name("new_reno"), Some(CongestionControl::NewReno));
        assert_eq!(CongestionControl::from_name("newreno"), Some(CongestionControl::NewReno));
        assert_eq!(CongestionControl::from_name("bbrv3"), None);
    }

    #[test]
    fn udp_relay_mode_from_name() {
        assert_eq!(UdpRelayMode::from_name("native"), Some(UdpRelayMode::Native));
        assert_eq!(UdpRelayMode::from_name("QUIC"), Some(UdpRelayMode::Quic));
        assert_eq!(UdpRelayMode::from_name("udp"), None);
    }

    #[test]
    fn congestion_control_from_name_hysteria_variants() {
        assert_eq!(
            CongestionControl::from_name("hysteria_bbr"),
            Some(CongestionControl::HysteriaBbr)
        );
        assert_eq!(
            CongestionControl::from_name("HYSTERIA_BRUTAL"),
            Some(CongestionControl::HysteriaBrutal)
        );
        // 既有名不受影响；默认仍是官方 Bbr。
        assert_eq!(CongestionControl::default(), CongestionControl::Bbr);
    }

    /// s8ti 契约 1：hysteria CC 配置 → TransportConfig 预装共享槽并预载算法。
    ///
    /// bd hfb94：hysteria_bbr 现在装 **quinn 内建 BBR**（走槽位 fallback 通道），
    /// 故用 `is_bbr()` 探针；brutal 仍是 hysteria active 算法（`has_active()`）。
    #[test]
    fn hysteria_cc_preloads_swappable_slot() {
        let mut t = quinn::TransportConfig::default();
        let slot = apply_congestion_to_transport(&mut t, CongestionControl::HysteriaBbr, 0)
            .expect("hysteria_bbr must install the swappable slot");
        assert!(slot.is_bbr(), "BBR must be preloaded before connect");

        let mut t = quinn::TransportConfig::default();
        let slot =
            apply_congestion_to_transport(&mut t, CongestionControl::HysteriaBrutal, 10_000_000)
                .expect("hysteria_brutal must install the swappable slot");
        assert!(slot.has_active(), "Brutal must be preloaded before connect");
    }

    /// s8ti 契约 1b：Brutal 未配置带宽（0）→ 预载回落为 BBR（quinn 内建），
    /// 对齐 hysteria min(up, down)=0 语义。
    #[test]
    fn hysteria_brutal_without_bandwidth_falls_back_to_bbr() {
        let mut t = quinn::TransportConfig::default();
        let slot = apply_congestion_to_transport(&mut t, CongestionControl::HysteriaBrutal, 0)
            .expect("slot must be installed even when falling back");
        assert!(slot.is_bbr());
    }

    /// s8ti 契约 2：未配置路径不变性——既有三臂走 quinn 内建工厂，
    /// 不装共享槽（返回 None），行为与 s8ti 前逐字节一致。
    #[test]
    fn builtin_cc_paths_do_not_install_swappable_slot() {
        for cc in [CongestionControl::Bbr, CongestionControl::Cubic, CongestionControl::NewReno] {
            let mut t = quinn::TransportConfig::default();
            assert!(
                apply_congestion_to_transport(&mut t, cc, 0).is_none(),
                "{cc:?} must keep the quinn built-in factory"
            );
        }
    }

    /// bd wp9o：inbound/outbound transport 必须显式 16MB 流窗 + 32MB 连接窗
    /// （quic-h3 config.rs 同款缺省；quinn 缺省 1.25MB 流窗高 BDP 钉）。
    /// quinn TransportConfig 无 getter，经手写 Debug 的字段值断言。
    #[test]
    fn default_windows_applied_to_transport() {
        let mut t = quinn::TransportConfig::default();
        apply_default_windows(&mut t);
        let dbg = format!("{t:?}");
        assert!(
            dbg.contains("stream_receive_window: 16777216"),
            "stream window must be 16MB (wz2b W4 family), got: {dbg}"
        );
        assert!(
            dbg.contains("receive_window: 33554432"),
            "connection window must be 32MB, got: {dbg}"
        );
    }
}
