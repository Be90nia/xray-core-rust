//! SOCKS 服务端切片2——SOCKS5 handshake 端到端验证。
//!
//! 实现 [`SocksServer`]（[`InboundListener`] trait）+ [`socks5_server_handshake`]
//! 函数。切片2 聚焦 handshake 流程（version/auth negotiation + 请求帧解析），
//! 不实现 dispatch to outbound（留切片3，依赖 dispatcher + outbound manager）。
//!
//! 对应 Go `proxy/socks/server.go` 的 `Server.handshake5` + `Server.Process`（连接处理部分）。

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};

use async_trait::async_trait;
use skeleton_infra::fx::Spawned;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::Mutex,
};
use xray_features::inbound::{InboundError, InboundListener};
use xray_frame::{LogFacade, scope::ComponentScope};

use crate::{
    config::{AuthType, ServerConfig},
    error::{Result, SocksError},
    protocol::{
        ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, AUTH_NO_MATCHING_METHOD, AUTH_NOT_REQUIRED,
        AUTH_PASSWORD, CMD_TCP_CONNECT, CMD_TOR_RESOLVE, CMD_TOR_RESOLVE_PTR, CMD_UDP_ASSOCIATE,
        Host, SOCKS4_REQUEST_GRANTED, SOCKS4_REQUEST_REJECTED, SOCKS4_VERSION, SOCKS5_VERSION,
        STATUS_CMD_NOT_SUPPORT, STATUS_SUCCESS, SocksAddr, parse_address_port,
    },
};

/// SOCKS5 请求结果。区分 TCP CONNECT 和 UDP ASSOCIATE。
pub enum SocksRequest {
    /// TCP CONNECT 请求。包含目标地址。
    TcpConnect(SocksAddr),
    /// UDP ASSOCIATE 请求。
    ///
    /// `relay` = 回复给客户端的 BND 地址；`request` = 客户端请求帧里的目标地址
    /// （Go `protocol.go:211-219` 两分支的判据：域名/未指定 IP 走首包锁定，
    /// 否则钉死请求 IP:port）；`socket` = 绑定的 UDP relay。
    UdpAssociate { relay: SocksAddr, request: SocksAddr, socket: tokio::net::UdpSocket },
}

impl std::fmt::Debug for SocksRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SocksRequest::TcpConnect(addr) => f.debug_tuple("TcpConnect").field(addr).finish(),
            SocksRequest::UdpAssociate { relay, request, .. } => f
                .debug_struct("UdpAssociate")
                .field("relay", relay)
                .field("request", request)
                .field("socket", &"<UdpSocket>")
                .finish(),
        }
    }
}

/// SOCKS 服务端。切片2：listen + accept + handshake + 日志。
///
/// `listener` 在 `start()` 后填充，`close()` 后清空。
pub struct SocksServer {
    tag: String,
    config: ServerConfig,
    /// 监听器 + accept loop 任务句柄。close 时 abort 任务取消阻塞中的 accept().
    /// 任务经 ComponentScope 托管（component 域，bd 34nb2）；scope 随 handler
    /// drop 兜底 abort 在途任务。
    slot: Mutex<Option<(Arc<TcpListener>, Spawned<()>)>>,
    /// 组件自有账本（component 域三轴上限）。
    fx: ComponentScope,
    /// 域规范日志门面（nn8os 2b 打回处置：self.fx 的 B6 自持面同构——构造签名
    /// 零变化 = 零触碰 arm_builders 他人面；target 钉死 `xray_frame::socks` +
    /// mask_secrets 过 L3）。
    log: LogFacade,
}

impl SocksServer {
    /// 构造 SOCKS 服务端。`addr` 是监听地址（如 `"127.0.0.1:1080"`）。
    pub fn new(tag: impl Into<String>, config: ServerConfig) -> Self {
        Self {
            tag: tag.into(),
            config,
            slot: Mutex::new(None),
            fx: ComponentScope::new("socks"),
            log: LogFacade::new("socks", vec![]),
        }
    }

    /// 获取监听端口（start 后有效，否则返回 0）。
    pub async fn bound_port(&self) -> u16 {
        self.slot
            .lock()
            .await
            .as_ref()
            .and_then(|(l, _)| l.local_addr().ok())
            .map(|a| a.port())
            .unwrap_or(0)
    }
}

#[async_trait]
impl InboundListener for SocksServer {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn start(&self) -> std::result::Result<(), InboundError> {
        // ponytail: 切片2 直接用 tokio TcpListener; 切片3 切换到 listen_system
        let addr: SocketAddr = "127.0.0.1:0"
            .parse()
            .map_err(|e| InboundError::ListenError(format!("invalid addr: {e}")))?;
        let listener = Arc::new(
            TcpListener::bind(addr)
                .await
                .map_err(|e| InboundError::ListenError(format!("bind failed: {e}")))?,
        );
        let bound = listener
            .local_addr()
            .map_err(|e| InboundError::ListenError(format!("local_addr: {e}")))?;
        self.log.info(format!("SOCKS server started tag={} addr={bound}", self.tag));

        // spawn accept loop — 持有 Arc<TcpListener> clone，无需访问 Mutex
        let tag = self.tag.clone();
        let config = self.config.clone();
        let listener_clone = Arc::clone(&listener);
        // 任务内日志只持克隆门面（spawn 的 future 不得借用 self）；循环体内
        // 逐连接再克隆——外层 move 捕获的绑定会被首轮内层 spawn 消耗（E0382）。
        let log = self.log.clone();
        // 弱引用句柄：任务体内再 spawn 只用 ScopeRef（不持 owner 强引用，破环）。
        let conns = self.fx.downgrade();
        let Ok(handle) = self.fx.spawn(async move {
            loop {
                match listener_clone.accept().await {
                    Ok((mut stream, peer)) => {
                        let tag = tag.clone();
                        let config = config.clone();
                        let log_conn = log.clone();
                        // 每连接任务归 component 域（ScopeRef 弱句柄）。
                        if conns
                            .spawn(async move {
                                match socks_handshake(&mut stream, &config, Some(bound)).await {
                                    Ok(addr) => {
                                        log_conn.info(format!(
                                            "SOCKS5 handshake succeeded tag={tag} peer={peer} dest={addr:?}"
                                        ));
                                        // 切片3: dispatch to outbound handler
                                    },
                                    Err(e) => {
                                        log_conn.warn(format!(
                                            "handshake failed tag={tag} peer={peer} error={e}"
                                        ));
                                    },
                                }
                            })
                            .is_err()
                        {
                            continue;
                        }
                    },
                    Err(e) => {
                        log.warn(format!("accept failed tag={tag} error={e}"));
                        break;
                    },
                }
            }
        }) else {
            return Err(InboundError::ListenError("socks accept loop spawn rejected".to_string()));
        };

        *self.slot.lock().await = Some((listener, handle));
        Ok(())
    }

    async fn close(&self) -> std::result::Result<(), InboundError> {
        if let Some((_listener, handle)) = self.slot.lock().await.take() {
            // abort 取消阻塞中的 accept()，task 内 Arc<TcpListener> 随 task 结束 drop
            handle.abort();
            // _listener（我们的 Arc clone）在此 drop
            self.log.info(format!("SOCKS server closed tag={}", self.tag));
        }
        Ok(())
    }

    fn port(&self) -> u16 {
        // 同步方法无法读 async Mutex; 返回 0 让调用方用 bound_port().await
        0
    }
}

/// SOCKS5 服务端握手（读 VER+NMETHODS 起始）。保留为独立可用入口，
/// `兼容既有调用方与单测；内部委托 `socks5_handshake_from_methods`。`
///
/// 本入口无本端地址上下文 → CONNECT 成功回复的 BND 回 `0.0.0.0:0` 占位；
/// 生产路径用 [`socks_handshake`] 并传入本端网关地址（Go `inbound.Gateway`）。
pub async fn socks5_server_handshake<RW>(
    stream: &mut RW,
    config: &ServerConfig,
) -> Result<SocksRequest>
where
    RW: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    if header[0] != SOCKS5_VERSION {
        return Err(SocksError::HandshakeFailed(format!(
            "unsupported SOCKS version: {}",
            header[0]
        )));
    }
    socks5_handshake_from_methods(stream, header[1] as usize, config, None)
        .await
        .map(|(request, _email)| request)
}

/// SOCKS 版本路由：读首字节区分 SOCKS4/4a 与 SOCKS5，转交对应握手。
///
/// 这是 inbound 生产入口——服务端需同时兼容 SOCKS4/4a/5 客户端。
/// 对应 Go `ServerSession.handshake4` / `handshake5` 的版本分发。
///
/// `gateway` = 本端监听地址（Go `inbound.Gateway`，`proxyman/inbound/worker.go:114`）：
/// Go 在 CONNECT 成功回复里回 `s.address/s.port` 即该值（`protocol.go:221`）。
/// 调用方取不到本端地址时传 `None`（BND 回 `0.0.0.0:0` 占位）。
pub async fn socks_handshake<RW>(
    stream: &mut RW,
    config: &ServerConfig,
    gateway: Option<SocketAddr>,
) -> Result<SocksRequest>
where
    RW: AsyncReadExt + AsyncWriteExt + Unpin,
{
    socks_handshake_with_identity(stream, config, gateway).await.map(|(request, _email)| request)
}

/// 同 [`socks_handshake`]，额外返回认证身份（Go `request.User.Email` = RFC 1929
/// 认证成功的用户名；NoAuth / SOCKS4 为空串）。供 inbound 写入 access log / policy。
pub async fn socks_handshake_with_identity<RW>(
    stream: &mut RW,
    config: &ServerConfig,
    gateway: Option<SocketAddr>,
) -> Result<(SocksRequest, String)>
where
    RW: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let mut ver = [0u8; 1];
    stream.read_exact(&mut ver).await?;
    match ver[0] {
        SOCKS5_VERSION => {
            let mut nm = [0u8; 1];
            stream.read_exact(&mut nm).await?;
            socks5_handshake_from_methods(stream, nm[0] as usize, config, gateway).await
        },
        SOCKS4_VERSION => Ok((socks4_handshake(stream, config).await?, String::new())),
        v => Err(SocksError::HandshakeFailed(format!("unsupported SOCKS version: {v}"))),
    }
}

/// SOCKS5 握手后半段：VER 已读，从 method 列表开始（method negotiation → auth → request）。
async fn socks5_handshake_from_methods<RW>(
    stream: &mut RW,
    nmethods: usize,
    config: &ServerConfig,
    gateway: Option<SocketAddr>,
) -> Result<(SocksRequest, String)>
where
    RW: AsyncReadExt + AsyncWriteExt + Unpin,
{
    if nmethods == 0 {
        // D-10（bd hzjgv）：Go `auth5`（protocol.go:101-117）读 0 个方法后仍写
        // `05 FF`（NO ACCEPTABLE METHODS）再报错；直接断链会让客户端无法归因。
        let _ = stream.write_all(&[SOCKS5_VERSION, AUTH_NO_MATCHING_METHOD]).await;
        return Err(SocksError::HandshakeFailed("no auth methods offered".into()));
    }

    // 读方法列表
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;

    // 选 method
    let (selected_method, needs_auth) = select_method(&methods, config);
    stream.write_all(&[SOCKS5_VERSION, selected_method]).await?;

    if selected_method == AUTH_NO_MATCHING_METHOD {
        return Err(SocksError::AuthFailed("no matching auth method".into()));
    }

    // 密码认证（如需）：成功返回认证用户名（Go `auth5` username → `request.User.Email`）
    let email =
        if needs_auth { authenticate_password(stream, config).await? } else { String::new() };

    // 读请求帧
    let mut req_header = [0u8; 4]; // VER, CMD, RSV, ATYP
    stream.read_exact(&mut req_header).await?;
    // D-11（bd hzjgv）：Go `handshake5`（protocol.go:143-160）只取第 2 字节 CMD，
    // 不校验 VER/RSV——`VER=0x04` 的畸形请求照常放行。RFC 1928 要求 VER=5，
    // 本实现按「与 Go 行为对齐」裁决不校验。
    let cmd = req_header[1];
    // Go `protocol.go:168-170`：`case cmdTCPConnect, cmdTorResolve, cmdTorResolvePTR:`
    // —— 注释原文 "We don't have a solution for Tor case now. Simply treat it as
    // connect command."；其余 CMD（含 0x02 BIND）走 `:173-176` 的 CMD_NOT_SUPPORT。
    if !matches!(cmd, CMD_TCP_CONNECT | CMD_UDP_ASSOCIATE | CMD_TOR_RESOLVE | CMD_TOR_RESOLVE_PTR) {
        let _ = stream.write_all(&encode_socks5_reply(STATUS_CMD_NOT_SUPPORT, None)).await;
        return Err(SocksError::HandshakeFailed(format!(
            "unsupported CMD: {cmd} (CONNECT=1 / UDP_ASSOCIATE=3 / TorResolve=0xF0 / \
             TorResolvePTR=0xF1)"
        )));
    }
    // UDP ASSOCIATE 需 udp_enabled（Go protocol.go:171-175）：未启用时回 CMD not supported 并拒绝
    if cmd == CMD_UDP_ASSOCIATE && !config.udp_enabled {
        let _ = stream.write_all(&encode_socks5_reply(STATUS_CMD_NOT_SUPPORT, None)).await;
        return Err(SocksError::HandshakeFailed("UDP is not enabled".into()));
    }

    // 解析地址（从 ATYP 开始读剩余字节）
    let atyp = req_header[3];
    let (addr, _consumed) = parse_address_port_from_stream(stream, atyp).await?;

    if cmd == CMD_UDP_ASSOCIATE {
        // UDP ASSOCIATE: bind UDP relay socket——配置 address 时绑定该 IP（Go
        // protocol.go:199-205）， 未配置回退 127.0.0.1（既有默认行为不变）；BND.ADDR 回
        // relay 实际地址
        let bind_ip = config_address_ip(config);
        let relay_socket = xray_transport::udp::bind_udp_no_connreset((bind_ip, 0))
            .await
            .map_err(SocksError::Io)?;
        let relay_addr = relay_socket.local_addr().map_err(SocksError::Io)?;
        stream.write_all(&encode_socks5_reply(STATUS_SUCCESS, Some(relay_addr))).await?;

        return Ok((
            SocksRequest::UdpAssociate {
                relay: SocksAddr::from_socket_addr(relay_addr),
                request: addr,
                socket: relay_socket,
            },
            email,
        ));
    }

    // TCP CONNECT: BND = 本端网关（Go `writeSocks5Response(..., responseAddress, responsePort)`，
    // protocol.go:221；responseAddress/Port = `inbound.Gateway`，server.go:108-113）
    stream.write_all(&encode_socks5_reply(STATUS_SUCCESS, gateway)).await?;

    Ok((SocksRequest::TcpConnect(addr), email))
}

/// 编码 SOCKS5 回复 `[VER][REP][RSV=0][ATYP][BND.ADDR][BND.PORT]`
/// （Go `writeSocks5Response`，`proxy/socks/protocol.go:317-326`）。
///
/// `bnd = None` 回 `0.0.0.0:0` 占位——Go 在失败帧与无本端地址上下文时正是
/// 传 `net.AnyIP, net.Port(0)`。
fn encode_socks5_reply(rep: u8, bnd: Option<SocketAddr>) -> Vec<u8> {
    let mut reply = vec![SOCKS5_VERSION, rep, 0x00];
    match bnd {
        Some(SocketAddr::V4(v4)) => {
            reply.push(ATYP_IPV4);
            reply.extend_from_slice(&v4.ip().octets());
            reply.extend_from_slice(&v4.port().to_be_bytes());
        },
        Some(SocketAddr::V6(v6)) => {
            reply.push(ATYP_IPV6);
            reply.extend_from_slice(&v6.ip().octets());
            reply.extend_from_slice(&v6.port().to_be_bytes());
        },
        None => reply.extend_from_slice(&[ATYP_IPV4, 0, 0, 0, 0, 0, 0]),
    }
    reply
}

/// 从配置 address（IPOrDomain）提取 UDP relay 绑定 IP。
///
/// Go protocol.go:199-205：配置 address 时绑定该 IP（BND.ADDR 回同地址）；
/// 未配置 / 域名 / 字节长度非法时回退 `127.0.0.1`（既有默认行为不变）。
fn config_address_ip(config: &ServerConfig) -> IpAddr {
    use xray_proto::xray::common::net::ip_or_domain::Address as ProtoAddr;
    config
        .address
        .as_ref()
        .and_then(|a| a.address.as_ref())
        .and_then(|addr| match addr {
            ProtoAddr::Ip(bytes) => proto_bytes_to_ip(bytes),
            ProtoAddr::Domain(_) => None,
        })
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

/// prost IPOrDomain 的 IP 字节（4/16 字节）→ [`IpAddr`]；长度非法返回 `None`。
fn proto_bytes_to_ip(bytes: &[u8]) -> Option<IpAddr> {
    if let Ok([a, b, c, d]) = <[u8; 4]>::try_from(bytes) {
        return Some(IpAddr::V4(Ipv4Addr::new(a, b, c, d)));
    }
    <[u8; 16]>::try_from(bytes).ok().map(|o| IpAddr::V6(o.into()))
}

/// SOCKS4/4a 服务端握手。VER(=0x04) 已由 [`socks_handshake`] 读取，本函数从 CMD 起始。
///
/// 协议（SOCKS4）:
/// ```text
/// +----+----+----------+--------+----------+----+
/// | VN | CD | DSTPORT  | DSTIP  | USERID   |NULL|
/// | 1  | 1  |    2     |   4    | variable | 1  |
/// +----+----+----------+--------+----------+----+
/// ```
///
/// SOCKS4a：当 DSTIP = `0.0.0.x`（x≠0）时，USERID NULL 之后跟一个 null 结尾域名。
///
/// 仅支持 CONNECT（CD=1）。回复 `[VN=0, CD=90/91, DSTPORT=0, DSTIP=0]`。
/// 配置密码认证时整体拒绝（Go protocol.go:53-56）。
/// 对应 Go `ServerSession.handshake4`。
pub async fn socks4_handshake<RW>(stream: &mut RW, config: &ServerConfig) -> Result<SocksRequest>
where
    RW: AsyncReadExt + AsyncWriteExt + Unpin,
{
    // Go protocol.go:53-56：配置密码认证时 SOCKS4 整体拒绝——其 USERID 无法承载 RFC 1929 认证
    if config.auth_type == AuthType::Password {
        let _ = stream.write_all(&[0x00, SOCKS4_REQUEST_REJECTED, 0, 0, 0, 0, 0, 0]).await;
        return Err(SocksError::HandshakeFailed(
            "SOCKS4 is not allowed when auth is required".into(),
        ));
    }
    // VER(0x04) 已读；读 CMD(1) + DSTPORT(2 BE) + DSTIP(4)
    let mut buf = [0u8; 7];
    stream.read_exact(&mut buf).await?;
    let cmd = buf[0];
    let port = u16::from_be_bytes([buf[1], buf[2]]);
    let ip = Ipv4Addr::new(buf[3], buf[4], buf[5], buf[6]);

    // 读 USERID，直到 NULL（上限 [`SOCKS4_MAX_FIELD_BYTES`]，超限即拒握手）
    let _userid = read_until_null(stream).await?;

    // SOCKS4a：IP = 0.0.0.x（x≠0）→ 跟一个 null 结尾域名
    let octets = ip.octets();
    let host = if octets[0] == 0 && octets[1] == 0 && octets[2] == 0 && octets[3] != 0 {
        let domain = read_until_null(stream).await?;
        Host::Domain(domain)
    } else {
        Host::Ipv4(ip)
    };

    // 仅支持 CONNECT（CD=0x01）
    if cmd != CMD_TCP_CONNECT {
        // VN=0, CD=91(rejected), port=0, ip=0
        let _ = stream.write_all(&[0x00, SOCKS4_REQUEST_REJECTED, 0, 0, 0, 0, 0, 0]).await;
        return Err(SocksError::HandshakeFailed(format!(
            "SOCKS4 unsupported CMD: {cmd} (only CONNECT=1 supported)"
        )));
    }

    // 回复 granted：VN=0, CD=90(granted), DSTPORT=0, DSTIP=0.0.0.0
    stream.write_all(&[0x00, SOCKS4_REQUEST_GRANTED, 0, 0, 0, 0, 0, 0]).await?;

    Ok(SocksRequest::TcpConnect(SocksAddr { host, port }))
}

/// SOCKS4 定长字段上限 = Go `buf.StackNew()` 的栈缓冲容量（`common/buf.Size` = 8192）。
///
/// Go `ReadUntilNull`（`proxy/socks/protocol.go:288`）每读一字节就检查 `b.IsFull()`，
/// 写满即 `buffer overrun` 拒绝——USERID 与 SOCKS4a 域名共用同一上限。缺少这个界时
/// 匿名入站只要持续灌非 NULL 字节就能让单连接无界吃 CPU/内存（bd dp2dm 实测 10s 内
/// 12.44 CPU 秒、82MB 堆），故超限直接拒握手，不截断继续。
const SOCKS4_MAX_FIELD_BYTES: usize = 8192;

/// 读 null 结尾的字节串，返回 UTF-8 lossy 字符串（丢弃结尾 NULL）。
///
/// shortcut: 逐字节 `read_exact`（Go 从 `buf.Reader` 每次取整块，逐字节只是切片），
/// 上限 [`SOCKS4_MAX_FIELD_BYTES`] 把单连接代价锁在 8192 次读以内；块读需要把多读的
/// 字节回灌给 4a 域名/隧道，等入站侧有统一 pushback 读器时再升级。
async fn read_until_null<RW>(stream: &mut RW) -> Result<String>
where
    RW: AsyncReadExt + Unpin,
{
    let mut bytes = Vec::new();
    loop {
        let mut one = [0u8; 1];
        stream.read_exact(&mut one).await?;
        if one[0] == 0 {
            break;
        }
        bytes.push(one[0]);
        if bytes.len() >= SOCKS4_MAX_FIELD_BYTES {
            return Err(SocksError::HandshakeFailed(format!(
                "SOCKS4 field exceeds {SOCKS4_MAX_FIELD_BYTES} bytes (buffer overrun)"
            )));
        }
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// 根据客户端提供的方法列表 + 服务端配置选 method。
///
/// 返回 (selected_method, needs_password_auth)。
///
/// - 服务端 NoAuth: 优先 0x00, 否则 0xFF
/// - 服务端 Password: 优先 0x02 (需密码), 否则回退 0x00, 否则 0xFF
fn select_method(client_methods: &[u8], config: &ServerConfig) -> (u8, bool) {
    match config.auth_type {
        AuthType::NoAuth => {
            if client_methods.contains(&AUTH_NOT_REQUIRED) {
                (AUTH_NOT_REQUIRED, false)
            } else {
                (AUTH_NO_MATCHING_METHOD, false)
            }
        },
        AuthType::Password => {
            // 严格拒绝（Go protocol.go:109-118）：配置密码认证时仅接受 0x02，不回退
            // 0x00——回退即认证绕过
            if client_methods.contains(&AUTH_PASSWORD) {
                (AUTH_PASSWORD, true)
            } else {
                (AUTH_NO_MATCHING_METHOD, false)
            }
        },
    }
}

/// RFC 1929 用户名/密码认证。
async fn authenticate_password<RW>(stream: &mut RW, config: &ServerConfig) -> Result<String>
where
    RW: AsyncReadExt + AsyncWriteExt + Unpin,
{
    // 读 [VER=1, ULEN, UNAME, PLEN, PASSWD]
    let mut auth_header = [0u8; 2];
    stream.read_exact(&mut auth_header).await?;
    if auth_header[0] != 0x01 {
        return Err(SocksError::AuthFailed(format!("invalid auth version: {}", auth_header[0])));
    }
    let ulen = auth_header[1] as usize;
    let mut username = vec![0u8; ulen];
    stream.read_exact(&mut username).await?;

    let mut plen_buf = [0u8; 1];
    stream.read_exact(&mut plen_buf).await?;
    let plen = plen_buf[0] as usize;
    let mut password = vec![0u8; plen];
    stream.read_exact(&mut password).await?;

    // 按**原始字节**比较（Go `HasAccount(string, string)` = 字节序列）。
    // 旧的 `from_utf8_lossy` 会把任意非法 UTF-8 折叠成 U+FFFD ⇒ 碰撞面（bd e4ct8b）。
    let success = config.has_account_bytes(&username, &password);
    // 回 [VER=1, STATUS=0(success)/0xFF(failure)]（Go protocol.go:130）
    stream.write_all(&[0x01, if success { 0x00 } else { 0xFF }]).await?;

    if !success {
        // b6tt6：固定串，不回显用户名——用户名是攻击者可控字节，含换行即可在
        // 上层 `error = %e` 落盘时伪造整行日志。Go protocol.go:130 同款不回显。
        return Err(SocksError::AuthFailed("invalid username or password".into()));
    }
    // 命中 accounts 的原始字节必为合法 UTF-8（accounts 键来自 JSON 配置）。
    Ok(String::from_utf8_lossy(&username).into_owned())
}

/// 从流中按 ATYP 读取剩余地址 + 端口字节，然后用 parse_address_port 解析。
///
/// 这是 parse_address_port 的流式版本——先按 ATYP 确定剩余字节数，再读取 + 解析。
async fn parse_address_port_from_stream<RW>(stream: &mut RW, atyp: u8) -> Result<(SocksAddr, usize)>
where
    RW: AsyncReadExt + Unpin,
{
    match atyp {
        ATYP_IPV4 => {
            let mut buf = vec![atyp];
            buf.extend_from_slice(&[0u8; 6]); // 4 IP + 2 port
            stream.read_exact(&mut buf[1..]).await?;
            parse_address_port(&buf)
        },
        ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            let dlen = len_buf[0] as usize;
            let mut buf = vec![atyp, len_buf[0]];
            buf.extend_from_slice(&vec![0u8; dlen + 2]); // domain + 2 port
            stream.read_exact(&mut buf[2..]).await?;
            parse_address_port(&buf)
        },
        ATYP_IPV6 => {
            let mut buf = vec![atyp];
            buf.extend_from_slice(&[0u8; 18]); // 16 IP + 2 port
            stream.read_exact(&mut buf[1..]).await?;
            parse_address_port(&buf)
        },
        _ => Err(SocksError::InvalidFrame(format!("unknown ATYP: {atyp}"))),
    }
}

#[cfg(test)]
mod tests {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };

    use super::*;
    use crate::config::ServerConfig;

    /// 模拟 SOCKS5 客户端发送 NoAuth handshake + CONNECT 请求。
    async fn socks5_client_noauth_connect(stream: &mut TcpStream, dest: &str) -> Result<()> {
        // 步骤 1: 发 [VER=5, NMETHODS=1, METHOD=NoAuth]
        stream.write_all(&[SOCKS5_VERSION, 1, AUTH_NOT_REQUIRED]).await?;
        // 读 [VER=5, METHOD]
        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await?;
        assert_eq!(resp[0], SOCKS5_VERSION);
        assert_eq!(resp[1], AUTH_NOT_REQUIRED);
        // 步骤 4: 发 CONNECT 请求
        let (host, port) = parse_dest(dest);
        let mut req = vec![SOCKS5_VERSION, CMD_TCP_CONNECT, 0x00];
        if host.parse::<std::net::Ipv4Addr>().is_ok() {
            // IPv4
            let octets: Vec<u8> = host.split('.').map(|s| s.parse::<u8>().unwrap()).collect();
            req.push(ATYP_IPV4);
            req.extend_from_slice(&octets);
            req.extend_from_slice(&port.to_be_bytes());
        } else {
            // Domain
            req.push(ATYP_DOMAIN);
            req.push(host.len() as u8);
            req.extend_from_slice(host.as_bytes());
            req.extend_from_slice(&port.to_be_bytes());
        }
        stream.write_all(&req).await?;
        // 读回复 [VER=5, REP, RSV, ATYP, 0.0.0.0, 0]
        let mut reply = [0u8; 10];
        stream.read_exact(&mut reply).await?;
        assert_eq!(reply[0], SOCKS5_VERSION);
        assert_eq!(reply[1], STATUS_SUCCESS);
        Ok(())
    }

    fn parse_dest(dest: &str) -> (String, u16) {
        let parts: Vec<&str> = dest.rsplitn(2, ':').collect();
        let port: u16 = parts[0].parse().unwrap();
        let host = parts[1].to_string();
        (host, port)
    }

    #[tokio::test]
    async fn handshake_noauth_ipv4_succeeds() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = ServerConfig::default();

        let server =
            xray_common::testing::spawn("handshake-noauth-ipv4-succeeds-accept", async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                socks5_server_handshake(&mut sock, &config).await
            });

        let mut client = TcpStream::connect(addr).await.unwrap();
        socks5_client_noauth_connect(&mut client, "1.2.3.4:80").await.unwrap();

        let result = server.await.unwrap();
        assert!(result.is_ok());
        let socks_addr = match result.unwrap() {
            SocksRequest::TcpConnect(addr) => addr,
            other => panic!("expected TcpConnect, got {other:?}"),
        };
        match &socks_addr.host {
            crate::protocol::Host::Ipv4(ip) => {
                assert_eq!(ip.octets(), [1, 2, 3, 4]);
            },
            _ => panic!("expected IPv4"),
        }
        assert_eq!(socks_addr.port, 80);
    }

    #[tokio::test]
    async fn handshake_noauth_domain_succeeds() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = ServerConfig::default();

        let server =
            xray_common::testing::spawn("handshake-noauth-domain-succeeds-accept", async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                socks5_server_handshake(&mut sock, &config).await
            });

        let mut client = TcpStream::connect(addr).await.unwrap();
        socks5_client_noauth_connect(&mut client, "example.com:443").await.unwrap();

        let result = server.await.unwrap();
        assert!(result.is_ok());
        let socks_addr = match result.unwrap() {
            SocksRequest::TcpConnect(addr) => addr,
            other => panic!("expected TcpConnect, got {other:?}"),
        };
        match &socks_addr.host {
            crate::protocol::Host::Domain(d) => {
                assert_eq!(d, "example.com");
            },
            _ => panic!("expected Domain"),
        }
        assert_eq!(socks_addr.port, 443);
    }

    #[tokio::test]
    async fn handshake_wrong_version_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = ServerConfig::default();

        let server =
            xray_common::testing::spawn("handshake-wrong-version-rejected-accept", async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                socks5_server_handshake(&mut sock, &config).await
            });

        let mut client = TcpStream::connect(addr).await.unwrap();
        // 发 [VER=4 (SOCKS4), NMETHODS=1, NoAuth]
        client.write_all(&[0x04, 1, AUTH_NOT_REQUIRED]).await.unwrap();

        let result = server.await.unwrap();
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn handshake_unsupported_cmd_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = ServerConfig::default();

        let server =
            xray_common::testing::spawn("handshake-unsupported-cmd-rejected-accept", async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                socks5_server_handshake(&mut sock, &config).await
            });

        let mut client = TcpStream::connect(addr).await.unwrap();
        // NoAuth
        client.write_all(&[SOCKS5_VERSION, 1, AUTH_NOT_REQUIRED]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        // 发 BIND 请求 (CMD=2)
        client
            .write_all(&[SOCKS5_VERSION, 0x02, 0x00, ATYP_IPV4, 1, 2, 3, 4, 0, 80])
            .await
            .unwrap();

        let result = server.await.unwrap();
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn select_method_noauth_when_server_noauth() {
        let config = ServerConfig { auth_type: AuthType::NoAuth, ..Default::default() };
        let (method, needs_auth) = select_method(&[AUTH_NOT_REQUIRED], &config);
        assert_eq!(method, AUTH_NOT_REQUIRED);
        assert!(!needs_auth);
    }

    #[tokio::test]
    async fn select_method_no_match_when_client_only_password_server_noauth() {
        let config = ServerConfig { auth_type: AuthType::NoAuth, ..Default::default() };
        let (method, _) = select_method(&[AUTH_PASSWORD], &config);
        assert_eq!(method, AUTH_NO_MATCHING_METHOD);
    }

    #[tokio::test]
    async fn select_method_password_when_both_support() {
        let config = ServerConfig { auth_type: AuthType::Password, ..Default::default() };
        let (method, needs_auth) = select_method(&[AUTH_NOT_REQUIRED, AUTH_PASSWORD], &config);
        assert_eq!(method, AUTH_PASSWORD);
        assert!(needs_auth);
    }

    #[tokio::test]
    async fn start_close_releases_listener_port() {
        // 回归测试 68n: close 后 accept loop 必须 abort，端口必须释放
        // 旧代码: accept loop 持有 Arc<TcpListener> clone → close 后 listener 仍开 → connect 成功
        // 新代码: close abort 任务 → 端口关闭 → connect 失败
        use std::time::Duration;
        let server = SocksServer::new("test-close", ServerConfig::default());
        server.start().await.unwrap();
        let port = server.bound_port().await;
        assert!(port > 0, "server should bind to a port");

        server.close().await.unwrap();

        // abort() 是异步取消，给 executor 一个轮次清理
        tokio::time::sleep(Duration::from_millis(50)).await;

        let addr = format!("127.0.0.1:{port}");
        let result = tokio::time::timeout(Duration::from_secs(1), TcpStream::connect(&addr)).await;
        // 连接应失败（connection refused）——listener 已关闭
        if let Ok(Ok(_)) = result {
            panic!("listener should be closed after close()");
        }
    }

    /// bd 86i4h 阶段2：每连接任务终局 + close 后零在途。
    ///
    /// `FxScope` 不暴露生命周期集条目数（`try_reap` 只回 panic/cancelled 载荷），
    /// 故「条目随下次 spawn 出集」的判别落在进程面 e2e
    /// （`scripts/86i4h_stage2_reap_e2e.py` 的 `live_bytes / 连接数`）与
    /// `xray_frame::compat` 的机制单测；本测试只锁「40 条真实连接跑完不残留任务」。
    #[tokio::test]
    async fn conn_tasks_terminate_and_close_leaves_zero_in_flight() {
        use std::time::Duration;
        let server = SocksServer::new("test-reap", ServerConfig::default());
        server.start().await.unwrap();
        let port = server.bound_port().await;

        // 40 条**完成握手**的连接：证明连接任务真的被 accept 并跑完
        // （否则判别器空转——只数条目不数连接 = 假绿）。
        let mut served = 0u32;
        for _ in 0..40u32 {
            let Ok(mut c) = TcpStream::connect(("127.0.0.1", port)).await else { continue };
            socks5_client_noauth_connect(&mut c, "127.0.0.1:1").await.unwrap();
            drop(c);
            served += 1;
        }
        assert_eq!(served, 40, "40 条连接必须全部完成握手（判别器前提）");

        // 等连接任务全部终局（`in_flight` 只计在途；accept loop 自身占 1）。
        for _ in 0..400 {
            if server.fx.in_flight() <= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            server.fx.in_flight() <= 1,
            "每连接任务必须终局，实余 {} 个在途",
            server.fx.in_flight()
        );

        let leftover = server.fx.fx_scope().try_reap();
        assert!(leftover.is_empty(), "连接任务不得留 panic/cancelled 载荷：{leftover:?}");

        server.close().await.unwrap();
        for _ in 0..200 {
            if server.fx.in_flight() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(server.fx.in_flight(), 0, "close 后不得残留任务");
    }

    #[tokio::test]
    async fn handshake_udp_associate_returns_relay_addr() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = ServerConfig { udp_enabled: true, ..Default::default() };

        let server = xray_common::testing::spawn(
            "handshake-udp-associate-returns-relay-addr-accept",
            async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                socks5_server_handshake(&mut sock, &config).await
            },
        );

        let mut client = TcpStream::connect(addr).await.unwrap();
        // NoAuth negotiation
        client.write_all(&[SOCKS5_VERSION, 1, AUTH_NOT_REQUIRED]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp[0], SOCKS5_VERSION);
        assert_eq!(resp[1], AUTH_NOT_REQUIRED);
        // Send UDP ASSOCIATE request (CMD=0x03, DST=0.0.0.0:0)
        client
            .write_all(&[SOCKS5_VERSION, CMD_UDP_ASSOCIATE, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        // Read reply: [VER=5, REP, RSV, ATYP, BND.ADDR, BND.PORT]
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0], SOCKS5_VERSION);
        assert_eq!(reply[1], STATUS_SUCCESS, "UDP ASSOCIATE should succeed");
        // BND.ADDR should be 127.0.0.1 (the relay socket address)
        assert_eq!(reply[3], ATYP_IPV4);
        assert_eq!(&reply[4..8], &[127, 0, 0, 1]);
        // BND.PORT should be non-zero (the relay socket port)
        let relay_port = u16::from_be_bytes([reply[8], reply[9]]);
        assert!(relay_port > 0, "relay port should be non-zero");

        // Verify server side returned UdpAssociate variant
        let result = server.await.unwrap();
        assert!(result.is_ok());
        match result.unwrap() {
            SocksRequest::UdpAssociate { relay: relay_addr, request, socket } => {
                assert_eq!(
                    relay_addr.host,
                    crate::protocol::Host::Ipv4(std::net::Ipv4Addr::new(127, 0, 0, 1))
                );
                assert_eq!(relay_addr.port, relay_port);
                // 请求地址 0.0.0.0:0 = 未指定 → 上层走首包锁定分支（Go protocol.go:211-219）
                assert!(
                    matches!(request.host, Host::Ipv4(ip) if ip.is_unspecified()),
                    "unspecified request addr must be carried verbatim: {request:?}"
                );
                // Socket should be bound and usable
                assert!(socket.local_addr().is_ok());
            },
            other => panic!("expected UdpAssociate, got {other:?}"),
        }
    }

    /// bd jzre9：ASSOCIATE 请求帧里的**显式**目标地址（IP:port）必须原样透传，
    /// 上层据此钉死 expectedRemote（Go `protocol.go:211-219` 第二分支）。
    #[tokio::test]
    async fn handshake_udp_associate_carries_explicit_request_addr() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = ServerConfig { udp_enabled: true, ..Default::default() };

        let server = xray_common::testing::spawn(
            "handshake-udp-associate-carries-request-accept",
            async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                socks5_server_handshake(&mut sock, &config).await
            },
        );

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&[SOCKS5_VERSION, 1, AUTH_NOT_REQUIRED]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        // UDP ASSOCIATE，DST = 10.1.2.3:4567（显式指定来源地址）
        client
            .write_all(&[
                SOCKS5_VERSION,
                CMD_UDP_ASSOCIATE,
                0x00,
                ATYP_IPV4,
                10,
                1,
                2,
                3,
                0x11,
                0xD7,
            ])
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], STATUS_SUCCESS);

        match server.await.unwrap().unwrap() {
            SocksRequest::UdpAssociate { request, .. } => {
                assert_eq!(request.host, Host::Ipv4(std::net::Ipv4Addr::new(10, 1, 2, 3)));
                assert_eq!(request.port, 4567);
            },
            other => panic!("expected UdpAssociate, got {other:?}"),
        }
    }

    /// 构造一个最小 SOCKS4 CONNECT 请求（无 USERID）发送到 stream。
    async fn socks4_client_connect(stream: &mut TcpStream, ip: [u8; 4], port: u16, userid: &str) {
        let mut req = vec![SOCKS4_VERSION, CMD_TCP_CONNECT];
        req.extend_from_slice(&port.to_be_bytes());
        req.extend_from_slice(&ip);
        req.extend_from_slice(userid.as_bytes());
        req.push(0x00); // NULL terminator for USERID
        stream.write_all(&req).await.unwrap();
    }

    #[tokio::test]
    async fn socks4_handshake_ipv4_connect_succeeds() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = ServerConfig::default();

        let server = xray_common::testing::spawn(
            "socks4-handshake-ipv4-connect-succeeds-accept",
            async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                socks_handshake(&mut sock, &config, None).await
            },
        );

        let mut client = TcpStream::connect(addr).await.unwrap();
        socks4_client_connect(&mut client, [1, 2, 3, 4], 8080, "").await;

        // 读 SOCKS4 回复：[VN=0, CD, DSTPORT(2), DSTIP(4)] = 8 字节
        let mut reply = [0u8; 8];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0], 0x00, "reply VN must be 0");
        assert_eq!(reply[1], SOCKS4_REQUEST_GRANTED, "should be granted (90)");

        let result = server.await.unwrap();
        assert!(result.is_ok());
        let socks_addr = match result.unwrap() {
            SocksRequest::TcpConnect(a) => a,
            other => panic!("expected TcpConnect, got {other:?}"),
        };
        match socks_addr.host {
            Host::Ipv4(ip) => assert_eq!(ip.octets(), [1, 2, 3, 4]),
            other => panic!("expected IPv4, got {other:?}"),
        }
        assert_eq!(socks_addr.port, 8080);
    }

    #[tokio::test]
    async fn socks4a_handshake_domain_connect_succeeds() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = ServerConfig::default();

        let server = xray_common::testing::spawn(
            "socks4a-handshake-domain-connect-succeeds-accept",
            async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                socks_handshake(&mut sock, &config, None).await
            },
        );

        let mut client = TcpStream::connect(addr).await.unwrap();
        // SOCKS4a: DSTIP = 0.0.0.1 标记域名模式
        let mut req = vec![SOCKS4_VERSION, CMD_TCP_CONNECT];
        req.extend_from_slice(&443u16.to_be_bytes());
        req.extend_from_slice(&[0, 0, 0, 1]); // 0.0.0.x (x≠0) → 4a
        req.push(0x00); // empty USERID NULL
        req.extend_from_slice(b"example.com");
        req.push(0x00); // hostname NULL terminator
        client.write_all(&req).await.unwrap();

        let mut reply = [0u8; 8];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], SOCKS4_REQUEST_GRANTED);

        let result = server.await.unwrap();
        assert!(result.is_ok());
        let socks_addr = match result.unwrap() {
            SocksRequest::TcpConnect(a) => a,
            other => panic!("expected TcpConnect, got {other:?}"),
        };
        match socks_addr.host {
            Host::Domain(d) => assert_eq!(d, "example.com"),
            other => panic!("expected Domain, got {other:?}"),
        }
        assert_eq!(socks_addr.port, 443);
    }

    #[tokio::test]
    async fn socks_handshake_routes_socks5_and_socks4() {
        // SOCKS5 走 socks5 路径（含 method negotiation），返回 TcpConnect
        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let config = ServerConfig::default();
            let server = xray_common::testing::spawn(
                "socks-handshake-routes-socks5-and-socks4-accept",
                async move {
                    let (mut sock, _) = listener.accept().await.unwrap();
                    socks_handshake(&mut sock, &config, None).await
                },
            );
            let mut client = TcpStream::connect(addr).await.unwrap();
            socks5_client_noauth_connect(&mut client, "5.6.7.8:9999").await.unwrap();
            let r = server.await.unwrap().unwrap();
            assert!(matches!(r, SocksRequest::TcpConnect(_)));
        }
        // SOCKS4 走 socks4 路径
        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let config = ServerConfig::default();
            let server = xray_common::testing::spawn(
                "socks-handshake-routes-socks5-and-socks4-accept",
                async move {
                    let (mut sock, _) = listener.accept().await.unwrap();
                    socks_handshake(&mut sock, &config, None).await
                },
            );
            let mut client = TcpStream::connect(addr).await.unwrap();
            socks4_client_connect(&mut client, [9, 9, 9, 9], 53, "user").await;
            let mut reply = [0u8; 8];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[1], SOCKS4_REQUEST_GRANTED);
            let r = server.await.unwrap().unwrap();
            assert!(matches!(r, SocksRequest::TcpConnect(_)));
        }
    }

    // ===== 回归：认证绕过严格拒绝（Go protocol.go:109-118, 52-56）=====

    #[tokio::test]
    async fn select_method_rejects_noauth_when_password_configured() {
        let config = ServerConfig { auth_type: AuthType::Password, ..Default::default() };
        let (method, needs_auth) = select_method(&[AUTH_NOT_REQUIRED], &config);
        assert_eq!(method, AUTH_NO_MATCHING_METHOD);
        assert!(!needs_auth);
    }

    #[tokio::test]
    async fn handshake_noauth_method_rejected_when_password_configured() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut config = ServerConfig { auth_type: AuthType::Password, ..Default::default() };
        config.accounts.insert("u".into(), "p".into());

        let server = xray_common::testing::spawn(
            "handshake-noauth-method-rejected-when-password-confi-accept",
            async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                socks5_server_handshake(&mut sock, &config).await
            },
        );

        let mut client = TcpStream::connect(addr).await.unwrap();
        // 客户端只声明 NoAuth（0x00）——配置密码时必须回 0xFF 拒绝
        client.write_all(&[SOCKS5_VERSION, 1, AUTH_NOT_REQUIRED]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp[0], SOCKS5_VERSION);
        assert_eq!(
            resp[1], AUTH_NO_MATCHING_METHOD,
            "0x00 must be rejected when password auth configured"
        );

        let result = server.await.unwrap();
        assert!(result.is_err(), "handshake must fail for NoAuth-only client");
    }

    #[tokio::test]
    async fn handshake_password_auth_still_succeeds_when_configured() {
        // 严格拒绝不得误伤合法密码认证路径
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut config = ServerConfig { auth_type: AuthType::Password, ..Default::default() };
        config.accounts.insert("u".into(), "p".into());

        let server = xray_common::testing::spawn(
            "handshake-password-auth-still-succeeds-when-configur-accept",
            async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                socks5_server_handshake(&mut sock, &config).await
            },
        );

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&[SOCKS5_VERSION, 1, AUTH_PASSWORD]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp[1], AUTH_PASSWORD);
        // RFC 1929: [VER=1, ULEN, UNAME, PLEN, PASSWD]
        client.write_all(&[0x01, 1, b'u', 1, b'p']).await.unwrap();
        let mut auth_resp = [0u8; 2];
        client.read_exact(&mut auth_resp).await.unwrap();
        assert_eq!(auth_resp, [0x01, 0x00]);
        client
            .write_all(&[SOCKS5_VERSION, CMD_TCP_CONNECT, 0x00, ATYP_IPV4, 1, 2, 3, 4, 0, 80])
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], STATUS_SUCCESS);

        let result = server.await.unwrap();
        assert!(matches!(result.unwrap(), SocksRequest::TcpConnect(_)));
    }

    /// Go `auth5` → `request.User.Email`：密码认证成功返回用户名；NoAuth 空串。
    #[tokio::test]
    async fn handshake_with_identity_returns_authenticated_username() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut config = ServerConfig { auth_type: AuthType::Password, ..Default::default() };
        config.accounts.insert("alice@example.com".into(), "secret".into());

        let server = xray_common::testing::spawn(
            "handshake-with-identity-returns-authenticated-username-accept",
            async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                socks_handshake_with_identity(&mut sock, &config, None).await
            },
        );

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&[SOCKS5_VERSION, 1, AUTH_PASSWORD]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp[1], AUTH_PASSWORD);
        let user = b"alice@example.com";
        let pass = b"secret";
        let mut auth = vec![0x01, user.len() as u8];
        auth.extend_from_slice(user);
        auth.push(pass.len() as u8);
        auth.extend_from_slice(pass);
        client.write_all(&auth).await.unwrap();
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x01, 0x00]);
        client
            .write_all(&[SOCKS5_VERSION, CMD_TCP_CONNECT, 0x00, ATYP_IPV4, 1, 2, 3, 4, 0, 80])
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], STATUS_SUCCESS);

        let (request, email) = server.await.unwrap().unwrap();
        assert!(matches!(request, SocksRequest::TcpConnect(_)));
        assert_eq!(email, "alice@example.com");

        // NoAuth 路径身份为空串（Go auth5 返回 ""）。
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = ServerConfig::default();
        let server =
            xray_common::testing::spawn("socks-identity-noauth-empty-accept", async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                socks_handshake_with_identity(&mut sock, &config, None).await
            });
        let mut client = TcpStream::connect(addr).await.unwrap();
        socks5_client_noauth_connect(&mut client, "127.0.0.1:80").await.unwrap();
        let (request, email) = server.await.unwrap().unwrap();
        assert!(matches!(request, SocksRequest::TcpConnect(_)));
        assert!(email.is_empty(), "noauth must not invent an identity");
    }

    /// b6tt6：认证失败不得回显攻击者可控用户名——上层 `error = %e` 落盘时，
    /// 含换行的用户名可伪造整行日志。端到端走真实 TcpStream + 真实握手。
    #[tokio::test]
    async fn auth_failure_error_does_not_echo_username() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut config = ServerConfig { auth_type: AuthType::Password, ..Default::default() };
        config.accounts.insert("u".into(), "p".into());

        let server = xray_common::testing::spawn(
            "auth-failure-error-does-not-echo-username-accept",
            async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                socks5_server_handshake(&mut sock, &config).await
            },
        );

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&[SOCKS5_VERSION, 1, AUTH_PASSWORD]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp[1], AUTH_PASSWORD);

        // 用户名含 LF / CR / ESC（伪造日志行 + 终端转义），密码错 → 认证失败
        let user = b"admin\nINFO forged line\r\x1b[31m";
        let mut auth = vec![0x01, user.len() as u8];
        auth.extend_from_slice(user);
        auth.extend_from_slice(&[1, b'x']);
        client.write_all(&auth).await.unwrap();
        let mut auth_resp = [0u8; 2];
        client.read_exact(&mut auth_resp).await.unwrap();
        assert_eq!(auth_resp, [0x01, 0xFF]);

        let err = server.await.unwrap().expect_err("auth must fail for wrong password");
        // 日志侧 `error = %e` 取 Display：渲染结果含换行/控制字符即可伪造行
        let rendered = err.to_string();
        assert!(
            !rendered.chars().any(char::is_control),
            "auth error must not embed control chars (log injection): {rendered:?}"
        );
        assert!(
            !rendered.contains("forged line"),
            "auth error must not echo attacker-controlled username: {rendered:?}"
        );
    }

    #[tokio::test]
    async fn socks4_rejected_when_password_configured() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut config = ServerConfig { auth_type: AuthType::Password, ..Default::default() };
        config.accounts.insert("u".into(), "p".into());

        let server = xray_common::testing::spawn(
            "socks4-rejected-when-password-configured-accept",
            async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let r = socks_handshake(&mut sock, &config, None).await;
                // 拒绝后服务端仍有未读请求字节，立即 drop 会发 RST 吞掉在途拒绝帧——
                // 留时间让客户端读完（Windows loopback RST 竞态，见 v49 教训）
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                r
            },
        );

        let mut client = TcpStream::connect(addr).await.unwrap();
        socks4_client_connect(&mut client, [1, 2, 3, 4], 8080, "u").await;
        let mut reply = [0u8; 8];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], SOCKS4_REQUEST_REJECTED, "SOCKS4 must be rejected when auth required");

        let result = server.await.unwrap();
        assert!(result.is_err());
    }

    /// bd dp2dm：USERID 无 NULL 终止符持续灌数据必须在 8KB 上限被拒（对齐 Go
    /// `ReadUntilNull` 的 `buffer overrun`），不得无界吃 CPU/内存。
    #[tokio::test]
    async fn socks4_userid_without_terminator_rejected_at_cap() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = ServerConfig::default();

        let server = xray_common::testing::spawn("socks4-userid-cap-accept", async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let r = socks4_handshake(&mut sock, &config).await;
            // drop 前留时间让对端收 RST/FIN（Windows loopback 竞态，见 v49 教训）
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            r
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        // VER=4 + CMD=CONNECT + DSTPORT(80) + DSTIP(127.0.0.1)，随后 USERID 永不给 NULL
        client.write_all(&[0x04, 0x01, 0, 80, 127, 0, 0, 1]).await.unwrap();
        // 服务端到上限即断链：写入中途失败属预期形态，故忽略错误
        let flood = vec![b'u'; SOCKS4_MAX_FIELD_BYTES + 16];
        let _ = client.write_all(&flood).await;

        let err =
            format!("{:?}", server.await.unwrap().expect_err("overlong USERID must be rejected"));
        assert!(err.contains("buffer overrun"), "got: {err}");
    }

    #[tokio::test]
    async fn udp_associate_rejected_when_udp_disabled() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = ServerConfig::default(); // udp_enabled: false（默认）
        let server = xray_common::testing::spawn(
            "udp-associate-rejected-when-udp-disabled-accept",
            async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let r = socks5_server_handshake(&mut sock, &config).await;
                // 拒绝后服务端仍有未读地址字节，立即 drop 会发 RST 吞掉在途拒绝帧——
                // 留时间让客户端读完（Windows loopback RST 竞态，见 v49 教训）
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                r
            },
        );

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&[SOCKS5_VERSION, 1, AUTH_NOT_REQUIRED]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        client
            .write_all(&[SOCKS5_VERSION, CMD_UDP_ASSOCIATE, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(
            reply[1], STATUS_CMD_NOT_SUPPORT,
            "ASSOCIATE must get CMD_NOT_SUPPORTED when udp disabled"
        );

        let result = server.await.unwrap();
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn udp_associate_binds_configured_address() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // macOS/FreeBSD lo0 默认只配 127.0.0.1（无 127/8 全段）：bind 127.0.0.9
        // 报 AddrNotAvailable → 握手失败 → 客户端 early eof（CI macos 首跑实证，
        // 生产 server.rs:256-258 bind 的正是配置地址）。平台感知选配置地址，
        // "relay bind 配置地址 + BND.ADDR 回显"语义不变。
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        let configured: [u8; 4] = [127, 0, 0, 1];
        #[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
        let configured: [u8; 4] = [127, 0, 0, 9];
        let config = ServerConfig {
            udp_enabled: true,
            address: Some(xray_proto::xray::common::net::IpOrDomain {
                address: Some(xray_proto::xray::common::net::ip_or_domain::Address::Ip(
                    configured.to_vec(),
                )),
            }),
            ..Default::default()
        };

        let server = xray_common::testing::spawn(
            "udp-associate-binds-configured-address-accept",
            async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                socks5_server_handshake(&mut sock, &config).await
            },
        );

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&[SOCKS5_VERSION, 1, AUTH_NOT_REQUIRED]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        client
            .write_all(&[SOCKS5_VERSION, CMD_UDP_ASSOCIATE, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], STATUS_SUCCESS);
        // BND.ADDR = 配置的 address IP（Go protocol.go:199-205）
        assert_eq!(&reply[4..8], &configured, "BND.ADDR must be the configured address");

        match server.await.unwrap().unwrap() {
            SocksRequest::UdpAssociate { relay: relay_addr, socket, .. } => {
                assert_eq!(relay_addr.host, Host::Ipv4(std::net::Ipv4Addr::from(configured)));
                assert_eq!(
                    socket.local_addr().unwrap().ip(),
                    std::net::IpAddr::V4(std::net::Ipv4Addr::from(configured))
                );
            },
            other => panic!("expected UdpAssociate, got {other:?}"),
        }
    }

    // ===== bd hzjgv：握手/回复对齐 Go v26.9.9（parity-s2-parser D-9/D-10/D-11/D-12）=====

    /// D-10（Go `proxy/socks/protocol.go:101-117`）：`nmethods=0` 时 Go 仍在
    /// 回复里写 `05 FF`（NO ACCEPTABLE METHODS）再断链；Rust 旧版在写回复前
    /// 就早退 → 客户端拿到静默断链，错误归因困难。
    #[tokio::test]
    async fn handshake_zero_methods_gets_05ff() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = ServerConfig::default();

        let server =
            xray_common::testing::spawn("handshake-zero-methods-gets-05ff-accept", async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                socks5_server_handshake(&mut sock, &config).await
            });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&[SOCKS5_VERSION, 0]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(
            resp,
            [SOCKS5_VERSION, AUTH_NO_MATCHING_METHOD],
            "nmethods=0 必须先回 05 FF（Go auth5）"
        );

        assert!(server.await.unwrap().is_err(), "零方法协商仍须失败");
    }

    /// D-9（Go `protocol.go:221` + `server.go:108-113`）：CONNECT 成功回复的
    /// BND = 本端网关（`inbound.Gateway` = 监听地址:端口），不是 `0.0.0.0:0`。
    /// 严格按 BND 回连的链式代理/扫描器会连到 0.0.0.0:0（不可用）。
    #[tokio::test]
    async fn connect_reply_bnd_is_local_gateway() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = ServerConfig::default();

        let server =
            xray_common::testing::spawn("connect-reply-bnd-is-local-gateway-accept", async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                // 本端地址 = `inbound_local()` 的同类取法（accept 返回的是 peer，不是本端）
                let local = sock.local_addr().unwrap();
                socks_handshake(&mut sock, &config, Some(local)).await
            });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&[SOCKS5_VERSION, 1, AUTH_NOT_REQUIRED]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [SOCKS5_VERSION, AUTH_NOT_REQUIRED]);
        client
            .write_all(&[SOCKS5_VERSION, CMD_TCP_CONNECT, 0x00, ATYP_IPV4, 1, 2, 3, 4, 0, 80])
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], STATUS_SUCCESS);
        assert_eq!(reply[3], ATYP_IPV4, "IPv4 网关须回 ATYP=1");
        // BND 必须等于本端监听地址族/端口，且不得是全零占位
        let addr_v4 = match addr {
            std::net::SocketAddr::V4(v4) => v4,
            other => panic!("test listener must be IPv4, got {other}"),
        };
        assert!(reply[4..10].iter().any(|b| *b != 0), "BND 不得全零: {reply:?}");
        assert_eq!(&reply[4..8], &addr_v4.ip().octets(), "BND.ADDR 必须是本端地址");
        assert_eq!(
            u16::from_be_bytes([reply[8], reply[9]]),
            addr_v4.port(),
            "BND.PORT 必须是本端端口（Go 回 inbound.Gateway.Port）"
        );

        assert!(server.await.unwrap().is_ok(), "CONNECT 必须成功");
    }

    /// D-11（Go `protocol.go:143-160`）：`handshake5` 只取请求帧第 2 字节
    /// （CMD），**不校验 VER/RSV**。Rust 旧版对 VER≠5 直接断链（不回 REP）。
    #[tokio::test]
    async fn request_version_byte_not_validated() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = ServerConfig::default();

        let server =
            xray_common::testing::spawn("request-version-byte-not-validated-accept", async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                socks_handshake(&mut sock, &config, None).await
            });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&[SOCKS5_VERSION, 1, AUTH_NOT_REQUIRED]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        // VER=0x04（畸形）+ CMD=CONNECT + RSV=0 + IPv4 1.2.3.4:21301
        client
            .write_all(&[0x04, CMD_TCP_CONNECT, 0x00, ATYP_IPV4, 1, 2, 3, 4, 0x53, 0x35])
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], STATUS_SUCCESS, "Go 不校验请求 VER，须照常成功");

        assert!(matches!(server.await.unwrap().unwrap(), SocksRequest::TcpConnect(_)));
    }

    /// D-S2（bd rbd9l）：Go `protocol.go:168-170` 把 CMD=0xF0（TorResolve）/
    /// 0xF1（TorResolvePTR）与 CONNECT 并列——注释原文 "We don't have a solution
    /// for Tor case now. Simply treat it as connect command."；其余不支持的 CMD
    /// （0x02 BIND）仍回 `05 07 00 01 00000000 0000` 并断链（`:173-176`）。
    #[tokio::test]
    async fn tor_resolve_cmds_treated_as_connect_bind_still_rejected() {
        for (cmd, must_succeed) in [
            (CMD_TOR_RESOLVE, true),
            (CMD_TOR_RESOLVE_PTR, true),
            (crate::protocol::CMD_TCP_BIND, false),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let config = ServerConfig::default();

            let server = xray_common::testing::spawn(
                "tor-resolve-cmds-treated-as-connect-accept",
                async move {
                    let (mut sock, _) = listener.accept().await.unwrap();
                    let local = sock.local_addr().unwrap();
                    let r = socks_handshake(&mut sock, &config, Some(local)).await;
                    if r.is_err() {
                        // 拒绝后仍有未读请求字节：立即 drop 会 RST 吞掉在途拒绝帧
                        // （Windows loopback 竞态，见 v49 教训）
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                    r
                },
            );

            let mut client = TcpStream::connect(addr).await.unwrap();
            client.write_all(&[SOCKS5_VERSION, 1, AUTH_NOT_REQUIRED]).await.unwrap();
            let mut resp = [0u8; 2];
            client.read_exact(&mut resp).await.unwrap();
            client
                .write_all(&[SOCKS5_VERSION, cmd, 0x00, ATYP_IPV4, 1, 2, 3, 4, 0, 80])
                .await
                .unwrap();
            let mut reply = [0u8; 10];
            client.read_exact(&mut reply).await.unwrap();

            let result = server.await.unwrap();
            if must_succeed {
                assert_eq!(reply[1], STATUS_SUCCESS, "CMD=0x{cmd:02X} 须当 CONNECT 处理");
                match result.unwrap() {
                    SocksRequest::TcpConnect(a) => {
                        assert_eq!(a.host, Host::Ipv4(std::net::Ipv4Addr::new(1, 2, 3, 4)));
                        assert_eq!(a.port, 80);
                    },
                    other => panic!("expected TcpConnect, got {other:?}"),
                }
            } else {
                assert_eq!(reply[1], STATUS_CMD_NOT_SUPPORT, "CMD=0x{cmd:02X} 须拒绝");
                assert!(result.is_err());
            }
        }
    }

    /// D-12（Go `common/protocol/address.go:204-222`）：`ATYP=Domain` + `LEN=0`
    /// Go 判 `invalid domain name` 并直接断链（零回复字节，parity P14 实测）。
    /// Rust 旧版把空域名当合法 → 回 success 并触发一轮系统 DNS（资源放大面）。
    #[tokio::test]
    async fn empty_domain_rejected_without_reply() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = ServerConfig::default();

        let server =
            xray_common::testing::spawn("empty-domain-rejected-without-reply-accept", async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                socks_handshake(&mut sock, &config, None).await
            });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&[SOCKS5_VERSION, 1, AUTH_NOT_REQUIRED]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [SOCKS5_VERSION, AUTH_NOT_REQUIRED]);
        // ATYP=Domain + LEN=0 + port(21301)：Go 必须拒（P14：零字节 + 断链）
        client
            .write_all(&[SOCKS5_VERSION, CMD_TCP_CONNECT, 0x00, ATYP_DOMAIN, 0, 0x53, 0x35])
            .await
            .unwrap();

        let mut buf = [0u8; 16];
        let n = match tokio::time::timeout(std::time::Duration::from_secs(1), client.read(&mut buf))
            .await
        {
            Ok(Ok(n)) => n,
            // 未读的 port 字节会触发 RST——与 EOF 同义：没有任何回复字节
            Ok(Err(_)) => 0,
            Err(_) => panic!("空域名必须拒并断链，不能挂着不回"),
        };
        assert_eq!(n, 0, "空域名不得回 success 帧: {:?}", &buf[..n]);

        let err = server.await.unwrap().expect_err("空域名必须拒");
        assert!(matches!(err, SocksError::InvalidFrame(_)), "应为帧错误: {err}");
    }
}
