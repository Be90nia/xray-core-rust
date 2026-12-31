//! VLESS outbound → DialBridge 适配器（阶段 1 切片 1e）。
//!
//! VLESS 协议：拨号到 VLESS 服务器 → 在 TCP 流上写协议头（含目标地址）→ 返回连接。
//! 协议头由 [`encode_request_header`] 写入，之后双向透传——连接本身仍是底层 TCP。
//!
//! ## 范围
//!
//! 当前实现：VLESS over **raw TCP**（用于测试与无 TLS 场景）。
//! 生产场景（VLESS + TLS / REALITY）需在上层注入 TLS-wrapped 拨号闭包，
//! 或扩展 [`VlessOutboundConfig`] 支持 `dial_fn: Option<DialToServerFn>`。
//!
//! [`DialBridge`]: xray_app_dispatcher::default::DialBridge
//! [`DialFn`]: xray_app_dispatcher::default::DialFn
//! [`Connection`]: xray_transport::connection::Connection

use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xray_app_dispatcher::{default::DialFn, udp_session::XudpWireConn};
use xray_common::{
    net::{address::Address, destination::Destination, network::Network, port::Port},
    uuid::UUID,
};
use xray_frame::{LogFacade, deadline::Budget, scope::ComponentScope};
use xray_transport::{
    connection::Connection,
    dialer::{StreamSettings, dial},
};

use crate::{
    encoding::{VERSION, VlessCommand, client::encode_request_header, empty_addons},
    encryption::vision_conn::VisionConn,
};

/// 预拨号诊断门面（nn8os 2b 同型处置：tracing 宏 → LogFacade——本项目工具链上
/// `disallowed_macros` 对 proc-macro 不认任何 allow（fn/stmt/文件顶三形态实测
/// 无效），迁移为唯一关红路径。域 = "vless"，target `xray_frame::vless` +
/// mask_secrets。只在拨号失败分支发射（200ms 周期重试路径，非数据面热路径）。
static PRECONN_LOG: LazyLock<LogFacade> = LazyLock::new(|| LogFacade::new("vless", vec![]));

/// 0-RTT 票据续票诊断门面（同 [`PRECONN_LOG`] 形态）：只在续票失败/拒发/超时
/// 分支发射，成功一条 debug；成功或失败都不影响拨号主路径（fire-and-forget）。
static TICKET_REFRESH_LOG: LazyLock<LogFacade> = LazyLock::new(|| LogFacade::new("vless", vec![]));

/// VLESS outbound 配置。
#[derive(Debug, Clone)]
pub struct VlessOutboundConfig {
    /// 用户 UUID（远端 VLESS 服务端已注册）。
    pub user_uuid: UUID,
    /// VLESS 服务器地址（IP 优先；Domain 触发 dial_system DNS 解析）。
    pub server_address: Address,
    /// VLESS 服务器端口。
    pub server_port: Port,
    /// 可选 streamSettings（TLS/WS/gRPC/...）。None 走 raw TCP。
    pub stream_settings: Option<StreamSettings>,
    /// Flow 标识（如 `xtls-rprx-vision`）。空串表示无 flow。
    /// 对应 Go `infra/conf` outbound user 的 `flow` 字段。
    ///
    /// 配置面写 `xtls-rprx-vision-udp443` 时由 `crate::normalize_outbound_flow`
    /// 归一成本值（= `xtls-rprx-vision`）并把差异记进 [`Self::allow_udp443`]。
    pub flow: String,
    /// `flow` 曾带 `-udp443` 后缀（Go `proxy/vless/outbound/outbound.go:246-251`
    /// `allowUDP443`）：允许 UDP/443 通过（Go 侧随后转 mux 承载）。
    pub allow_udp443: bool,
    /// 加密方式（默认 `none`，对应 VLESS 无加密；其他值交给 encryption 层）。
    pub encryption: String,
    /// ENC 解析后参数（Go `infra/conf/vless.go:333-370` 出站 encryption 校验结果）。
    /// `None` 时按 `encryption == "none"` 处理；`Some` 时 make_dial_fn 在 dial 后
    ///     `立即执行 ENC 握手（`ClientInstance::handshake`）并用 `EncConnectionAdapter``
    /// 包裹。**目前 vless 配置 path 不传入**——留给 production 调用者显式配置；
    /// inbound 解码 users[].encryption 后通过 builder 注入。
    pub enc_params: Option<crate::encryption::ClientEncParams>,
    /// 用户 level（policy/stats 系统用）。
    pub level: u32,
    /// 用户 email（stats 系统标识用）。
    pub email: String,
    /// 账户级 Vision padding seed（对应 Go `MemoryAccount.Testseed`，json `testseed`）。
    /// 本地配置不上 wire；空/不足 4 元素时运行时用默认 `[900,500,900,256]` 兜底。
    pub testseed: Vec<u32>,
    /// 预连接数（对应 Go `Handler.testpre`，json `testpre`）。0 = 关闭。
    pub testpre: u32,
    /// Bridge 端反向代理注册表（对应 Go `Handler.reverse`，outbound.go:104-125）。
    ///
    /// `Some` = 本出站承担 reverse Bridge：拨到注册的 portal 域名（默认
    /// `v1.rvs.cool`、port 0）时按 `command=Rvs` 发出，返回的连接即
    /// bridge→portal 反向 carrier，由 reverse 服务（mux worker + monitor）接管，
    /// 不做普通目标透传。
    /// `None` = 普通出站：反向域名拨号显式报错，绝不静默当 TCP 处理。
    pub reverse: Option<Arc<crate::inbound::reverse::ReverseRegistry>>,
}

impl VlessOutboundConfig {
    /// 构造（raw TCP，无 streamSettings）。
    pub fn new(user_uuid: UUID, server_address: Address, server_port: Port) -> Self {
        Self {
            user_uuid,
            server_address,
            server_port,
            stream_settings: None,
            flow: String::new(),
            allow_udp443: false,
            encryption: "none".to_string(),
            enc_params: None,
            level: 0,
            testseed: Vec::new(),
            testpre: 0,
            reverse: None,
            email: String::new(),
        }
    }

    /// 指定 streamSettings（builder 风格）。
    ///
    /// `Some(ws_settings)` 后拨号走 ws transport；`None` 回退 raw TCP。
    #[must_use]
    pub fn with_stream_settings(mut self, settings: Option<StreamSettings>) -> Self {
        self.stream_settings = settings;
        self
    }

    /// 设置 flow（builder 风格）。
    ///
    /// 归一化规则单份住在 [`crate::normalize_outbound_flow`]：`xtls-rprx-vision-udp443`
    /// → 上 wire 的 [`crate::FLOW_XRV`] + `allow_udp443 = true`（Go
    /// outbound.go:246-251）。白名单外的值本 builder 原样保留（builder 无错误面），
    /// 由配置解析面拒启。
    #[must_use]
    pub fn with_flow(mut self, flow: impl Into<String>) -> Self {
        let flow = flow.into();
        match crate::normalize_outbound_flow(&flow) {
            Ok((wire, allow_udp443)) => {
                self.allow_udp443 = allow_udp443;
                self.flow = wire.to_string();
            },
            Err(_) => {
                self.allow_udp443 = false;
                self.flow = flow;
            },
        }
        self
    }

    /// 设置 encryption（builder 风格）。
    #[must_use]
    pub fn with_encryption(mut self, encryption: impl Into<String>) -> Self {
        self.encryption = encryption.into();
        self
    }

    /// 设置 ENC 解析参数（Go `infra/conf/vless.go` 出站 encryption 校验后传入）。
    ///
    /// 调用方需先用 [`crate::encryption::parse_client_encryption`] 把 raw 字符串
    /// 解析成 [`crate::encryption::ClientEncParams`]，再传入。设为 `None` 走明文。
    #[must_use]
    pub fn with_encryption_params(
        mut self,
        params: Option<crate::encryption::ClientEncParams>,
    ) -> Self {
        self.enc_params = params;
        self
    }

    /// 设置账户级 testseed（builder 风格，对应 Go outbound user `testseed`）。
    #[must_use]
    pub fn with_testseed(mut self, seed: Vec<u32>) -> Self {
        self.testseed = seed;
        self
    }

    /// 设置预连接数 testpre（builder 风格，对应 Go outbound settings `testpre`）。
    #[must_use]
    pub fn with_testpre(mut self, count: u32) -> Self {
        self.testpre = count;
        self
    }

    /// 设置 Bridge 端反向代理注册表（builder 风格，对应 Go outbound user
    /// `reverse.tag` 派生出的 `Handler.reverse`）。
    #[must_use]
    pub fn with_reverse(
        mut self,
        registry: Option<Arc<crate::inbound::reverse::ReverseRegistry>>,
    ) -> Self {
        self.reverse = registry;
        self
    }

    /// 设置用户 level（builder 风格）。
    #[must_use]
    pub fn with_level(mut self, level: u32) -> Self {
        self.level = level;
        self
    }

    #[must_use]
    pub fn with_email(mut self, email: impl Into<String>) -> Self {
        self.email = email.into();
        self
    }

    /// 服务器 Destination（TCP）。
    fn server_destination(&self) -> Destination {
        Destination::new(self.server_address.clone(), self.server_port, Network::TCP)
    }
}

/// ENC 握手（含拨号后全部缓存操作）总超时，对齐 Go SessionDefault
/// Handshake=60s（infra/conf/policy.go:130）。服务端黑洞（accept 后不读不回）
/// 时 handshake 内 read_exact 永久 Pending，60s 后本条拨号报错回收，不悬挂。
const ENC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

/// testpre 预连接池（对应 Go `outbound.Handler.preConns chan *ConnExpire`）。
///
/// 持有已拨到 VLESS 服务器、**尚未写请求头**的裸连接；消费方照常走 ENC 握手 +
/// 请求头（Go 语义：预连接只省 TCP dial，协议握手每条照做）。Go preConns 是
/// **无缓冲 chan**（outbound.go:161 `make(chan)`）：worker 拨号后 send 阻塞等
/// 消费者到场，空闲时 worker 停在 send 上零新拨号；条目时戳在 send 时生成，
/// 消费时检查过期（worker 排队延迟可致交付即过期）。
struct PreConns {
    ttl: Duration,
    tx: async_channel::Sender<(Box<dyn Connection>, Instant)>,
    rx: async_channel::Receiver<(Box<dyn Connection>, Instant)>,
}

impl PreConns {
    fn new(ttl: Duration) -> Self {
        // MPMC 有界通道（Go unbuffered chan 的 capacity=1 等价：缓冲 1 条 + 空闲
        // worker 各挂 1 条阻塞在 send，同样零新拨号）。tokio mpsc 的 Receiver 非
        // Sync，多消费者只能 `Mutex<Receiver>` 锁跨 recv().await，等待者被串行化。
        let (tx, rx) = async_channel::bounded(1);
        Self { ttl, tx, rx }
    }

    /// 入池：满则阻塞直到消费者腾位（Go worker 空闲时休息在此）。
    /// 消费端已全部下线（handler 释放）时返回 Err，worker 随之退出。
    // 713x6 台账：tokio 虚拟钟预算面——池条目时戳与 TTL 判定同钟族（pop 侧
    // `duration_since` 同源），禁换 std/Clock（713x6：tokio 一律不迁）；
    // `PreConns` 纯结构无 ctx 字段，改注入面需动 pub 通道类型契约。
    #[allow(
        clippy::disallowed_methods,
        reason = "tokio 虚拟钟预算面：条目时戳与消费侧 TTL 判定同钟族（713x6：tokio 一律不迁）"
    )]
    async fn push(
        &self,
        conn: Box<dyn Connection>,
    ) -> Result<(), async_channel::SendError<(Box<dyn Connection>, Instant)>> {
        self.tx.send((conn, Instant::now())).await
    }

    /// 取一条未过期预连接；过期条目丢弃后继续等（Go 消费循环
    /// `<-h.preConns` 同语义）。全部 worker 退出后返回 None → 调用方自拨。
    #[allow(
        clippy::disallowed_methods,
        reason = "tokio 虚拟钟预算面：与 push 侧条目时戳同钟族（713x6：tokio 一律不迁）"
    )]
    async fn pop(&self) -> Option<Box<dyn Connection>> {
        loop {
            let (conn, at) = self.rx.recv().await.ok()?;
            if Instant::now().duration_since(at) <= self.ttl {
                return Some(conn);
            }
        }
    }
}

/// testpre 预拨号 worker（对应 Go `initpre.Do` 起的 `testpre` 个 goroutine）：
/// 循环拨服务器 → 入池（池满阻塞等消费腾位，空闲零新拨号）→ sleep 200ms
/// （Go TODO: customize & randomize）。拨号失败记日志重试（Go LogWarning +
/// continue）。任务归调用方传入的 [`ComponentScope`] 托管（B6，bd t975：scope 由
/// dial 闭包自持、与 handler 同生命周期；闭包释放即 abort 在途拨号收摊，
/// 语义对齐原 push-Err 自退出；scope 不接 close，闸关不可达）。
fn spawn_preconn_workers(
    fx: &ComponentScope,
    config: Arc<VlessOutboundConfig>,
    pool: Arc<PreConns>,
    count: u32,
) {
    for _ in 0..count {
        let config = Arc::clone(&config);
        let pool = Arc::clone(&pool);
        if fx
            .spawn(async move {
                loop {
                    match dial_server_conn(&config).await {
                        Ok(conn) => {
                            if pool.push(conn).await.is_err() {
                                break; // handler 已释放，收摊
                            }
                        },
                        Err(e) => PRECONN_LOG.debug(format!("vless pre-connect failed error={e}")),
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            })
            .is_err()
        {
            break;
        }
    }
}

/// 仅拨到 VLESS 服务器（transport 层），不含 ENC/请求头/vision 包装。
async fn dial_server_conn(config: &VlessOutboundConfig) -> Result<Box<dyn Connection>, String> {
    let server_dest = config.server_destination();
    let sockopt = config.stream_settings.as_ref().map(|s| s.socket_options()).unwrap_or_default();
    // bd cjwc G6（Go proxy/vless/outbound/outbound.go:190）：连接级退避
    // ExponentialBackoff(5, 200)。preconn worker 与主路径共用本函数，均纯拨号，
    // 请求头在 dial 成功后才发送，环内无协议字节。
    xray_transport::retry::exponential_backoff(5, 200, || async {
        match &config.stream_settings {
            Some(s) => dial(&server_dest, s, &sockopt)
                .await
                .map_err(|e| format!("vless dial server ({}): {e}", s.protocol)),
            None => xray_transport::system_dialer::dial_system(&server_dest, &sockopt)
                .await
                .map_err(|e| format!("vless dial server (tcp): {e}")),
        }
    })
    .await
    .map_err(|e| format!("failed to find an available destination: {e}"))
}

type EstablishFn = Arc<
    dyn Fn(
            &Destination,
        ) -> Pin<Box<dyn Future<Output = Result<Box<dyn Connection>, String>> + Send>>
        + Send
        + Sync,
>;

/// 临期续票控制件（托管 scope + single-flight inflight）：两者同生命周期
/// （dial 闭包持有，handler 释放即随闭包丢弃并 abort 在途续票收摊），成对
/// 流转故收拢为一个参数对象。
#[derive(Clone)]
pub(crate) struct TicketRefreshCtl {
    /// 续票任务托管 scope（①类：寿命 = dial 闭包，与 preconn scope 同型）。
    pub(crate) fx: ComponentScope,
    /// single-flight 在飞标志：0 = 无在飞续票，1 = 已有（CAS 0→1 抢占）。
    pub(crate) inflight: Arc<AtomicUsize>,
}

/// 0-RTT 票据临期 single-flight 续票（拨号路径尾部调用）：缓存票剩余寿命
/// < TTL×10% 时，后台新建一条到同一 vless-enc 服务端的完整握手连接（只为换
/// 新票——票据由 [`ClientInstance::handshake_refresh`] 内部原子写缓存），成功
/// 即替换、失败静默放弃（下次拨号重试）。拨号热路径绝不等待（fire-and-forget）。
///
/// single-flight：`inflight` CAS 0→1，已有在飞续票则直接返回；任务收尾无条件
/// 复位（任务被 scope abort 时随 dial 闭包一起丢弃，无泄漏）。任务归 `fx`
/// 托管（①类：寿命 = dial 闭包，handler 释放即 abort 收摊，与 preconn scope
/// 同型）；spawn 拒发 typed 消费 + debug 留痕，不 panic（bd 4l6c6 同型）。
pub(crate) fn spawn_ticket_refresh_if_needed(
    client: Arc<crate::encryption::ClientInstance>,
    ctl: &TicketRefreshCtl,
    handshake_timeout: Duration,
    connect: impl FnOnce() -> Pin<Box<dyn Future<Output = Result<Box<dyn Connection>, String>> + Send>>
    + Send
    + 'static,
) {
    if !client.ticket_near_expiry() {
        return;
    }
    if ctl.inflight.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire).is_err() {
        return;
    }
    let inflight_task = Arc::clone(&ctl.inflight);
    let refreshed = ctl.fx.spawn(async move {
        let dial_and_handshake = async {
            let conn = connect().await?;
            client
                .handshake_refresh(conn)
                .await
                .map_err(|e| format!("vless enc refresh handshake: {e}"))
        };
        match Budget::tokio().deadline(handshake_timeout).timeout(dial_and_handshake).await {
            Ok(Ok(_)) => {
                TICKET_REFRESH_LOG.debug("vless enc: 0-RTT ticket refreshed in background");
            },
            Ok(Err(e)) => TICKET_REFRESH_LOG.debug(format!(
                "vless enc: background ticket refresh failed (retries on next dial) error={e}"
            )),
            Err(_) => TICKET_REFRESH_LOG
                .debug("vless enc: background ticket refresh timed out (retries on next dial)"),
        }
        inflight_task.store(0, Ordering::Release);
    });
    if refreshed.is_err() {
        ctl.inflight.store(0, Ordering::Release);
        TICKET_REFRESH_LOG.debug("vless enc: ticket refresh spawn rejected (retries on next dial)");
    }
}

/// 构造 VLESS 的 DialFn 闭包。
///
/// 闭包捕获 `Arc<VlessOutboundConfig>`，每次调用：
/// 1. dial 到 VLESS 服务器 → `Box<dyn Connection>`
/// 2. （配置 ENC 时）`ClientInstance::handshake` 包装为加密连接
/// 3. `encode_request_header` 写 VLESS 头（含目标地址）
/// 4. ENC 配置下再包一层 `EncRetryConn`：0-RTT 票据失效自动重拨一次
///
/// # Panics
///
/// 不会 panic；任何错误以 `Err(String)` 返回。
pub fn make_dial_fn(config: Arc<VlessOutboundConfig>) -> DialFn {
    make_dial_fn_with_handshake_timeout(config, ENC_HANDSHAKE_TIMEOUT)
}

/// VLESS 命令决策（对应 Go `proxy/vless/outbound/outbound.go:209-222`）。
///
/// 反向目标 = **reverse registry 注册的 portal 域名**（默认 `v1.rvs.cool`）。
/// 该拨号是 Bridge→Portal 的反向 carrier：命令为 `Rvs`，连接交给 reverse
/// 服务，不走普通目标透传。Go 用 `Network_Unknown` 标记该拨号；Rust 的
/// [`Network`] 没有 Unknown 变体，故按 Go bridge 的拨号形态等价识别——
/// 域名命中 registry + `port == 0`（Go `bridge.go:118-122`
/// `Destination{Domain, Port: 0}`，Rust `xray-app-reverse` 的
/// `BridgeWorker::new` 同形）。
///
/// 错误（都禁止静默按 TCP 发）：
/// - 反向域名但本出站未装配 reverse → 显式配置错误；
/// - 反向域名带非 0 端口（前向请求撞内部域名）→ `nice try baby`（同 Go）。
fn outbound_command(
    config: &VlessOutboundConfig,
    dest: &Destination,
) -> Result<VlessCommand, String> {
    let domain = dest.address().as_domain();
    // Go mux client 的 carrier 请求恒发 Mux command（outbound.go:127）；Go 26.12.22
    // xdrive 入站显式要求 Mux/Rvs（inbound.go:563），TCP + v1.mux.cool 会被拒。
    if !dest.is_udp() && domain == VlessCommand::Mux.fixed_domain() {
        return Ok(VlessCommand::Mux);
    }
    let registered =
        config.reverse.as_ref().is_some_and(|reg| domain.is_some_and(|d| reg.contains_domain(d)));
    if !registered && domain != Some(crate::RVS_DOMAIN) {
        return Ok(if dest.is_udp() { VlessCommand::Udp } else { VlessCommand::Tcp });
    }
    // 走到这里必然是反向域名：前向请求撞内部域名（带真实端口）按 Go 拒。
    if dest.port().value() != 0 {
        return Err("nice try baby".to_string());
    }
    if !registered {
        return Err(format!(
            "vless reverse: dialing {} needs a reverse proxy config on this outbound (VLESS user \
             \"reverse\")",
            crate::RVS_DOMAIN
        ));
    }
    Ok(VlessCommand::Rvs)
}

/// 显式指定 ENC 握手超时（测试注入短超时；生产走 [`make_dial_fn`] 的 60s 缺省）。
pub fn make_dial_fn_with_handshake_timeout(
    config: Arc<VlessOutboundConfig>,
    handshake_timeout: Duration,
) -> DialFn {
    // ENC 客户端实例 Handler 级共享（对齐 Go outbound.go:94 `handler.encryption`
    // 是 Handler 字段）：跨连接持有 0-RTT pfs_key/ticket/expire 缓存。缓存本身
    // 是内部 parking_lot RwLock（读写均瞬时），handshake(&self) 锁内无 IO——
    // 对齐 Go client.go 锁粒度（RWMutex 只在读写缓存瞬间持有），无外层互斥。
    let enc_client: Option<Arc<crate::encryption::ClientInstance>> =
        config.enc_params.as_ref().map(|enc| {
            use crate::encryption::ClientInstance;
            let mut client = ClientInstance::new();
            // init 仅在 padding 解析失败时出错；ClientEncParams 已按 Go 规则校验
            // 格式。失败时 keys 为空 → 后续 handshake 显式报 "no nfs_pkeys initialized"。
            let _ = client.init(enc.keys.clone(), enc.xor_mode, enc.seconds, &enc.padding);
            Arc::new(client)
        });
    let establish: EstablishFn = {
        let config = Arc::clone(&config);
        // testpre 预连接（Go `testpre > 0 && reverse == nil`，outbound.go:163）：
        // 反向 Bridge 出站不建预连接池。首次拨号时才起 worker（对齐 Go
        // initpre.Do 惰性初始化）。
        let pre_conns = (config.testpre > 0 && config.reverse.is_none())
            .then(|| Arc::new(PreConns::new(Duration::from_secs(120))));
        let preconn_once = Arc::new(std::sync::Once::new());
        // B6（bd t975）：preconn worker 托管 scope——闭包自持（与 dial fn 同生命
        // 周期，handler 释放即随闭包丢弃并 abort 在途拨号收摊）；拒发（bd 4l6c6）
        // 走 typed 消费 + 留痕计数，不 panic。
        let preconn_fx = ComponentScope::new("xray_proxy_vless::preconn");
        // 临期续票 single-flight 件（与 dial 闭包同生命周期：handler 释放即
        // 随闭包丢弃并 abort 在途续票收摊，与 preconn_fx 同型）。
        let refresh_ctl = TicketRefreshCtl {
            fx: ComponentScope::new("xray_proxy_vless::ticket_refresh"),
            inflight: Arc::new(AtomicUsize::new(0)),
        };
        Arc::new(move |dest: &Destination| {
            let config = Arc::clone(&config);
            let enc_client = enc_client.clone();
            let pre_conns = pre_conns.clone();
            let preconn_once = Arc::clone(&preconn_once);
            let preconn_fx = preconn_fx.clone();
            let refresh_ctl = refresh_ctl.clone();
            // 命令决策先于拨号：反向域名未装配 reverse / 非法端口在此报错，不开 socket。
            let command = outbound_command(&config, dest);
            let target = dest.clone();
            Box::pin(async move {
                let command = command?;
                if let Some(pool) = pre_conns.as_ref() {
                    let pool = Arc::clone(pool);
                    let cfg = Arc::clone(&config);
                    let count = cfg.testpre;
                    let fx_workers = preconn_fx.clone();
                    preconn_once
                        .call_once(move || spawn_preconn_workers(&fx_workers, cfg, pool, count));
                }
                establish_conn(
                    config,
                    enc_client,
                    pre_conns,
                    command,
                    target,
                    handshake_timeout,
                    refresh_ctl,
                )
                .await
            })
        })
    };
    if config.enc_params.is_none() {
        // 无 ENC：不存在票据失效路径，直接返回（不包重试层）。
        return Arc::new(move |dest: &Destination| establish(dest));
    }
    Arc::new(move |dest: &Destination| {
        let establish = Arc::clone(&establish);
        let dest = dest.clone();
        Box::pin(async move {
            let conn = establish(&dest).await?;
            Ok(Box::new(EncRetryConn::new(conn, establish, dest)) as Box<dyn Connection>)
        })
    })
}

/// 建立一条完整 VLESS 出站连接：dial → （可选 ENC 握手，带超时）→ 请求头 →
/// 响应头消费推迟 → （可选 vision 包装）。
async fn establish_conn(
    config: Arc<VlessOutboundConfig>,
    enc_client: Option<Arc<crate::encryption::ClientInstance>>,
    pre_conns: Option<Arc<PreConns>>,
    command: VlessCommand,
    target: Destination,
    handshake_timeout: std::time::Duration,
    refresh_ctl: TicketRefreshCtl,
) -> Result<Box<dyn Connection>, String> {
    let target_addr = target.address().clone();
    let target_port = target.port();
    // Go outbound.go:246-258 + 303-306：XRV 的 UDP 一律转 mux 承载
    // （命令= Mux、地址固定 `v1.mux.cool`、端口 666）；`-udp443` 只是「放行
    // UDP/443」的配置门，不是「不走 mux」。UDP/443 的拒绝在请求头之前发生
    // （Go 同序：拒了就不建 mux）；error 文本与 DialBridge 的 DropUDP 排水路径
    // 共用同一常量（5d8b2023）。
    let udp_via_mux = command == VlessCommand::Udp && config.flow == crate::FLOW_XRV;
    if udp_via_mux
        && !config.allow_udp443
        && crate::encryption::vision::is_udp443(target_port.value(), true)
    {
        return Err(xray_app_dispatcher::drop_udp::XTLS_REJECTED_UDP443.to_string());
    }
    // 1. 取连接：testpre 池命中（免 TCP 握手）→ 用预连接。Go testpre>0 时
    //    消费端阻塞等池（outbound.go:174-183 `<-h.preConns`），从不自拨； worker 与消费者同
    //    runtime，await 让出即互不阻塞。pop 返回 None 仅在 pool 的 Sender
    //    全部释放时类型上可能（消费期间 pool 由闭包 持有不会发生），分支保留作防御兜底。
    let mut conn: Box<dyn Connection> = match pre_conns.as_ref() {
        Some(p) => match p.pop().await {
            Some(c) => c,
            None => dial_server_conn(&config).await?,
        },
        None => dial_server_conn(&config).await?,
    };

    // 2a. VLESS ENC 握手（仅当 config.enc_params 已注入时执行）。
    //     对齐 Go `proxy/vless/outbound/outbound.go:211-216`：dial 之后、写请求头
    //     之前执行 `h.encryption.Handshake(conn)`，用加密层 (CommonConn/XorConn)
    //     包装原始连接。timeout 包裹全程：服务端黑洞（accept 后不回握手响应）
    //     时本条拨号超时报错，连接不悬挂。
    // DIRECT 之后的明文透传指令（bd tgf3v）：ENC 组合才建。装到 ENC 层（供其停止
    // 帧化）+ vision 层（在既有 DIRECT 点翻转），两侧各持一个 Arc 克隆。
    let splice_directives = config
        .enc_params
        .as_ref()
        .map(|_| std::sync::Arc::new(crate::encryption::SpliceDirectives::default()));
    if let Some(client) = enc_client.as_ref() {
        // 读批窗口（bd 64wlg）：ENC 层下面就是传输连接（TLS 等）；握手泛型不约束
        // Connection，装箱前先取号交 CommonConn，经 EncryptionConn::tls_readbuf_size
        // → EncConnectionAdapter → 桥层读器按窗建（缺省 0 = 池化 8KiB）。
        let readbuf = conn.tls_readbuf_size();
        let mut enc_conn = match Budget::tokio()
            .deadline(handshake_timeout)
            .timeout(client.handshake_with_readbuf(conn, readbuf))
            .await
        {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => return Err(format!("vless enc handshake: {e}")),
            Err(_) => {
                return Err(format!(
                    "vless enc handshake timeout after {handshake_timeout:?}: server unresponsive"
                ));
            },
        };
        if let Some(directives) = splice_directives.as_ref() {
            enc_conn.set_splice_directives(std::sync::Arc::clone(directives));
        }
        conn = Box::new(crate::encryption::EncConnectionAdapter::new(enc_conn));
    }

    // 2. 写 VLESS 请求头（version + uuid + addons + command + target addr/port）
    // addons.flow 从 config 取（bd vxk）：flow=xtls-rprx-vision 时服务端启用 Vision。
    // command 由 [`outbound_command`] 决策（UDP/反向 Rvs/TCP，Go outbound.go:209-222）；
    // Mux/Rvs 携带固定域名，不写 address/port（`needs_address`）。
    let mut addons = empty_addons();
    addons.flow = config.flow.clone();
    // mux 承载的 UDP（Go outbound.go:303-306 同一处改写）：命令换 Mux，wire 上
    // 不写 address/port（解码端补 `v1.mux.cool`），真实目标随 mux 帧走。
    let command = if udp_via_mux { VlessCommand::Mux } else { command };
    let (address, port) = if command.needs_address() {
        (Some(&target_addr), Some(target_port.value()))
    } else {
        (None, None)
    };
    encode_request_header(&mut conn, VERSION, &config.user_uuid, command, address, port, &addons)
        .await
        .map_err(|e| format!("vless encode header: {e}"))?;

    // 2b. 响应头消费推迟到读路径（对齐 Go postRequest/getResponse 并发时序：
    //     Go 服务端响应头经 BufferedWriter SetFlushNext 缓冲到首个下行数据
    //     才 flush；dial 阶段同步等待会让上行首包发不出去 → 双向互等 →
    //     服务端超时断开。vision 首块 uuid padding 尤甚，见 #9/#15/#32）。
    conn = Box::new(crate::encoding::client::ResponseHeaderReader::new(conn, VERSION));
    // 3. flow=xtls-rprx-vision：请求头写出后即包装 VisionConn（padding 从业务数据
    //    开始，首块携带本账号 uuid）。判据只取 flow：Go outbound.go:379-380 与 inbound.go:605-613
    //    对 XRV 都无条件包 vision，与 encryption 无关；曾按 `encryption == "none"` 跳过该层 → 下行
    //    vision 块头泄漏到应用层（bd ci3uy）。
    if config.flow == crate::FLOW_XRV {
        let uuid_bytes = config.user_uuid.as_bytes().to_vec();
        // testseed：账户本地 padding 参数注入（对应 Go EncodeBodyAddons →
        // NewVisionWriter(account.Testseed)；不上 wire，len<4 时 builder 内兜底默认）。
        let mut vision = VisionConn::new(conn, uuid_bytes).with_padding_seed(&config.testseed);
        if let Some(directives) = splice_directives.clone() {
            vision = vision.with_splice_directives(directives);
        }
        // Go 行为：postRequest 等 500ms 拿首块 client data,若拿不到就手动
        // 发一个空 content 的 padding 块（mb[0]=nil → VisionWriter 强制
        // XtlsPadding(None, CommandPaddingContinue) → 首块只有 uuid + 随机
        // padding,不带 client data）。Rust bridge 双向并发是立刻有 client
        // data,如果直接发首块 padding 会把 client data 当 content 一起塞进
        // uuid 块,导致 server VisionReader 解析失败 → 双向 Alert。
        // 修复:dispatcher 显式调 write_uuid_only_padding 先发 uuid-only
        // padding 块,后续 chunk 才进 vision content。
        vision
            .write_uuid_only_padding()
            .await
            .map_err(|e| format!("vless vision pre-padding: {e}"))?;
        conn = Box::new(vision);
    } else if command != VlessCommand::Mux {
        // 写聚合（bd lqvkk）：非 vision 请求帧写攒批到 32KiB/次。vision 的
        // DIRECT 裸写通道与聚合积压乱序不兼容（红线），vision 臂不 wrap。
        // env 门 XRAY_WRITE_AGG=0 关闭（对照测量）。响应头延迟读的时序由
        // ResponseHeaderReader 首读前的 poll_flush 承接（其 poll_read 头
        // 消费前把挂起写推到 wire，含聚合壳积压）。
        // **Mux 命令排除**：carrier 连接不聚合（vless_mux 死锁缺口；mux 走
        // 自身帧批 #1093）——Mux 在 udp_via_mux 改写后已并入 command 变量。
        conn = xray_transport::writeagg::wrap_conn(conn);
    }

    // UDP：长度前缀分帧（Go EncodeBodyAddons UDP → MultiLengthPacketWriter /
    // DecodeBodyAddons UDP → LengthPacketReader）。write 边界≈packet 边界，
    // read 剥 2B BE 前缀——inbound `handle_udp_relay` 消费同一 wire 格式。
    // wire 侧同时做 XUDP 帧 ↔ 裸载荷转换（bd t0ls1，目标 = 请求头目标）。
    //
    // mux 承载的 UDP **不**经此层：mux 帧线格式与 XUDP 帧逐字节同构
    // （`[2B len][2B sid][status][opt][?net+addr][2B dataLen][data]`，Go
    // `common/xudp.PacketWriter` 就是往 mux 会话里写 XUDP 帧），而本层输入的
    // link 表示正是 XUDP 帧 ⇒ 直接透传（Go 的 PacketWriter/Reader 在此处是恒等
    // 变换，因为它拿到的 link 是裸载荷）。
    if command == VlessCommand::Udp {
        conn = Box::new(VlessUdpFramedConn::new(
            conn,
            Destination::udp(target_addr.clone(), target_port),
        ));
    }
    // 临期续票（fire-and-forget，见 [`spawn_ticket_refresh_if_needed`]）：
    // 0-RTT 命中且缓存票进入临期窗口（剩余 < TTL×10%）→ 后台换新票；完整
    // 握手路径缓存刚刷新必然 fresh，检查即返回。连接同 [`dial_server_conn`]
    // 拨向同一 vless-enc 服务端。
    if let Some(client) = enc_client.as_ref() {
        let connect = {
            let config = Arc::clone(&config);
            move || {
                let config = Arc::clone(&config);
                Box::pin(async move { dial_server_conn(&config).await })
                    as Pin<Box<dyn Future<Output = Result<Box<dyn Connection>, String>> + Send>>
            }
        };
        spawn_ticket_refresh_if_needed(
            Arc::clone(client),
            &refresh_ctl,
            handshake_timeout,
            connect,
        );
    }
    // conn 现在是 "已握手完成的 TCP"，bridge_link_with_stream 直接用
    Ok(conn)
}

/// VLESS UDP 长度前缀分帧连接的共用实现（[`XudpWireConn`]）：wire 帧格式
/// `[2B BE len][裸载荷]`，见 `xray-app-dispatcher::udp_session`。
type VlessUdpFramedConn = XudpWireConn<Box<dyn Connection>>;

/// 判断错误是否为 0-RTT 票据拒绝（[`crate::encryption::TICKET_REJECTED_MSG`]）。
fn is_ticket_rejected(e: &io::Error) -> bool {
    e.to_string().contains(crate::encryption::TICKET_REJECTED_MSG)
}

/// ENC 0-RTT 票据失效自动恢复连接：首读遇票据拒绝专用错误时，重新执行一次
/// 完整拨号（新 TCP + 1-RTT 握手 + 新请求头，`establish` 内已由 CommonConn
/// 清空失效缓存）并重放读。仅失效路径多一次 dial，happy path 零开销。
/// 写路径不重试：业务写重放有数据完整性风险，失败照旧上抛。
struct EncRetryConn {
    inner: Box<dyn Connection>,
    establish: EstablishFn,
    dest: Destination,
    retried: bool,
    /// Mutex 包装只为 Sync（Connection 要求）：poll 单线程独占，锁无竞争。
    #[allow(clippy::type_complexity)]
    // 重连 future 完整类型即业务语义，抽 type alias 反而更晦涩
    reconnecting: parking_lot::Mutex<
        Option<Pin<Box<dyn Future<Output = Result<Box<dyn Connection>, String>> + Send>>>,
    >,
}

impl EncRetryConn {
    fn new(inner: Box<dyn Connection>, establish: EstablishFn, dest: Destination) -> Self {
        Self { inner, establish, dest, retried: false, reconnecting: parking_lot::Mutex::new(None) }
    }
}

impl AsyncRead for EncRetryConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            {
                let mut slot = this.reconnecting.lock();
                if let Some(fut) = slot.as_mut() {
                    match fut.as_mut().poll(cx) {
                        Poll::Ready(Ok(conn)) => {
                            this.inner = conn;
                            *slot = None;
                            this.retried = true;
                        },
                        Poll::Ready(Err(e)) => {
                            *slot = None;
                            this.retried = true;
                            return Poll::Ready(Err(io::Error::other(format!(
                                "vless enc retry dial: {e}"
                            ))));
                        },
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }
            match Pin::new(&mut *this.inner).poll_read(cx, buf) {
                Poll::Ready(Err(e)) if !this.retried && is_ticket_rejected(&e) => {
                    *this.reconnecting.lock() = Some((this.establish)(&this.dest));
                    continue;
                },
                r => return r,
            }
        }
    }
}

impl AsyncWrite for EncRetryConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        // bd 3qcfi：vision_enc 出站最外层是 EncRetryConn(VisionConn(...))，
        // 不转发则 bridge write_all_mb 逐 Buffer 写（整批判定被拆两次进入）。
        Pin::new(&mut *self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner).poll_shutdown(cx)
    }
}

impl Connection for EncRetryConn {
    fn remote_addr(&self) -> io::Result<Option<SocketAddr>> {
        self.inner.remote_addr()
    }

    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        self.inner.local_addr()
    }

    fn tls_readbuf_size(&self) -> usize {
        // F3：出站最外层透传 TLS 栈信号到桥层。
        self.inner.tls_readbuf_size()
    }
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use xray_common::{net::address::Address, uuid::UUID};

    use super::*;

    /// bd cjwc G6（Go outbound.go:190）：dial 拒绝退避 5 次。dial_system 带内部
    /// 16s connect timeout 污染虚拟时钟 → 真实时钟断言 sleep 阶梯下界
    /// （末次失败不再延迟：0+200+400+600=1200ms）+ 最终返回错误。
    ///
    /// 目标端口取 0（**永不可占用**：`bind(0)` 的语义是「分配临时端口」，没有
    /// 任何 socket 能 listen 在 0 上），不用「绑定后立即释放的临时端口」——bd
    /// u4n98：释放的端口在 1.2s 重试窗内可被并发用例/进程重新绑定（Linux 端口
    /// rover 顺序分配；实测 4 线程并发 `bind(0)`，50 ms 窗口命中释放端口的比例
    /// 3%），一旦被监听则 connect 成功、`dial_server_conn` 返回 Ok ⇒ 假红（现场
    /// 红行是 `dial to closed listener must fail`，错误文本为空即 r=Ok）。
    #[tokio::test]
    async fn dial_server_conn_backs_off_five_times() {
        let cfg = VlessOutboundConfig::new(
            UUID::new(),
            Address::IPv4(std::net::Ipv4Addr::LOCALHOST),
            Port::new(0),
        );
        let start = std::time::Instant::now();
        // 兜底（真挂死能被发现）：上界取产品自身的重试最坏值——5 次尝试各受
        // sysdial 的 DEFAULT_DIAL_TIMEOUT(16s) 约束，加 1200ms 阶梯；超时即判
        // 挂死，用例失败而不是把 CI 作业拖到 timeout-minutes。这里刻意不设
        // 「贴近期望值」的墙钟上界：停顿/高负载把 1.2s 拉长任意倍数是环境噪声，
        // 拿它当缺陷信号只会制造假红。
        let r = tokio::time::timeout(std::time::Duration::from_secs(90), dial_server_conn(&cfg))
            .await
            .expect("dial_server_conn hung: 5 × 16s dial timeout + 1200ms ladder exhausted");
        let elapsed = start.elapsed();

        assert!(r.is_err(), "dial to port 0 must fail: {}", r.err().unwrap_or_default());
        assert!(
            elapsed >= std::time::Duration::from_millis(1200),
            "5 attempts need the 1200ms backoff ladder, got {elapsed:?}"
        );
    }

    /// 构造一帧 XUDP（link 侧表示）：`[meta][2B len][payload]`。
    fn xudp_frame(payload: &[u8]) -> Vec<u8> {
        let mut f = Vec::new();
        xray_xudp::packet::FrameMetadata::new_udp(
            Address::from_ipv4_bytes([8, 8, 8, 8]),
            Port::new(53),
            [3u8; 8],
        )
        .write_to(&mut f)
        .unwrap();
        f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    /// 把一段字节流里的 XUDP 帧全部拆出载荷（断言 link 侧表示）。
    fn decode_xudp(payload: &[u8]) -> Vec<Vec<u8>> {
        use std::io::Cursor;
        let mut cursor = Cursor::new(payload);
        let mut pr = xray_xudp::packet::PacketReader::new(&mut cursor);
        let mut got = Vec::new();
        while let Ok(Some(pkt)) = pr.read_packet() {
            got.push(pkt.data().to_vec());
        }
        got
    }

    /// VLESS UDP 分帧（bd 1wq8 / t0ls1）：link 侧 XUDP 帧 → wire 裸载荷
    /// `[2B BE len][payload]`；读侧 wire 裸载荷 → link 侧 XUDP 帧。
    #[tokio::test]
    async fn vless_udp_framed_conn_roundtrip() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dest =
            Destination::new(Address::from_ipv4_bytes([8, 8, 8, 8]), Port::new(53), Network::UDP);
        let (client_side, mut server_side) = tokio::io::duplex(8192);
        let mut framed = VlessUdpFramedConn::new(
            Box::new(xray_transport::connection::DuplexConnection::new(client_side)),
            dest.clone(),
        );

        let p1 = b"hello".to_vec();
        let p2 = vec![7u8; 300];
        framed.write_all(&xudp_frame(&p1)).await.unwrap();
        framed.write_all(&xudp_frame(&p2)).await.unwrap();
        framed.flush().await.unwrap();

        // wire 断言：每帧 [2B BE len][裸载荷]（**不带** XUDP 帧头），帧间无分隔
        framed.shutdown().await.unwrap();
        let mut wire = Vec::new();
        server_side.read_to_end(&mut wire).await.unwrap();
        let mut off = 0usize;
        for p in [&p1, &p2] {
            let len = u16::from_be_bytes([wire[off], wire[off + 1]]) as usize;
            assert_eq!(len, p.len());
            assert_eq!(&wire[off + 2..off + 2 + len], &p[..]);
            off += 2 + len;
        }
        assert_eq!(off, wire.len(), "no trailing bytes");

        // 读侧：wire 裸载荷喂回，read 交付 link 侧 XUDP 帧
        let (mut feed_tx, feed_rx) = tokio::io::duplex(8192);
        let mut reader = VlessUdpFramedConn::new(
            Box::new(xray_transport::connection::DuplexConnection::new(feed_rx)),
            dest,
        );
        feed_tx.write_all(&wire).await.unwrap();
        feed_tx.shutdown().await.unwrap();

        let mut got = Vec::new();
        reader.read_to_end(&mut got).await.unwrap();
        assert_eq!(decode_xudp(&got), vec![p1, p2], "读侧必须交付 XUDP 帧且载荷逐字节一致");
    }

    #[test]
    fn outbound_command_maps_mux_carrier_to_mux() {
        let cfg = VlessOutboundConfig::new(
            UUID::new(),
            Address::from_ipv4_bytes([127, 0, 0, 1]),
            Port::new(443),
        );
        let mux_dest =
            Destination::new(Address::new_domain("v1.mux.cool"), Port::new(9527), Network::TCP);
        assert_eq!(outbound_command(&cfg, &mux_dest).unwrap(), VlessCommand::Mux);
        let tcp_dest =
            Destination::new(Address::new_domain("example.com"), Port::new(443), Network::TCP);
        assert_eq!(outbound_command(&cfg, &tcp_dest).unwrap(), VlessCommand::Tcp);
    }

    /// XRV flow + UDP：转 mux 承载（Go outbound.go:303-306）——请求头命令改
    /// `Mux`（wire 上不写 addr/port，服务端解码补 `v1.mux.cool`）。
    ///
    /// 帧透传面由端到端用例覆盖（`xray-core` `integration_vless_xrv_udp_over_mux`
    /// + Go 互通台），此处只钉 wire 形态：真实目标（8.8.8.8:53）**不**进请求头。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    async fn make_dial_fn_xrv_udp_encodes_mux_command() {
        use tokio::net::TcpListener;
        use xray_proto::xray::proxy::vless::Account as ProtoAccount;

        use crate::{
            MemoryAccount, MemoryUser, MemoryValidator, Validator as _,
            encoding::server::decode_request_header,
        };

        let test_uuid = UUID::parse("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let validator = MemoryValidator::new();
        let mut proto_account = ProtoAccount::default();
        proto_account.id = "b831381d-6324-4d53-ad4f-8cda48b30811".to_string();
        let account = MemoryAccount::from_proto_account(&proto_account).unwrap();
        validator.add(MemoryUser::new("u", 0, account)).unwrap();

        let server = xray_common::testing::spawn("make-dial-fn-xrv-udp-mux", async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let decoded =
                decode_request_header(false, &mut None, &mut sock, &validator).await.unwrap();
            crate::encoding::server::encode_response_header(&mut sock, VERSION, &empty_addons())
                .await
                .unwrap();
            (
                decoded.command,
                decoded.address.map(|a| a.to_string()),
                decoded.port,
                decoded.addons.flow,
            )
        });

        let cfg = Arc::new(
            VlessOutboundConfig::new(
                test_uuid,
                Address::from_ipv4_bytes([127, 0, 0, 1]),
                Port::new(addr.port()),
            )
            .with_flow(crate::FLOW_XRV),
        );
        let dial = make_dial_fn(cfg);
        let dest =
            Destination::new(Address::from_ipv4_bytes([8, 8, 8, 8]), Port::new(53), Network::UDP);
        let _conn = dial(&dest).await.expect("XRV+UDP must dial (mux 承载)");

        let (command, address, port, flow) = server.await.unwrap();
        assert_eq!(command, VlessCommand::Mux, "XRV+UDP 必须发 Mux 命令（Go outbound.go:303-306）");
        assert_eq!(address.as_deref(), Some("v1.mux.cool"), "Mux 命令的服务端解码地址");
        assert_eq!(port, None, "Mux 命令 wire 上不写 port（真实目标只随帧走）");
        assert_eq!(flow, crate::FLOW_XRV);
    }

    /// UDP/443 且未配 `-udp443`：请求头之前拒（Go outbound.go:253-254）。
    #[tokio::test]
    async fn establish_conn_rejects_udp443_without_allow() {
        let cfg = Arc::new(
            VlessOutboundConfig::new(
                UUID::new(),
                Address::from_ipv4_bytes([127, 0, 0, 1]),
                Port::new(443),
            )
            .with_flow(crate::FLOW_XRV),
        );
        let err = match establish_conn(
            cfg,
            None,
            None,
            VlessCommand::Udp,
            Destination::udp(Address::from_ipv4_bytes([8, 8, 8, 8]), Port::new(443)),
            std::time::Duration::from_secs(1),
            TicketRefreshCtl {
                fx: ComponentScope::new("xray_proxy_vless::ticket_refresh-test"),
                inflight: Arc::new(AtomicUsize::new(0)),
            },
        )
        .await
        {
            Err(e) => e,
            Ok(_) => panic!("UDP/443 without -udp443 must be rejected"),
        };
        assert_eq!(
            err,
            xray_app_dispatcher::drop_udp::XTLS_REJECTED_UDP443,
            "DialBridge 按该常量触发 DropUDP 排水（Go 5d8b2023）"
        );
    }

    /// 读一个 Vision padding 块：`[uuid(16, 仅首块)][command(1)][content_len(2 BE)]
    /// [padding_len(2 BE)][content][padding]`。`has_uuid` = 首块（带 uuid 前缀）。
    /// 返回 (uuid, command, content, padding_len)。
    async fn read_vision_block(
        sock: &mut tokio::net::TcpStream,
        has_uuid: bool,
    ) -> (Option<Vec<u8>>, u8, Vec<u8>, usize) {
        use tokio::io::AsyncReadExt;
        let mut hdr = vec![0u8; if has_uuid { 21 } else { 5 }];
        sock.read_exact(&mut hdr).await.unwrap();
        let (uuid, off) = if has_uuid { (Some(hdr[..16].to_vec()), 16) } else { (None, 0) };
        let content_len = ((hdr[off + 1] as usize) << 8) | hdr[off + 2] as usize;
        let pad_len = ((hdr[off + 3] as usize) << 8) | hdr[off + 4] as usize;
        let mut content = vec![0u8; content_len];
        sock.read_exact(&mut content).await.unwrap();
        let mut pad = vec![0u8; pad_len];
        sock.read_exact(&mut pad).await.unwrap();
        (uuid, hdr[off], content, pad_len)
    }

    #[test]
    fn config_server_destination_roundtrip() {
        let uuid = UUID::new();
        let cfg = VlessOutboundConfig::new(
            uuid,
            Address::from_ipv4_bytes([127, 0, 0, 1]),
            Port::new(443),
        );
        let dest = cfg.server_destination();
        assert!(dest.is_tcp());
        assert_eq!(dest.port(), Port::new(443));
    }

    #[test]
    fn make_dial_fn_returns_arc_closure() {
        // 仅验证构造不 panic + Arc 计数正确
        let uuid = UUID::new();
        let cfg = Arc::new(VlessOutboundConfig::new(
            uuid,
            Address::new_domain("example.com"),
            Port::new(443),
        ));
        let _dial = make_dial_fn(Arc::clone(&cfg));
        assert_eq!(Arc::strong_count(&cfg), 2);
    }

    /// flow 字段上线验证：config.flow 经 make_dial_fn 写入请求头 addons.flow，
    /// 服务端 decode_request_header 应读到 xtls-rprx-vision。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    async fn make_dial_fn_sends_flow_in_request_header() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        use xray_proto::xray::proxy::vless::Account as ProtoAccount;

        use crate::{
            MemoryAccount, MemoryUser, MemoryValidator, Validator as _,
            encoding::server::decode_request_header,
        };

        let test_uuid = UUID::parse("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap();

        // fake VLESS server：decode 请求头 → 断言 flow → 回响应头
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let validator = MemoryValidator::new();
        let mut proto_account = ProtoAccount::default();
        proto_account.id = "b831381d-6324-4d53-ad4f-8cda48b30811".to_string();
        let account = MemoryAccount::from_proto_account(&proto_account).unwrap();
        validator.add(MemoryUser::new("u", 0, account)).unwrap();

        let server = xray_common::testing::spawn(
            "make-dial-fn-sends-flow-in-request-header-accept",
            async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let decoded =
                    decode_request_header(false, &mut None, &mut sock, &validator).await.unwrap();
                // 回响应头（version + addon_len）
                crate::encoding::server::encode_response_header(
                    &mut sock,
                    VERSION,
                    &empty_addons(),
                )
                .await
                .unwrap();
                // drain 剩余（如果有）
                let mut buf = [0u8; 64];
                let _ = sock.read(&mut buf).await;
                decoded.addons.flow
            },
        );

        // client：make_dial_fn（flow=xtls-rprx-vision）
        let cfg = Arc::new(
            VlessOutboundConfig::new(
                test_uuid,
                Address::from_ipv4_bytes([127, 0, 0, 1]),
                Port::new(addr.port()),
            )
            .with_flow("xtls-rprx-vision"),
        );
        let dial = make_dial_fn(cfg);
        let dest = Destination::tcp(Address::new_domain("target.example.com"), Port::new(80));
        let mut conn = dial(&dest).await.expect("dial should succeed");
        let _ = conn.write_all(b"x").await; // 触发服务端 drain

        let flow = server.await.unwrap();
        assert_eq!(flow, "xtls-rprx-vision", "flow must reach server request header");
    }

    /// k873k G-2：`flow: "xtls-rprx-vision-udp443"` 是 Go 合法配置（`infra/conf/
    /// vless.go:331`），必须能拨通，且**上 wire 的 flow 被截成 XRV**
    /// （`proxy/vless/outbound/outbound.go:250` `Flow[:16]`）＋ `allow_udp443` 置位。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    async fn make_dial_fn_accepts_flow_udp443_and_truncates_on_wire() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        use xray_proto::xray::proxy::vless::Account as ProtoAccount;

        use crate::{
            MemoryAccount, MemoryUser, MemoryValidator, Validator as _,
            encoding::server::decode_request_header,
        };

        let test_uuid = UUID::parse("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let validator = MemoryValidator::new();
        let mut proto_account = ProtoAccount::default();
        proto_account.id = "b831381d-6324-4d53-ad4f-8cda48b30811".to_string();
        let account = MemoryAccount::from_proto_account(&proto_account).unwrap();
        validator.add(MemoryUser::new("u", 0, account)).unwrap();

        let server = xray_common::testing::spawn("make-dial-fn-udp443-flow", async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let decoded =
                decode_request_header(false, &mut None, &mut sock, &validator).await.unwrap();
            crate::encoding::server::encode_response_header(&mut sock, VERSION, &empty_addons())
                .await
                .unwrap();
            let mut buf = [0u8; 64];
            let _ = sock.read(&mut buf).await;
            decoded.addons.flow
        });

        let cfg = Arc::new(
            VlessOutboundConfig::new(
                test_uuid,
                Address::from_ipv4_bytes([127, 0, 0, 1]),
                Port::new(addr.port()),
            )
            .with_flow(crate::FLOW_XRV_UDP443),
        );
        assert!(cfg.allow_udp443, "-udp443 记进 allow_udp443");
        assert_eq!(cfg.flow, crate::FLOW_XRV, "配置内存态即归一为 XRV");
        let dial = make_dial_fn(cfg);
        let dest = Destination::tcp(Address::new_domain("target.example.com"), Port::new(80));
        let mut conn = dial(&dest).await.expect("Go 合法 flow 必须能拨通");
        let _ = conn.write_all(b"x").await;

        assert_eq!(
            server.await.unwrap(),
            crate::FLOW_XRV,
            "wire 上的 flow 必须是截断后的 XRV（Go outbound.go:250）"
        );
    }

    /// Go 5d8b2023 拒绝判据 `account.Flow == vless.XRV`：`-udp443` 归一为 XRV
    /// 但 allow_udp443 置位 ⇒ UDP/443 放行，随后仍经 mux 承载（wire 命令 Mux）。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    async fn make_dial_fn_flow_udp443_allows_udp443_and_encodes_mux_command() {
        use tokio::{io::AsyncReadExt, net::TcpListener};
        use xray_proto::xray::proxy::vless::Account as ProtoAccount;

        use crate::{
            MemoryAccount, MemoryUser, MemoryValidator, Validator as _,
            encoding::server::decode_request_header,
        };

        let test_uuid = UUID::parse("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let validator = MemoryValidator::new();
        let mut proto_account = ProtoAccount::default();
        proto_account.id = "b831381d-6324-4d53-ad4f-8cda48b30811".to_string();
        let account = MemoryAccount::from_proto_account(&proto_account).unwrap();
        validator.add(MemoryUser::new("u", 0, account)).unwrap();

        let server = xray_common::testing::spawn("make-dial-fn-udp443-udp", async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let decoded =
                decode_request_header(false, &mut None, &mut sock, &validator).await.unwrap();
            crate::encoding::server::encode_response_header(&mut sock, VERSION, &empty_addons())
                .await
                .unwrap();
            let mut buf = [0u8; 64];
            let _ = sock.read(&mut buf).await;
            (
                decoded.command,
                decoded.address.map(|a| a.to_string()),
                decoded.port,
                decoded.addons.flow,
            )
        });

        let cfg = Arc::new(
            VlessOutboundConfig::new(
                test_uuid,
                Address::from_ipv4_bytes([127, 0, 0, 1]),
                Port::new(addr.port()),
            )
            .with_flow(crate::FLOW_XRV_UDP443),
        );
        assert!(cfg.allow_udp443, "-udp443 归一进 allow_udp443");
        let dial = make_dial_fn(cfg);
        let dest =
            Destination::new(Address::from_ipv4_bytes([8, 8, 8, 8]), Port::new(443), Network::UDP);
        let _conn = dial(&dest).await.expect("flow -udp443 必须放行 UDP/443（Go 5d8b2023）");

        let (command, address, port, flow) = server.await.unwrap();
        assert_eq!(command, VlessCommand::Mux, "放行的 UDP/443 仍经 mux 承载");
        assert_eq!(address.as_deref(), Some("v1.mux.cool"));
        assert_eq!(port, None);
        assert_eq!(flow, crate::FLOW_XRV);
    }

    /// flow=XRV 时 make_dial_fn 返回的连接必须已包 VisionConn。线上形态：
    /// 首块 = dial 内 write_uuid_only_padding 发出的 uuid-only padding 块
    /// `[uuid(16)][command][content_len=0][padding_len][padding]`；首个业务
    /// 写入 = 第二个 padding 块（uuid 已消费，无前缀）。未包装 → 首字节非
    /// uuid / 业务内容裸奔 → fail。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    async fn make_dial_fn_wraps_conn_with_vision_when_flow_xrv() {
        use tokio::{
            io::AsyncWriteExt as _,
            time::{Duration, timeout},
        };
        use xray_proto::xray::proxy::vless::Account as ProtoAccount;

        use crate::{
            MemoryAccount, MemoryUser, MemoryValidator, Validator as _,
            encoding::server::decode_request_header, encryption::vision::COMMAND_PADDING_CONTINUE,
        };

        let test_uuid = UUID::parse("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap();
        let server_uuid = test_uuid.as_bytes().to_vec();

        // fake VLESS server：decode 请求头 → 回响应头 → 读 uuid-only 块 → 读业务块
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let validator = MemoryValidator::new();
        let mut proto_account = ProtoAccount::default();
        proto_account.id = "b831381d-6324-4d53-ad4f-8cda48b30811".to_string();
        let account = MemoryAccount::from_proto_account(&proto_account).unwrap();
        validator.add(MemoryUser::new("u", 0, account)).unwrap();

        let server = xray_common::testing::spawn(
            "make-dial-fn-wraps-conn-with-vision-when-flow-xrv-accept",
            async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let _ =
                    decode_request_header(false, &mut None, &mut sock, &validator).await.unwrap();
                // 注：此处不回 VLESS 响应头——本测试只验证上行 wire 形态，client
                // 不读；若先写响应头，client 关闭时接收队列有未读数据 → Windows
                // 以 RST 代 FIN → server 后续 read_exact 以 10053 中断。
                // 首块：uuid-only padding
                let (uuid1, cmd1, content1, _) = read_vision_block(&mut sock, true).await;
                assert_eq!(
                    uuid1.as_deref(),
                    Some(server_uuid.as_slice()),
                    "first block must start with user uuid"
                );
                assert_eq!(cmd1, COMMAND_PADDING_CONTINUE, "data frame command");
                assert!(content1.is_empty(), "uuid-only block carries no content");
                // 第二块：业务 payload（uuid 写一次后不再出现）
                let (uuid2, cmd2, content2, _) = read_vision_block(&mut sock, false).await;
                assert!(uuid2.is_none(), "uuid must be written exactly once");
                assert_eq!(cmd2, COMMAND_PADDING_CONTINUE, "data frame command");
                content2
            },
        );

        // client：make_dial_fn（flow=xtls-rprx-vision）
        let cfg = Arc::new(
            VlessOutboundConfig::new(
                test_uuid.clone(),
                Address::from_ipv4_bytes([127, 0, 0, 1]),
                Port::new(addr.port()),
            )
            .with_flow("xtls-rprx-vision"),
        );
        let dial = make_dial_fn(cfg);
        let dest = Destination::tcp(Address::new_domain("target.example.com"), Port::new(80));
        let mut conn = dial(&dest).await.expect("dial should succeed");
        conn.write_all(b"vision-payload").await.unwrap();
        conn.flush().await.unwrap();
        drop(conn);

        let payload: &[u8] = b"vision-payload";
        let content = timeout(Duration::from_secs(5), server).await.unwrap().unwrap();
        assert_eq!(content, payload, "business block content must be the payload verbatim");
    }

    /// 回归（#9/#15/#32 early eof 根因）：dial 不得阻塞等待响应头。Go 服务端
    /// 响应头经 SetFlushNext 缓冲到首个下行数据才 flush——mock 服务端模拟该
    /// 时序：读完 uuid-only 块 + 业务块之后才写响应头。旧行为（dial 内同步
    /// decode_response_header）在此死锁 → 本测试超时失败。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    async fn vision_dial_returns_before_deferred_response_header() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
            time::{Duration, timeout},
        };
        use xray_proto::xray::proxy::vless::Account as ProtoAccount;

        use crate::{
            MemoryAccount, MemoryUser, MemoryValidator, Validator as _,
            encoding::server::decode_request_header,
            encryption::vision::{COMMAND_PADDING_CONTINUE, xtls_padding},
        };

        let test_uuid = UUID::parse("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap();
        let server_uuid = test_uuid.as_bytes().to_vec();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let validator = MemoryValidator::new();
        let mut proto_account = ProtoAccount::default();
        proto_account.id = "b831381d-6324-4d53-ad4f-8cda48b30811".to_string();
        let account = MemoryAccount::from_proto_account(&proto_account).unwrap();
        validator.add(MemoryUser::new("u", 0, account)).unwrap();

        // mock Go 服务端时序：请求头 → uuid-only 块 → 业务块 → 此时才回
        // 「响应头 + vision padding 块（echo 业务内容）」
        let payload: Vec<u8> = b"inner-clienthello".to_vec();
        let server_payload = payload.clone();
        let server = xray_common::testing::spawn(
            "vision-dial-returns-before-deferred-response-header-accept",
            async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let _ =
                    decode_request_header(false, &mut None, &mut sock, &validator).await.unwrap();
                // 首块：uuid-only padding（此时尚未回响应头——dial 必须已先行返回）
                let (uuid1, cmd1, content1, _) = read_vision_block(&mut sock, true).await;
                assert_eq!(
                    uuid1.as_deref(),
                    Some(server_uuid.as_slice()),
                    "server must see uuid-prefixed block"
                );
                assert_eq!(cmd1, COMMAND_PADDING_CONTINUE);
                assert!(content1.is_empty());
                // 业务块：client 首个 payload
                let (uuid2, _, content2, _) = read_vision_block(&mut sock, false).await;
                assert!(uuid2.is_none());
                assert_eq!(content2, server_payload, "server must receive the business payload");
                // 首块下行数据触发响应头 flush（Go SetFlushNext 语义）
                crate::encoding::server::encode_response_header(
                    &mut sock,
                    VERSION,
                    &empty_addons(),
                )
                .await
                .unwrap();
                let mut uuid_opt = Some(server_uuid.clone());
                let mut rng = rand::rngs::StdRng::from_os_rng();
                let mut block = Vec::new();
                xtls_padding(
                    Some(&content2),
                    COMMAND_PADDING_CONTINUE,
                    &mut uuid_opt,
                    false,
                    &crate::encryption::vision::DEFAULT_PADDING_SEED,
                    &mut rng,
                    &mut block,
                );
                sock.write_all(&block).await.unwrap();
                sock.flush().await.unwrap();
                content2
            },
        );

        let cfg = Arc::new(
            VlessOutboundConfig::new(
                test_uuid,
                Address::from_ipv4_bytes([127, 0, 0, 1]),
                Port::new(addr.port()),
            )
            .with_flow("xtls-rprx-vision"),
        );
        let dial = make_dial_fn(cfg);
        let dest = Destination::tcp(Address::new_domain("target.example.com"), Port::new(80));
        // 核心断言：服务端尚未写响应头，dial 必须先行返回（3s 内）
        let mut conn = timeout(Duration::from_secs(3), dial(&dest))
            .await
            .expect("dial must not block on deferred response header")
            .expect("dial ok");

        conn.write_all(&payload).await.unwrap();
        conn.flush().await.unwrap();
        let mut echo = vec![0u8; payload.len()];
        timeout(Duration::from_secs(5), conn.read_exact(&mut echo))
            .await
            .expect("downlink echo within 5s")
            .unwrap();
        assert_eq!(echo, payload, "vision roundtrip: header consumed + unpadded echo");

        let got = timeout(Duration::from_secs(5), server).await.unwrap().unwrap();
        assert_eq!(got, payload);
    }

    /// 修复回归用例：ENC 共享实例的锁跨无超时握手 → 服务端黑洞（accept 后
    /// 不回握手响应）时 outbound 永久挂死。现在握手全程 60s 缺省超时
    /// （对齐 Go SessionDefault Handshake=60s），此处注入 500ms 短超时验证：
    /// dial 必须在超时窗口报错返回，而不是悬挂。
    #[tokio::test]
    async fn enc_handshake_blackhole_times_out() {
        use crate::encryption::ClientEncParams;
        // 黑洞 server：bind 后不 accept、不读、不回
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = Arc::new(
            VlessOutboundConfig::new(
                UUID::new(),
                Address::from_ipv4_bytes([127, 0, 0, 1]),
                Port::new(addr.port()),
            )
            .with_encryption_params(Some(ClientEncParams {
                keys: vec![vec![0xABu8; 32]],
                xor_mode: 0,
                seconds: 600,
                padding: String::new(),
            })),
        );
        let dial = make_dial_fn_with_handshake_timeout(cfg, Duration::from_millis(500));
        let dest = Destination::tcp(Address::new_domain("target.example.com"), Port::new(80));
        let started = std::time::Instant::now();
        let res = tokio::time::timeout(Duration::from_secs(5), dial(&dest))
            .await
            .expect("dial must not hang forever (regression: unbounded handshake)");
        let msg = match res {
            Err(msg) => msg,
            Ok(_) => panic!("black-holed handshake must fail"),
        };
        assert!(msg.contains("timeout"), "实际错误: {msg}");
        assert!(
            started.elapsed() >= Duration::from_millis(450),
            "应在握手超时窗口之后失败，实际 {:?}",
            started.elapsed()
        );
    }

    /// [`EncRetryConn`]：首读遇 0-RTT 票据拒绝专用错误 → 自动重拨一次（新握手）
    /// → 重放读成功；之后再次遇同类错误不再重试（只重试一次）。
    #[tokio::test]
    async fn enc_retry_conn_retries_once_on_ticket_rejection() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use tokio::io::AsyncReadExt as _;

        struct MockErrConn {
            msg: String,
        }
        impl AsyncRead for MockErrConn {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, self.msg.clone())))
            }
        }
        impl AsyncWrite for MockErrConn {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Err(io::Error::other("mock write")))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl Connection for MockErrConn {
            fn remote_addr(&self) -> io::Result<Option<SocketAddr>> {
                Ok(None)
            }

            fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
                Ok(None)
            }
        }

        /// 先吐 9B 数据，读尽后报票据拒绝（模拟重连成功后再次失效）。
        struct MockDataThenErrConn {
            data: Vec<u8>,
            pos: usize,
        }
        impl AsyncRead for MockDataThenErrConn {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let this = self.get_mut();
                if this.pos < this.data.len() {
                    let n = (this.data.len() - this.pos).min(buf.remaining());
                    buf.put_slice(&this.data[this.pos..this.pos + n]);
                    this.pos += n;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    crate::encryption::TICKET_REJECTED_MSG,
                )))
            }
        }
        impl AsyncWrite for MockDataThenErrConn {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Err(io::Error::other("mock write")))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl Connection for MockDataThenErrConn {
            fn remote_addr(&self) -> io::Result<Option<SocketAddr>> {
                Ok(None)
            }

            fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
                Ok(None)
            }
        }

        let dials = Arc::new(AtomicUsize::new(0));
        let establish: EstablishFn = {
            let dials = Arc::clone(&dials);
            Arc::new(move |_dest: &Destination| {
                let dials = Arc::clone(&dials);
                Box::pin(async move {
                    let n = dials.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        Ok(Box::new(MockErrConn {
                            msg: crate::encryption::TICKET_REJECTED_MSG.to_string(),
                        }) as Box<dyn Connection>)
                    } else {
                        Ok(Box::new(MockDataThenErrConn { data: b"recovered".to_vec(), pos: 0 })
                            as Box<dyn Connection>)
                    }
                })
            })
        };
        let dest = Destination::tcp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(443));
        let first = establish(&dest).await.expect("first dial ok");
        assert_eq!(dials.load(Ordering::SeqCst), 1);
        let mut rc = EncRetryConn::new(first, Arc::clone(&establish), dest);

        // 首读：BadConn 报票据拒绝 → 自动重拨 → GoodConn 数据重放成功
        let mut buf = [0u8; 9];
        rc.read_exact(&mut buf).await.expect("read must recover via retry");
        assert_eq!(&buf, b"recovered");
        assert_eq!(dials.load(Ordering::SeqCst), 2, "票据拒绝应恰好重拨一次");

        // 第二次同类错误：retried=true，不再重拨，错误直接上抛
        let mut buf2 = [0u8; 1];
        let err = rc.read_exact(&mut buf2).await.expect_err("second rejection must surface");
        assert!(is_ticket_rejected(&err));
        assert_eq!(dials.load(Ordering::SeqCst), 2, "只重试一次");
    }

    /// bd 3qcfi：ENC 重试壳转发 vectored 写（vision_enc 出站最外层是
    /// EncRetryConn(VisionConn(...))；不转发则 bridge write_all_mb 逐 Buffer
    /// poll_write，vision 整批判定被拆两次进入）。
    /// 负向对照：删掉 AsyncWrite 的 is_write_vectored/poll_write_vectored 转发 →
    /// 标志断言与 batched 断言必红（回退逐片 poll_write）。
    #[tokio::test]
    async fn enc_retry_conn_forwards_vectored_writes() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use tokio::io::AsyncWriteExt as _;

        struct VectoredConn {
            batched: Arc<AtomicUsize>,
            scalar: Arc<AtomicUsize>,
        }
        impl AsyncRead for VectoredConn {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }
        impl AsyncWrite for VectoredConn {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.scalar.fetch_add(1, Ordering::SeqCst);
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_write_vectored(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                bufs: &[io::IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                self.batched.fetch_add(1, Ordering::SeqCst);
                Poll::Ready(Ok(bufs.iter().map(|b| b.len()).sum()))
            }

            fn is_write_vectored(&self) -> bool {
                true
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl Connection for VectoredConn {
            fn remote_addr(&self) -> io::Result<Option<SocketAddr>> {
                Ok(None)
            }

            fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
                Ok(None)
            }
        }

        let batched = Arc::new(AtomicUsize::new(0));
        let scalar = Arc::new(AtomicUsize::new(0));
        let inner: Box<dyn Connection> =
            Box::new(VectoredConn { batched: Arc::clone(&batched), scalar: Arc::clone(&scalar) });
        let establish: EstablishFn = Arc::new(|_dest: &Destination| {
            Box::pin(async { Err::<Box<dyn Connection>, String>("unused".to_string()) })
        });
        let dest = Destination::tcp(Address::from_ipv4_bytes([127, 0, 0, 1]), Port::new(443));
        let mut rc = EncRetryConn::new(inner, establish, dest);
        assert!(rc.is_write_vectored(), "外层必须转发 is_write_vectored");

        let a = [0xAAu8; 8 * 1024];
        let b = [0xBBu8; 8 * 1024];
        let n = rc
            .write_vectored(&[io::IoSlice::new(&a), io::IoSlice::new(&b)])
            .await
            .expect("vectored write");
        assert_eq!(n, 16 * 1024);
        assert_eq!(batched.load(Ordering::SeqCst), 1, "同一批必须一次 vectored 下发");
        assert_eq!(scalar.load(Ordering::SeqCst), 0, "不得回退逐片 poll_write");
    }

    /// 空壳连接 stub：池操作不触碰 IO。
    fn mk_nop_conn() -> Box<dyn Connection> {
        use std::{
            io,
            pin::Pin,
            task::{Context, Poll},
        };

        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

        struct NopConn;
        impl AsyncRead for NopConn {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }
        impl AsyncWrite for NopConn {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl Connection for NopConn {
            fn remote_addr(&self) -> io::Result<Option<SocketAddr>> {
                Ok(None)
            }

            fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
                Ok(None)
            }
        }
        Box::new(NopConn)
    }

    /// 回归（bd ub53）：PreConns = Go unbuffered chan（outbound.go:161）的
    /// capacity=1 等价。池满（缓冲 1 + 无消费者）时 push 阻塞——空闲时
    /// worker 休息在 send 上零新拨号；消费者到场即时腾位交付。
    #[tokio::test]
    async fn preconn_push_blocks_until_consumer_arrives() {
        let pool = Arc::new(PreConns::new(Duration::from_secs(120)));

        // 第 1 条入缓冲即完成；第 2 条挂起（Go worker 休息在 send 上）。
        let p1 = Arc::clone(&pool);
        let push1 =
            xray_common::testing::spawn("preconn-push-blocks-until-consumer-arrives", async move {
                p1.push(mk_nop_conn()).await
            });
        let p2 = Arc::clone(&pool);
        let push2 =
            xray_common::testing::spawn("preconn-push-blocks-until-consumer-arrives", async move {
                p2.push(mk_nop_conn()).await
            });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(push1.is_finished(), "first push fills the buffer slot");
        assert!(
            !push2.is_finished(),
            "push must block when pool full and no consumer (Go unbuffered chan semantics)"
        );

        // 消费者到场 → 交付缓冲条目、push2 腾位完成。
        let got = pool.pop().await;
        assert!(got.is_some(), "consumer must receive the first conn");
        push1.await.unwrap().unwrap();
        push2.await.unwrap().expect("push2 completes once consumer arrived");
    }

    /// 排队延迟致交付即过期的条目被丢弃跳过（Go ConnExpire 消费检查同语义）。
    #[tokio::test]
    async fn preconn_expired_entry_skipped() {
        let pool = Arc::new(PreConns::new(Duration::from_millis(5)));
        // 第一条挂起在 send 上，50ms（> ttl）后交付即过期 → 弃。
        let p1 = Arc::clone(&pool);
        xray_common::testing::spawn("preconn-expired-entry-skipped", async move {
            p1.push(mk_nop_conn()).await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        // 第二条在消费等待中 push（未过期）→ 被交付。
        let p2 = Arc::clone(&pool);
        let second = xray_common::testing::spawn("preconn-expired-entry-skipped", async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            p2.push(mk_nop_conn()).await
        });
        let got = pool
            .pop()
            .await
            .expect("unexpired second entry must be delivered after skipping expired first");
        drop(got);
        second.await.unwrap().expect("second push delivered");
    }

    // ==== 反向代理（Portal/Bridge）装配：Go proxy/vless/outbound/outbound.go:220-222 ====

    /// ohm handler：`echo=false` 时只计数（扮演普通出站，读都不读直接返回）；
    /// `echo=true` 时记录 bridge 发来的字节并原样回显（扮演 portal handler）。
    #[derive(Debug)]
    struct ReverseCaptureHandler {
        tag: &'static str,
        echo: bool,
        called: Arc<parking_lot::Mutex<u32>>,
        got: Arc<parking_lot::Mutex<Vec<u8>>>,
    }

    impl ReverseCaptureHandler {
        fn new(tag: &'static str, echo: bool) -> Self {
            Self {
                tag,
                echo,
                called: Arc::new(parking_lot::Mutex::new(0)),
                got: Arc::new(parking_lot::Mutex::new(Vec::new())),
            }
        }
    }

    impl xray_app_dispatcher::DispatchHandler for ReverseCaptureHandler {
        fn tag(&self) -> &str {
            self.tag
        }

        fn dispatch(
            &self,
            _dest: &Destination,
            link: xray_transport::link::Link,
        ) -> xray_app_dispatcher::default::PinFuture<()> {
            *self.called.lock() += 1;
            if !self.echo {
                return Box::pin(async {});
            }
            let got = Arc::clone(&self.got);
            Box::pin(async move {
                let mut reader = link.reader;
                let mut writer = link.writer;
                // read_multi_buffer 非阻塞语义（Go buf.ReadMultiBuffer 同款）：轮询到首帧。
                let bytes = loop {
                    match reader.read_multi_buffer().await {
                        Ok(mb) => {
                            let b = mb.to_vec();
                            if !b.is_empty() {
                                break b;
                            }
                        },
                        Err(_) => return,
                    }
                };
                got.lock().extend_from_slice(&bytes);
                let mut out = xray_buf::multi::MultiBuffer::new();
                out.merge_bytes(&bytes);
                let _ = writer.write_multi_buffer(out).await;
            })
        }
    }

    /// 反向 Bridge ↔ Portal 往返（A-3 验收）：bridge 侧出站配好 reverse 后拨
    /// portal 域名（`v1.rvs.cool`、port 0）→ 线上 `command=Rvs` → portal 侧
    /// VLESS inbound（enable_reverse + registry + ohm）把连接交给注册的 portal
    /// handler → handler 收到字节并回显。
    ///
    /// 未接线（命令决策退化为 TCP）时该用例红：portal inbound 把连接按普通 TCP
    /// 转发（目标 `v1.rvs.cool`），落到**默认出站**（不读不回）而不是 portal
    /// handler → 回显等不到、`forward` 计数为 1。
    #[tokio::test]
    async fn vless_reverse_portal_bridge_roundtrip() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use xray_app_dispatcher::default::SimpleOhm;
        use xray_proto::xray::proxy::vless::{Account as ProtoAccount, Reverse as ProtoReverse};

        use crate::{
            MemoryAccount, MemoryUser, MemoryValidator, Validator,
            inbound::{
                reverse::{PortalConfig, ReverseRegistry},
                server::VlessInboundOptions,
            },
        };

        const PAYLOAD: &[u8] = b"reverse-portal-bridge-payload";

        // ---- portal 侧：validator（用户带 reverse.tag）+ registry + ohm handler ----
        let uuid = UUID::new();
        let user_reverse = ProtoReverse { tag: "portal-tag".to_string(), sniffing: None };
        let proto_account = ProtoAccount {
            id: uuid.to_string(),
            reverse: Some(user_reverse),
            ..Default::default()
        };
        let account = MemoryAccount::from_proto_account(&proto_account).unwrap();
        let validator = MemoryValidator::new();
        validator.add(MemoryUser::new("u", 0, account)).unwrap();

        let portal_registry = Arc::new(ReverseRegistry::new());
        portal_registry.add_reverse(PortalConfig::new("portal-tag")).unwrap();

        // 默认出站 = 普通转发（不读不回）：反向接线生效时它**不应**被调用。
        let forward = Arc::new(ReverseCaptureHandler::new("forward-default", false));
        // portal handler = 回显方（handle_reverse_relay 经 ohm.get_handler(tag) 取到）。
        let portal = Arc::new(ReverseCaptureHandler::new("reverse-portal", true));
        let got = Arc::clone(&portal.got);
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(Arc::clone(&forward) as Arc<dyn xray_app_dispatcher::DispatchHandler>);
        ohm.add("portal-tag", Arc::clone(&portal) as Arc<dyn xray_app_dispatcher::DispatchHandler>);

        let listener = xray_transport::system_listener::InboundTcpListener::bind(
            "127.0.0.1:0",
            xray_transport::sockopt::SocketOptions::default(),
        )
        .await
        .unwrap();
        let portal_addr = listener.local_addr().unwrap();
        let opts = VlessInboundOptions {
            enable_reverse: true,
            reverse_registry: Some(Arc::clone(&portal_registry)),
            reverse_ohm: Some(Arc::clone(&ohm)),
            ..Default::default()
        };
        xray_common::testing::spawn("vless-reverse-portal-bridge-roundtrip", async move {
            let _ = crate::inbound::server::serve_vless(
                listener,
                ohm,
                Arc::new(validator) as Arc<dyn Validator>,
                None,
                None,
                Some(opts),
                std::sync::Arc::new(xray_frame::PluginContext::for_plugin("vless")),
            )
            .await;
        });

        // ---- bridge 侧：VLESS outbound + reverse 注册表 ----
        let bridge_registry = Arc::new(ReverseRegistry::new());
        bridge_registry.add_reverse(PortalConfig::new("portal-tag")).unwrap();
        let cfg = Arc::new(
            VlessOutboundConfig::new(
                uuid,
                Address::from_ipv4_bytes([127, 0, 0, 1]),
                Port::new(portal_addr.port()),
            )
            .with_reverse(Some(bridge_registry)),
        );
        let dial = make_dial_fn(cfg);
        let dest =
            Destination::new(Address::new_domain(crate::RVS_DOMAIN), Port::new(0), Network::TCP);
        let mut conn = dial(&dest).await.expect("reverse bridge dial should succeed");

        conn.write_all(PAYLOAD).await.unwrap();
        // 响应头在首读时被 ResponseHeaderReader 消费，其后是 portal handler 的回显。
        let mut echoed = vec![0u8; PAYLOAD.len()];
        tokio::time::timeout(Duration::from_secs(5), conn.read_exact(&mut echoed))
            .await
            .expect("portal echo must arrive within 5s")
            .expect("portal echo read");
        assert_eq!(echoed, PAYLOAD, "portal handler must echo the bridge payload");
        assert_eq!(&*got.lock(), PAYLOAD, "portal inbound must receive the bridge bytes");
        assert_eq!(
            *forward.called.lock(),
            0,
            "Rvs carrier must go to the reverse portal handler, not the default forward outbound"
        );
    }

    /// 未装配 reverse 时拨反向域名必须显式报错（禁止静默按 TCP 处理）。
    #[tokio::test]
    async fn reverse_dial_without_config_errors() {
        let cfg = Arc::new(VlessOutboundConfig::new(
            UUID::new(),
            Address::from_ipv4_bytes([127, 0, 0, 1]),
            Port::new(9),
        ));
        let dial = make_dial_fn(cfg);
        let dest =
            Destination::new(Address::new_domain(crate::RVS_DOMAIN), Port::new(0), Network::TCP);
        let err = match dial(&dest).await {
            Err(e) => e,
            Ok(_) => panic!("reverse dial without reverse config must fail, not fall back to TCP"),
        };
        assert!(err.contains("reverse"), "error must name the missing reverse config: {err}");
    }

    /// 反向域名带非 0 端口（前向请求撞内部域名）→ "nice try baby"（Go outbound.go:220-222）。
    #[tokio::test]
    async fn reverse_domain_with_port_is_rejected() {
        let registry = Arc::new(crate::inbound::reverse::ReverseRegistry::new());
        registry.add_reverse(crate::inbound::reverse::PortalConfig::new("t")).unwrap();
        let cfg = Arc::new(
            VlessOutboundConfig::new(
                UUID::new(),
                Address::from_ipv4_bytes([127, 0, 0, 1]),
                Port::new(9),
            )
            .with_reverse(Some(registry)),
        );
        let dial = make_dial_fn(cfg);
        let dest =
            Destination::new(Address::new_domain(crate::RVS_DOMAIN), Port::new(443), Network::TCP);
        let err = match dial(&dest).await {
            Err(e) => e,
            Ok(_) => panic!("reverse domain with non-zero port must be rejected"),
        };
        assert_eq!(err, "nice try baby");
    }

    /// §1.6 方向 A 互通：Rust Bridge → **Go VLESS Portal**。
    ///
    /// 需要外部编排（`reports/night-run-2026-10-21/scripts/run_vless_reverse_interop.py`
    /// 起 Go xray 并注入环境变量），故 `#[ignore]`：
    /// - `XRAY_GO_PORTAL_ADDR`：Go VLESS inbound `host:port`（client 带 `reverse.tag`）
    /// - `XRAY_GO_SOCKS_ADDR`：Go socks inbound `host:port`（routing 指向该 reverse tag）
    /// - `XRAY_TEST_UUID`：Go 侧注册的 VLESS 用户 UUID
    ///
    /// 判据：Rust 侧以 command=Rvs 建 carrier 后，经 Go socks 发起一次会话 → Go 把
    /// 该会话的 mux New 帧推上 carrier → Rust 侧读到 `status=New` 的 mux 帧。
    #[tokio::test]
    #[ignore = "needs Go xray portal + socks 编排（见 reports/night-run-2026-10-21/scripts）"]
    async fn vless_reverse_go_portal_interop() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let portal = std::env::var("XRAY_GO_PORTAL_ADDR").expect("XRAY_GO_PORTAL_ADDR");
        let socks = std::env::var("XRAY_GO_SOCKS_ADDR").expect("XRAY_GO_SOCKS_ADDR");
        let uuid = UUID::parse(&std::env::var("XRAY_TEST_UUID").expect("XRAY_TEST_UUID"))
            .expect("valid uuid");
        let split = |a: &str| {
            let (h, p) = a.rsplit_once(':').expect("host:port");
            (h.to_string(), p.parse::<u16>().expect("port"))
        };
        let (portal_host, portal_port) = split(&portal);
        let (socks_host, socks_port) = split(&socks);

        let registry = Arc::new(crate::inbound::reverse::ReverseRegistry::new());
        registry.add_reverse(crate::inbound::reverse::PortalConfig::new("rust-bridge")).unwrap();
        let cfg = Arc::new(
            VlessOutboundConfig::new(
                uuid,
                Address::new_domain(portal_host),
                Port::new(portal_port),
            )
            .with_reverse(Some(registry)),
        );
        let dial = make_dial_fn(cfg);
        let dest =
            Destination::new(Address::new_domain(crate::RVS_DOMAIN), Port::new(0), Network::TCP);
        let mut carrier = dial(&dest).await.expect("Go portal must accept command=Rvs");

        // 经 Go socks 发起一次会话：Go 把它 dispatch 到 reverse 出站 → mux New 帧上行。
        let mut socks_conn = tokio::net::TcpStream::connect((socks_host.as_str(), socks_port))
            .await
            .expect("connect Go socks");
        socks_conn.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut greeting = [0u8; 2];
        socks_conn.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [0x05, 0x00], "socks no-auth greeting");
        // CONNECT 127.0.0.1:9（目标不可达无妨：mux New 帧在拨号前发出）
        socks_conn.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x09]).await.unwrap();
        let mut reply = [0u8; 10];
        let _ = socks_conn.read_exact(&mut reply).await;

        // carrier 读：首包先过响应头（ResponseHeaderReader 内部消化），其后是 Go 侧
        // mux 帧。布局无关判据：Go 把 **socks 会话的目标 127.0.0.1:9** 推上 carrier
        // （mux metadata 里 port+addrtype+IPv4）；读到即证明 Rvs carrier 被 Go 认作
        // 反向隧道并承载了真实会话。
        let mut seen: Vec<u8> = Vec::new();
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let mut buf = [0u8; 256];
                let n = carrier.read(&mut buf).await.expect("carrier read");
                assert!(n > 0, "carrier closed before Go pushed the socks session");
                seen.extend_from_slice(&buf[..n]);
                if seen.windows(4).any(|w| w == [127, 0, 0, 1])
                    && seen.windows(2).any(|w| w == [0x00, 0x09])
                {
                    return;
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("Go must push the socks session over the carrier: {seen:?}"));
        #[allow(clippy::print_stdout)] // interop 取证输出（--nocapture 人眼核对）
        {
            println!("carrier bytes from Go portal: {seen:?}");
        }
    }
}
