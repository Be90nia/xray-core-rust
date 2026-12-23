//! HTTPUpgrade transport dialer + listener 注册。
//!
//! 对应 Go `transport/internet/httpupgrade/dialer.go::init()` 中的
//! `internet.RegisterTransportDialer(protocolName, Dial(...))` 和
//! `transport/internet/httpupgrade/hub.go::init()` 中的
//! `internet.RegisterTransportListener(protocolName, Listen(...))`。
//!
//! ## 调用
//!
//! 进程启动时调用一次 [`register_dialer`] 和 [`register_listener`]；幂等——重复注册的
//! `AlreadyExists` 被忽略。
//!
//! ## 已集成
//!
//! 拨号器已完整集成：TCP 拨号 + TLS 包装 + HTTP/1.1 upgrade 握手。
//! 监听器已集成：TCP bind + PROXY protocol + TLS + HTTP/1.1 握手 + accept loop。

use std::{io, net::SocketAddr, sync::Arc};

use xray_common::net::destination::Destination;
use xray_frame::scope::ComponentScope;
use xray_transport::{
    connection::Connection,
    dialer::{StreamSettings, TransportDialFn, register_transport_dialer},
    handshake_gate::HandshakeGate,
    ignore_already_exists,
    listener_registry::{
        ConnHandler, TransportListenFn, TransportListener, register_transport_listener,
    },
    sockopt::SocketOptions,
};

use crate::{
    client::HttpUpgradeClient, config::Config, connection::HttpUpgradeConnection,
    server::HttpUpgradeServer,
};
/// 注册 HTTPUpgrade transport dialer。
///
/// 协议名注册 `"httpupgrade"`——Go JSON `network` 字段此值映射到 `httpupgradeSettings`。
///
/// 幂等：重复调用忽略 `AlreadyExists`（对齐 Go `init()` 在测试中多次执行的容错）。
pub fn register_dialer() -> io::Result<()> {
    let dialer: TransportDialFn = Arc::new(move |dest, sockopt, settings| {
        let dest = dest.clone();
        let sockopt = sockopt.clone();
        let settings = settings.clone();
        Box::pin(async move { dial_httpupgrade(&dest, &sockopt, &settings).await })
    });
    // 幂等放行 `AlreadyExists`，其余失败上抛（bd k2tq1：禁 `let _ =`）。
    ignore_already_exists(register_transport_dialer("httpupgrade", dialer))?;
    Ok(())
}

/// 注册 HTTPUpgrade transport listener。
///
/// 协议名注册 `"httpupgrade"`，与 [`register_dialer`] 一致。
///
/// 幂等：重复调用忽略 `AlreadyExists`。
pub fn register_listener() -> io::Result<()> {
    let listen_fn: TransportListenFn = Arc::new(move |addr, settings, sockopt, handler| {
        let settings = settings.clone();
        let sockopt = sockopt.clone();
        Box::pin(async move { listen_httpupgrade(addr, &settings, &sockopt, handler).await })
    });
    ignore_already_exists(register_transport_listener("httpupgrade", listen_fn))?;
    Ok(())
}

/// 注册 HTTPUpgrade transport 的 unix 监听（对应 Go hub.go:134-139 `port==0`
/// → `net.UnixAddr` 分支）。
///
/// 必须在使用 `listener_registry::listen_unix("httpupgrade", ...)` 之前调用。
/// 幂等：重复调用忽略 `AlreadyExists`。
#[cfg(unix)]
pub fn register_unix_listener() -> io::Result<()> {
    use xray_transport::listener_registry::{
        UnixTransportListenFn, register_transport_unix_listener,
    };
    let listen_fn: UnixTransportListenFn = Arc::new(move |path, settings, sockopt, handler| {
        Box::pin(async move { listen_unix_httpupgrade(path, settings, sockopt, handler).await })
    });
    ignore_already_exists(register_transport_unix_listener("httpupgrade", listen_fn))?;
    Ok(())
}

/// [`listen_httpupgrade`] 的底层连接源（Go hub.go:134-139 `port == net.Port(0)`
/// unix 分支）。unix 侧无 PROXY protocol/finalmask，对齐 Go system_listener
/// UnixAddr 分支。
// UnixListener 明显大于 TcpListener；本枚举每 inbound 只构造一次（监听生命周期），
// 变体体积差异不进入热路径，Box 化只增一次间接寻址与维护面。
#[allow(clippy::large_enum_variant)]
enum UpgradeSource {
    Tcp(tokio::net::TcpListener),
    #[cfg(unix)]
    Unix(xray_transport::system_listener::UnixListener),
}

/// accept 错误分类处置（Resource 退避 / 单连接 debug / 未知 warn+退避），永不退出。
async fn log_accept_err(e: &io::Error, tag: &str, log_ident: &str) {
    use xray_transport::accept_policy::{
        AcceptErrorKind, backoff_if_not_connection, classify, repeat_hint,
    };
    match classify(e) {
        AcceptErrorKind::Resource => {
            crate::LOG.warn(format!("tag={tag} local={log_ident} error={e} httpupgrade inbound: 资源/瞬时类 accept 错误，退避 500ms 后继续"));
            backoff_if_not_connection(e).await;
        },
        AcceptErrorKind::Connection => {
            crate::LOG.debug(format!(
                "tag={tag} error={e} httpupgrade inbound: 单连接级 accept 错误，继续监听"
            ));
        },
        AcceptErrorKind::Unknown => {
            match repeat_hint(e) {
                Some(n) => crate::LOG.debug(format!("tag={tag} local={log_ident} error={e} httpupgrade inbound: accept 错误（未知类别）连续第 {n} 次，退避 500ms 后继续")),
                None => crate::LOG.warn(format!("tag={tag} local={log_ident} error={e} httpupgrade inbound: accept 错误（未知类别），退避 500ms 后继续")),
            }
            backoff_if_not_connection(e).await;
        },
    }
}

/// 裸 accept 出的连接源（未做任何握手）。
enum RawUpgradeSource {
    Tcp(tokio::net::TcpStream),
    /// unix 连接（无 PROXY protocol/finalmask——对齐 Go system_listener UnixAddr 分支）。
    #[cfg(unix)]
    Unix(Box<dyn Connection>),
}

/// accept 循环取到的裸连接（PROXY protocol / finalmask / TLS / HTTP upgrade 全未做）。
struct RawUpgradeConn {
    source: RawUpgradeSource,
    remote: SocketAddr,
}

impl RawUpgradeConn {
    /// 首字节窗：TCP 建连后首字节必须在
    /// [`xray_transport::handshake_gate::FIRST_BYTE_TIMEOUT`] 内到达（`peek` 不消费
    /// 字节，后续 PROXY 头 / TLS ClientHello / GET 仍从第 1 字节读）。
    ///
    /// 探测连接（连了不发一个字节）在此被快速清掉，不必等 4s 握手窗；unix 连接
    /// 无对应形态，直接放行。
    async fn wait_first_byte(&mut self) -> io::Result<()> {
        match &mut self.source {
            RawUpgradeSource::Tcp(tcp) => {
                xray_transport::handshake_gate::wait_first_byte(
                    tcp,
                    xray_transport::handshake_gate::FIRST_BYTE_TIMEOUT,
                )
                .await
            },
            #[cfg(unix)]
            RawUpgradeSource::Unix(_) => Ok(()),
        }
    }

    /// PROXY protocol（可选）+ finalmask 包装。
    ///
    /// PROXY 头是裸 `read_exact`（无自带超时），**必须**由调用方包限时窗——见
    /// accept 循环里 spawn 出的 4s 握手窗。
    async fn into_transport(
        self,
        accept_proxy: bool,
        tcpmask: &Arc<xray_transport::finalmask::TcpmaskManager>,
    ) -> io::Result<(Box<dyn Connection>, SocketAddr)> {
        match self.source {
            RawUpgradeSource::Tcp(mut tcp) => {
                let mut remote = self.remote;
                if accept_proxy {
                    if let Some(real_addr) = xray_transport::read_proxy_protocol(&mut tcp).await? {
                        remote = real_addr;
                    }
                }
                // finalmask（bd dppv）：Go httpupgrade/hub.go:145-147 WrapListener——
                // mask 在 TLS/HTTP upgrade 之下、最贴近 wire（首字节 = mask 头而非
                // GET）。空 manager = 恒等。
                let conn = xray_transport::finalmask::wrap_conn_server_into_connection(
                    tcpmask,
                    Box::new(xray_transport::connection::TcpConnection::new(tcp)),
                )?;
                Ok((conn, remote))
            },
            #[cfg(unix)]
            RawUpgradeSource::Unix(conn) => Ok((conn, self.remote)),
        }
    }
}

/// accept 循环专用：只取裸连接，**零握手**（毫秒级返回）。
///
/// PROXY protocol / finalmask / TLS / HTTP upgrade 全部推迟到 accept 循环 spawn
/// 出的握手任务——对应 Go `keepAccepting` 的 `go s.Handle(conn)`
/// （httpupgrade/hub.go:105-121）。bd 0wvne：此前握手在循环内 await，单条
/// 「连了不握手」的探测连接独占循环 4s，PROXY 档无界。
async fn accept_raw_upgrade_conn(
    source: &UpgradeSource,
    tag: &str,
    log_ident: &str,
) -> Option<RawUpgradeConn> {
    match source {
        UpgradeSource::Tcp(listener) => match listener.accept().await {
            Ok((tcp, remote)) => {
                Some(RawUpgradeConn { source: RawUpgradeSource::Tcp(tcp), remote })
            },
            Err(e) => {
                log_accept_err(&e, tag, log_ident).await;
                None
            },
        },
        #[cfg(unix)]
        UpgradeSource::Unix(listener) => {
            use xray_transport::system_listener::SystemListener as _;
            match listener.accept().await {
                Ok(conn) => Some(RawUpgradeConn {
                    source: RawUpgradeSource::Unix(conn),
                    remote: SocketAddr::from(([0, 0, 0, 0], 0)),
                }),
                Err(e) => {
                    log_accept_err(&e, tag, log_ident).await;
                    None
                },
            }
        },
    }
}

/// 单监听的握手上下文（accept 循环建一次，`Arc` 克隆进每连接任务——避免每连接
/// 重复克隆 7 个字段，也避免 `too_many_arguments`）。
struct HandshakeCtx {
    accept_proxy: bool,
    tcpmask: Arc<xray_transport::finalmask::TcpmaskManager>,
    server: HttpUpgradeServer,
    tls_config: Option<Arc<tokio_rustls::rustls::ServerConfig>>,
    gate: Arc<HandshakeGate>,
    tag: &'static str,
    handler: ConnHandler,
}

/// 单连接握手任务（accept 循环 spawn 出来，TCP 与 unix 共用）：
/// 首字节窗 → 4s 合并窗（PROXY 头 + TLS + HTTP upgrade）。
///
/// 失败/超时逐条 `debug` + 经 [`HandshakeGate::record_failure`] 节流 `warn`
/// （生产探测 75 次/分钟，不能刷屏，但**不许静默吞**）。
async fn run_handshake_task(mut raw: RawUpgradeConn, ctx: Arc<HandshakeCtx>) {
    // 两段式超时（bd 0wvne 判据 4）：首字节 1s 内必须到达 ⇒ 探测连接快速清掉；
    // 真实客户端（PROXY 头 / ClientHello / GET）首字节与 SYN 同批到达，不受影响。
    if let Err(e) = raw.wait_first_byte().await {
        ctx.gate.record_failure(ctx.tag, &e);
        crate::LOG.debug(format!("HTTPUpgrade first byte wait failed: {e}"));
        return;
    }
    // Go hub.go:39-41：SetReadDeadline(+4s) 在 TLS wrap 前设置——4s 覆盖 PROXY 头
    // + TLS 握手 + GET 读取全程（升级完成 defer 清零）。整段限时：半开/分片
    // ClientHello 的连接超时丢弃（串行 accept 下一次无超时的 rustls accept 即瘫痪
    // 全 inbound，生产 P0 实锤：半个 ClientHello 挂死 5 小时）。
    let handshake = async {
        let (conn, remote) = raw.into_transport(ctx.accept_proxy, &ctx.tcpmask).await?;
        do_handshake(conn, &ctx.server, ctx.tls_config.clone(), remote).await
    };
    match tokio::time::timeout(std::time::Duration::from_secs(4), handshake).await {
        Ok(Ok(conn)) => (ctx.handler)(conn),
        Ok(Err(e)) => {
            ctx.gate.record_failure(ctx.tag, &e);
            crate::LOG.debug(format!("HTTPUpgrade handshake error: {e}"));
        },
        Err(_) => {
            ctx.gate.record_failure(ctx.tag, &"handshake timeout (4s, Go SetReadDeadline)");
            crate::LOG.debug("HTTPUpgrade handshake timeout (4s, Go SetReadDeadline)");
        },
    }
}

/// 实际监听：TCP bind → PROXY protocol（可选）→ TLS（可选）→ HTTP upgrade 握手 → accept loop。
///
/// 对应 Go `hub.go::ListenHTTPUpgrade`：
/// 1. 解析 httpupgrade 配置
/// 2. TCP bind (`internet.ListenSystem`)
/// 3. accept loop：只 accept 裸连接 → spawn 每连接任务（PROXY protocol → TLS → HTTP upgrade 握手 →
///    ConnHandler，对齐 Go `go s.Handle(conn)`）
async fn listen_httpupgrade(
    addr: SocketAddr,
    settings: &StreamSettings,
    sockopt: &SocketOptions,
    handler: ConnHandler,
) -> io::Result<Box<dyn TransportListener>> {
    let config = parse_httpupgrade_config(settings.transport_json.as_ref())?;
    let accept_proxy = config.accept_proxy_protocol;

    // 1. TCP bind（bd hjtt：统一 backlog=1024，tokio 缺省 128 生产 overflow）
    let listener = xray_transport::system_listener::bind_tcp_listener(
        addr,
        xray_transport::system_listener::effective_listen_backlog(),
    )
    .await?;
    let local = listener.local_addr()?;
    let source = UpgradeSource::Tcp(listener);

    // 2. TLS 配置（可选）
    let tls_config = build_tls_server_config(settings)?;

    // Tcpmask（Go httpupgrade/hub.go:145-147：`TcpmaskManager.WrapListener` →
    // 每条 accept conn 过 `WrapConnServer` 再进 handler；空 manager = 恒等）。
    let tcpmask = Arc::new(xray_transport::finalmask::build_tcpmask_manager_from_json(
        settings.finalmask_json.as_ref(),
    )?);

    // 3. spawn accept loop（XFF 信任名单来自 sockopt.trustedXForwardedFor，
    // Go hub.go:117-121 + 90-94）。
    let mut server = HttpUpgradeServer::new(config);
    server.trusted_x_forwarded_for = sockopt.trusted_x_forwarded_for.clone();
    // accept 泵的停机信号：close() 唤醒循环，parked 在 accept() 上的泵被确定性解除，
    // TcpListener drop 即释放端口（对齐 Go hub.go Close()）。
    // 握手闸（判据 3）：并发有界 + 满即 fail-fast（不排队）；上界核算见
    // `xray_transport::handshake_gate::MAX_INFLIGHT_HANDSHAKES`。
    let gate = HandshakeGate::new(xray_transport::handshake_gate::effective_inflight_limit());
    // 握手任务托管口（CLAUDE.md §3.5.6 ①）：stop 面 = transport 族关闸档
    // （ADR-0004 §2.2 Q1）：close 只拒新握手，不杀已建立连接（Go 26.10.17
    // `listener.Close()` 口径，在途服务到 EOF）；无 drain 面 ⇒ 不声称 abort；
    // Drop 不作中止保证（ADR-0004 §2.2 Q3）。
    let scope = ComponentScope::new(format!("httpupgrade-accept:{local}"));
    // accept 泵住在同一本账（bd 29sgj）⇒ 泵内再 spawn 只持弱引用句柄（B2 破环）。
    let loop_scope = scope.downgrade();
    let ctx = Arc::new(HandshakeCtx {
        accept_proxy,
        tcpmask,
        server,
        tls_config,
        gate,
        tag: "httpupgrade",
        handler,
    });
    // 停机信号：`close()` 唤醒 ⇒ 泵退出并 drop TcpListener（端口释放）。
    let stop = Arc::new(tokio::sync::Notify::new());
    let stop_loop = Arc::clone(&stop);
    let accept_task = scope
        .spawn(async move {
            let ident = local.to_string();
            loop {
                // 只 accept 裸连接（零握手）；None = accept 瞬时错误已分类退避。
                let accepted = tokio::select! {
                    r = accept_raw_upgrade_conn(&source, "httpupgrade", &ident) => r,
                    _ = stop_loop.notified() => break,
                };
                let Some(raw) = accepted else {
                    continue;
                };

                // 握手移出 accept 循环（Go `keepAccepting` 的 `go s.Handle(conn)`）：
                // 单条只连不握手的探测连接不再独占循环（bd 0wvne：好连接曾等 3696ms，
                // PROXY 档无界）。闸满 ⇒ fail-fast 丢弃（drop = 对端见 FIN/RST）。
                let Some(permit) = ctx.gate.try_admit() else {
                    ctx.gate.record_reject("httpupgrade");
                    continue;
                };
                let ctx = Arc::clone(&ctx);
                // 拒发分流（预期停机 DEBUG / 容量限频 WARN / NoRuntime ERROR）
                // 与计数归持有件（ScopeRef → ComponentScope 共享分流件，R3/S7）；
                // 拒发即连接随 raw 释放（对端 EOF）。
                let _ = loop_scope.spawn(async move {
                    let _permit = permit;
                    run_handshake_task(raw, ctx).await;
                });
            }
        })
        // 监听启动期 spawn（fresh scope 首批）：任何拒发（含容量触顶）⇒ 干净
        // 报错拒起（R3/F-2：禁 panic、禁「进程活着、入站死了」的半启动）。
        .map_err(|err| {
            io::Error::other(format!("httpupgrade {local}: accept loop spawn rejected: {err}"))
        })?;

    // 意外退出监控（同账）：循环只应经 close() 的停机信号退出；panic 会静默杀掉监听。
    scope
        .spawn(xray_transport::accept_policy::supervise_accept_loop(
            "httpupgrade",
            local.to_string(),
            accept_task.join(),
        ))
        .map_err(|err| {
            io::Error::other(format!("httpupgrade {local}: supervise spawn rejected: {err}"))
        })?;

    Ok(Box::new(HttpUpgradeListener { local, stop, scope }) as Box<dyn TransportListener>)
}

/// unix 路径 HTTPUpgrade 监听（对应 Go hub.go:134-139 `port == net.Port(0)`
/// 分支：`net.UnixAddr` → `internet.ListenSystem`，TLS/握手层全复用）。
///
/// Go 该分支支持 `FinalMask.Listen(ctx, unixAddr)`；Rust tcpmask 为 TCP 语义
/// 载体，unix 上无对应能力——非空显式拒绝而非静默忽略（对齐 tcp/ws hub unix
/// finalmask 拒绝惯例）。
#[cfg(unix)]
async fn listen_unix_httpupgrade(
    path: String,
    settings: StreamSettings,
    sockopt: SocketOptions,
    handler: ConnHandler,
) -> io::Result<Box<dyn TransportListener>> {
    if settings.finalmask_json.as_ref().is_some_and(|v| !v.is_null()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "finalmask is not supported on unix listeners; remove the finalmask key",
        ));
    }
    let config = parse_httpupgrade_config(settings.transport_json.as_ref())?;
    let listener =
        xray_transport::system_listener::UnixListener::bind(&path, sockopt.clone()).await?;
    let local = SocketAddr::from(([0, 0, 0, 0], 0));
    let source = UpgradeSource::Unix(listener);

    let tls_config = build_tls_server_config(&settings)?;
    // 恒等 manager 占位（unix 无 finalmask，入口已拒绝非空配置）。
    let tcpmask = default_tcpmask();

    let mut server = HttpUpgradeServer::new(config);
    server.trusted_x_forwarded_for = sockopt.trusted_x_forwarded_for;
    // 日志标识进块（supervise_accept_loop 另需 path 所有权）。
    let log_ident = path.clone();
    // 启动期拒发的错误文案标签（`log_ident`/`path` 都会 move 进任务或监督壳）。
    let spawn_label = path.clone();
    let gate = HandshakeGate::new(xray_transport::handshake_gate::effective_inflight_limit());
    // 握手任务托管口：stop 面 = transport 族关闸档（ADR-0004 §2.2 Q1，同 TCP 路径）。
    let scope = ComponentScope::new(format!("httpupgrade-unix-accept:{log_ident}"));
    // accept 泵住在同一本账 ⇒ 泵内再 spawn 只持弱引用句柄（B2 破环）。
    let loop_scope = scope.downgrade();
    let ctx = Arc::new(HandshakeCtx {
        accept_proxy: false,
        tcpmask,
        server,
        tls_config,
        gate,
        tag: "httpupgrade-unix",
        handler,
    });
    // 停机信号：`close()` 唤醒 ⇒ 泵退出并 drop unix listener（socket 释放）。
    let stop = Arc::new(tokio::sync::Notify::new());
    let stop_loop = Arc::clone(&stop);
    let accept_task = scope
        .spawn(async move {
            loop {
                let accepted = tokio::select! {
                    r = accept_raw_upgrade_conn(&source, "httpupgrade-unix", &log_ident) => r,
                    _ = stop_loop.notified() => break,
                };
                let Some(raw) = accepted else {
                    continue;
                };
                // 握手移出 accept 循环（Go `go s.Handle(conn)`）；闸满 fail-fast 丢弃。
                let Some(permit) = ctx.gate.try_admit() else {
                    ctx.gate.record_reject("httpupgrade-unix");
                    continue;
                };
                let ctx = Arc::clone(&ctx);
                // 拒发分流与限频 WARN 归持有件（R3/S7 共享件）；拒发即连接随 raw 释放。
                let _ = loop_scope.spawn(async move {
                    let _permit = permit;
                    run_handshake_task(raw, ctx).await;
                });
            }
        })
        // 监听启动期 spawn（fresh scope 首批）：任何拒发 ⇒ 干净报错拒起（R3/F-2）。
        .map_err(|err| {
            io::Error::other(format!(
                "httpupgrade-unix {spawn_label}: accept loop spawn rejected: {err}"
            ))
        })?;

    // 意外退出监控（同账）：panic 静默杀掉监听 ⇒ error! 留痕（accept_policy 铁律 3）。
    scope
        .spawn(xray_transport::accept_policy::supervise_accept_loop(
            "httpupgrade-unix",
            path,
            accept_task.join(),
        ))
        .map_err(|err| {
            io::Error::other(format!(
                "httpupgrade-unix {spawn_label}: supervise spawn rejected: {err}"
            ))
        })?;

    Ok(Box::new(HttpUpgradeListener { local, stop, scope }) as Box<dyn TransportListener>)
}

/// unix 监听无 finalmask（入口已拒绝非空配置）：恒等空 manager 占位。
#[cfg(unix)]
fn default_tcpmask() -> Arc<xray_transport::finalmask::TcpmaskManager> {
    Arc::new(xray_transport::finalmask::TcpmaskManager::new(Vec::new()))
}

async fn do_handshake(
    conn: Box<dyn Connection>,
    server: &HttpUpgradeServer,
    tls_config: Option<Arc<tokio_rustls::rustls::ServerConfig>>,
    remote: SocketAddr,
) -> io::Result<Box<dyn Connection>> {
    // security=tls：先完成 TLS accept，再在其上做 HTTP upgrade 握手
    // （Go hub.go：tls.Server(conn) 后进 upgrade handler）；非 TLS 直连。
    // conn 已含 finalmask（bd dppv：mask 在 TLS 之下、最贴近 wire）。
    let wrapped: Box<dyn Connection> = match tls_config {
        Some(cfg) => Box::new(xray_tls::utls::server(conn, cfg).await?),
        None => conn,
    };
    let (conn, _leftover) = server.handshake_io(wrapped).await.map_err(|e| {
        io::Error::new(io::ErrorKind::ConnectionRefused, format!("HTTPUpgrade handshake: {e}"))
    })?;
    let final_conn = if conn.remote_addr_override.is_some() {
        conn
    } else {
        HttpUpgradeConnection::with_remote_addr(conn.into_inner(), remote)
    };
    Ok(Box::new(final_conn) as Box<dyn Connection>)
}

/// 构建 TLS server config（如果 security == "tls"），非 TLS 返回 None。
///
/// 对应 Go `hub.go` 的 `tlsConfig := tls.ConfigFromStreamSettings(...)`。
fn build_tls_server_config(
    settings: &StreamSettings,
) -> io::Result<Option<Arc<tokio_rustls::rustls::ServerConfig>>> {
    xray_tls::server_config::build_server_config(
        &settings.security,
        settings.security_json.as_ref(),
    )
}

/// HTTPUpgrade transport listener 句柄。
struct HttpUpgradeListener {
    local: SocketAddr,
    /// accept 泵停机信号（`close()` 唤醒 ⇒ 泵退出并 drop 监听 socket）。泵住在
    /// 本 listener 的账本里 ⇒ 不强持 `Spawned`（禁双份账本）。
    stop: Arc<tokio::sync::Notify>,
    /// 在途握手任务的托管口：`close()` 关闸（拒新 spawn，放行在途）。stop 面 =
    /// transport 族关闸档（ADR-0004 §2.2 Q1）：不杀已建立连接；Drop 不作中止
    /// 保证（ADR-0004 §2.2 Q3）。
    scope: ComponentScope,
}

impl TransportListener for HttpUpgradeListener {
    fn close(&self) -> io::Result<()> {
        // 唤醒 accept 泵：循环退出 ⇒ 监听 socket drop，端口释放。
        self.stop.notify_one();
        // 握手托管口关闸：停机后拒新握手任务（transport 族关闸档：在途按 Go 口径
        // 服务到 EOF，ADR-0004 §2.2 Q1；Drop 不作中止保证，§2.2 Q3）。
        self.scope.close_gate();
        Ok(())
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
}

impl Drop for HttpUpgradeListener {
    fn drop(&mut self) {
        // v7nqa：停机只 drop 监听句柄 → 不取消 accept task 则其继续持有 socket
        // （Go worker.close 显式 hub.Close()，worker.go:151-158；httpupgrade 侧
        // hub.go:30-32 `Close()` = `innnerListener.Close()`）。
        let _ = TransportListener::close(self);
    }
}

/// HTTP `Host` 三级回退（Go dialer.go:83-89）：
/// `config.host` → `tlsSettings.serverName`（仅 TLS 配置时参与）→ 拨号地址。
///
/// CDN 按 IP 拨号且对端校验 Host 时（hub.go:57-59），缺 serverName 级会
/// 404 unrecognized（票 gbgr）。
#[must_use]
fn resolve_upgrade_host(
    config_host: &str,
    tls_active: bool,
    server_name: Option<&str>,
    dest_address: &str,
) -> String {
    if !config_host.is_empty() {
        config_host.to_string()
    } else if tls_active {
        server_name.filter(|s| !s.is_empty()).unwrap_or(dest_address).to_string()
    } else {
        dest_address.to_string()
    }
}

/// 实际拨号：解析配置 → TCP 拨号 → TLS 包装（可选）→ HTTP upgrade 握手。
///
/// 对应 Go `dialer.go::dialhttpUpgrade` 完整流程：
/// 1. 解析 httpupgrade 配置
/// 2. TCP 拨号 (`internet.DialSystem`)
/// 3. TLS 包装（`security == "tls"` 或 `"reality"` 时）
/// 4. HTTP/1.1 upgrade 握手 (`HttpUpgradeClient::dial_over_io`)
async fn dial_httpupgrade(
    dest: &Destination,
    sockopt: &SocketOptions,
    settings: &StreamSettings,
) -> io::Result<Box<dyn Connection>> {
    let config = parse_httpupgrade_config(settings.transport_json.as_ref())?;

    // Host 三级回退（Go dialer.go:83-89）：config.host → tlsSettings.serverName
    // （仅 TLS 配置时参与）→ 拨号地址。CDN 按 IP 拨号 + 对端校验 Host 场景，
    // 缺 serverName 级会导致 404 unrecognized（票 gbgr）。
    let default_sni = dest.address().to_string();

    // 1. 可选 TLS 配置（先于 Host 回退：Go `tConfig != nil` 门槛需要它）。
    let mut tls_config = xray_tls::client_config::build_client_config(
        &settings.security,
        settings.security_json.as_ref(),
        &default_sni,
    )?;
    // tlsSettings.serverName（可空：Go `tConfig.ServerName` 空则落第三级）。
    let server_name = settings
        .security_json
        .as_ref()
        .and_then(|v| v.get("serverName"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let host = resolve_upgrade_host(
        &config.host,
        tls_config.is_some(),
        server_name.as_deref(),
        &default_sni,
    );

    // 2. TCP 拨号
    let tcp_conn = xray_transport::system_dialer::dial_system(dest, sockopt).await?;
    // finalmask（bd dppv）：Go httpupgrade/dialer.go:55-60 WrapConnClient——TCP
    // 建立后、TLS/HTTP upgrade 之前套上（首字节 = mask 头而非 GET）。空 manager
    // = 恒等。
    let tcp_conn = xray_transport::finalmask::wrap_conn_client_from_settings(settings, tcp_conn)?;

    // Go httpupgrade/dialer.go：`tls.WithNextProto("http/1.1")`——upgrade 是
    // HTTP/1.1 语义，ALPN 含 "h2" 时 CDN 协商 h2 导致 upgrade 帧解析失败。
    if let Some(cfg) = tls_config.as_mut() {
        if let Some(c) = std::sync::Arc::get_mut(cfg) {
            c.alpn_protocols = vec![b"http/1.1".to_vec()];
        }
    }

    // Go：SNI = tlsSettings.serverName（缺失用 dest）——与拨号目标解耦（CDN 场景）。
    let sni = server_name.unwrap_or_else(|| default_sni.clone());

    let upgraded_conn: Box<dyn Connection> = if let Some(cfg) = tls_config {
        // Go httpupgrade/dialer.go:68-77：fingerprint 解析成功（缺省 → chrome
        // 默认）即 UClient + WebsocketHandshakeContext（btls 真实指纹 + ALPN
        // http/1.1 重写）；非法指纹名 → GetFingerprint nil → 标准 TLS。
        // md5i 接线（2026-09-06 回归根因 = chrome 模板 ALPN h2 被 CDN 协商，
        // h1 upgrade 帧解析失败；ALPN 重写见 connect_with_alpn）。
        match xray_tls::fingerprint::get_fingerprint(fingerprint_name(settings)) {
            Ok(fp) => {
                let alpn =
                    xray_tls::utls::websocket_handshake_alpn(settings.security_json.as_ref());
                let tls_conn = xray_tls::utls::u_client_with_alpn(
                    tcp_conn,
                    &sni,
                    cfg,
                    fp,
                    None,
                    settings.security_json.as_ref(),
                    Some(&alpn),
                )
                .await
                .map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        format!("TLS handshake failed: {e}"),
                    )
                })?;
                Box::new(tls_conn) as Box<dyn Connection>
            },
            Err(_) => {
                let tls_conn = xray_tls::utls::client(tcp_conn, &sni, cfg).await.map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        format!("TLS handshake failed: {e}"),
                    )
                })?;
                Box::new(tls_conn) as Box<dyn Connection>
            },
        }
    } else {
        tcp_conn
    };

    // 3. HTTP upgrade 握手（finalmask 已在 TCP 拨号后、TLS 前 套上——直接交付，bd dppv）
    let client = HttpUpgradeClient::new(host, config.clone());
    let ed = config.ed;

    if ed > 0 {
        // 0-RTT：延迟读 101 响应，让上层先写 early data
        let httpupgrade_conn = client.dial_over_io_deferred(upgraded_conn).await.map_err(|e| {
            io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("HTTPUpgrade handshake failed: {e}"),
            )
        })?;
        Ok(Box::new(httpupgrade_conn) as Box<dyn Connection>)
    } else {
        let (httpupgrade_conn, _leftover) =
            client.dial_over_io(upgraded_conn).await.map_err(|e| {
                io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("HTTPUpgrade handshake failed: {e}"),
                )
            })?;
        Ok(Box::new(httpupgrade_conn) as Box<dyn Connection>)
    }
}

/// 从 `httpupgradeSettings` JSON 解析为强类型 [`Config`]。
///
/// 接受的 JSON 字段（对齐 Go proto JSON + 用户配置两种写法）：
/// - `host`：字符串（HTTP Host header）
/// - `path`：字符串（URL 路径）
/// - `header` 或 `headers`：`map<string,string>`（同时支持两种 key 兼容客户端配置）
/// - `ed`：u32（Early Data 长度）
/// - `acceptProxyProtocol`：bool（服务端用，客户端忽略）
///
/// `None` 或非 object 返回 [`Config::default`]。
fn parse_httpupgrade_config(json: Option<&serde_json::Value>) -> io::Result<Config> {
    let Some(v) = json else {
        return Ok(Config::default());
    };
    let Some(obj) = v.as_object() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "httpupgradeSettings must be a JSON object",
        ));
    };

    let host = obj.get("host").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let mut path = obj.get("path").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let mut ed = obj.get("ed").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
    // Go `HttpUpgradeConfig.Build`：path 中 `?ed=N` 提取为 ed 并从 path 删除
    // （Go 用户配置层唯一来源；此处优先于直接 ed 字段）。
    let (cleaned, path_ed) = crate::config::extract_ed_from_path(&path);
    path = cleaned;
    if let Some(e) = path_ed {
        ed = e;
    }
    let accept_proxy_protocol =
        obj.get("acceptProxyProtocol").and_then(|x| x.as_bool()).unwrap_or(false);

    // header / headers 二选一（proto JSON 用 "header"，用户配置常写 "headers"）。
    let header = match parse_headers(obj.get("header"))? {
        Some(h) => h,
        None => parse_headers(obj.get("headers"))?.unwrap_or_default(),
    };

    Ok(Config { host, path, header, accept_proxy_protocol, ed })
}

/// 把 JSON 子对象解析为 `HashMap<String, String>`。非 object 或缺失返回 `None`。
///
/// 非 string 值 → 硬错：Go `HttpUpgradeConfig.Headers map[string]string`
/// （infra/conf/transport_method.go:663）在 JSON 解码期就失败；静默丢 header
/// 会让伪装/鉴权头在 wire 上凭空消失（bd x0f0r）。
fn parse_headers(
    v: Option<&serde_json::Value>,
) -> io::Result<Option<std::collections::HashMap<String, String>>> {
    let Some(obj) = v.and_then(serde_json::Value::as_object) else { return Ok(None) };
    let mut map = std::collections::HashMap::with_capacity(obj.len());
    for (k, val) in obj {
        let Some(s) = val.as_str() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("httpupgradeSettings header {k:?} must be a string, got {val}"),
            ));
        };
        map.insert(k.clone(), s.to_string());
    }
    Ok(Some(map))
}

/// 读 `tlsSettings.fingerprint`（空 = 未配置）。Go `tls.GetFingerprint` 的
/// 前置解析；四个传输出站共用同款语义，与 tcp register 内联实现一致。
fn fingerprint_name(settings: &StreamSettings) -> &str {
    settings
        .security_json
        .as_ref()
        .and_then(|v| v.as_object())
        .and_then(|m| m.get("fingerprint"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
}
#[cfg(test)]
mod tests {
    use xray_transport::dialer::get_transport_dialer;

    use super::*;

    #[test]
    fn tls_server_config_none_when_security_empty() {
        let settings = StreamSettings::tcp();
        assert!(build_tls_server_config(&settings).unwrap().is_none());
    }

    #[test]
    fn fingerprint_name_reads_tls_settings() {
        let mut s = StreamSettings::tcp();
        s.security_json = Some(serde_json::json!({"fingerprint": "chrome"}));
        assert_eq!(fingerprint_name(&s), "chrome");
        // 未配置 → 空串（走标准 rustls 分支）。
        assert_eq!(fingerprint_name(&StreamSettings::tcp()), "");
    }

    #[test]
    fn parse_httpupgrade_config_none_returns_default() {
        let cfg = parse_httpupgrade_config(None).unwrap();
        assert!(cfg.host.is_empty());
        assert!(cfg.path.is_empty());
        assert_eq!(cfg.ed, 0);
        assert!(cfg.header.is_empty());
    }

    #[test]
    fn parse_httpupgrade_config_basic_fields() {
        let v: serde_json::Value =
            serde_json::from_str(r#"{"host":"h.example.com","path":"/upgrade","ed":2048}"#)
                .unwrap();
        let cfg = parse_httpupgrade_config(Some(&v)).unwrap();
        assert_eq!(cfg.host, "h.example.com");
        assert_eq!(cfg.path, "/upgrade");
        assert_eq!(cfg.ed, 2048);
    }

    /// 对齐 Go `HttpUpgradeConfig.Build`（infra/conf/transport_internet.go:186-210）：
    /// `path:"/ws?ed=2048"` → ed=2048、path 剥离 query。
    #[test]
    fn parse_httpupgrade_config_path_ed_extraction() {
        let v: serde_json::Value = serde_json::from_str(r#"{"path":"/ws?ed=2048"}"#).unwrap();
        let cfg = parse_httpupgrade_config(Some(&v)).unwrap();
        assert_eq!(cfg.path, "/ws");
        assert_eq!(cfg.ed, 2048);
    }

    /// 多参数：`ed` 提取后其余参数保留（Go `q.Del("ed")` + `q.Encode()`，按键排序）。
    #[test]
    fn parse_httpupgrade_config_path_ed_keeps_other_params() {
        let v: serde_json::Value =
            serde_json::from_str(r#"{"path":"/ws?x=1&ed=1024&y=2"}"#).unwrap();
        let cfg = parse_httpupgrade_config(Some(&v)).unwrap();
        assert_eq!(cfg.path, "/ws?x=1&y=2");
        assert_eq!(cfg.ed, 1024);
    }

    /// 非法数值：Go `Ed, _ := strconv.Atoi(...)` 忽略错误 → ed=0，但 `ed` 参数仍被删除。
    #[test]
    fn parse_httpupgrade_config_path_ed_invalid_value_zero() {
        let v: serde_json::Value = serde_json::from_str(r#"{"path":"/ws?ed=abc"}"#).unwrap();
        let cfg = parse_httpupgrade_config(Some(&v)).unwrap();
        assert_eq!(cfg.path, "/ws");
        assert_eq!(cfg.ed, 0);
    }

    /// 空值：Go `q.Get("ed") != ""` 不成立 → 整体不提取，path 原样保留。
    #[test]
    fn parse_httpupgrade_config_path_empty_ed_value_no_extraction() {
        let v: serde_json::Value = serde_json::from_str(r#"{"path":"/ws?ed="}"#).unwrap();
        let cfg = parse_httpupgrade_config(Some(&v)).unwrap();
        assert_eq!(cfg.path, "/ws?ed=");
        assert_eq!(cfg.ed, 0);
    }

    /// path 中 `?ed=` 优先于直接 `ed` 字段（Go JSON 配置层只有 path 提取一条来源）。
    #[test]
    fn parse_httpupgrade_config_path_ed_overrides_direct_field() {
        let v: serde_json::Value =
            serde_json::from_str(r#"{"path":"/ws?ed=2048","ed":4096}"#).unwrap();
        let cfg = parse_httpupgrade_config(Some(&v)).unwrap();
        assert_eq!(cfg.path, "/ws");
        assert_eq!(cfg.ed, 2048);
    }

    #[test]
    fn parse_httpupgrade_config_accepts_headers_plural() {
        let v: serde_json::Value =
            serde_json::from_str(r#"{"headers":{"X-Forwarded-For":"10.0.0.1"}}"#).unwrap();
        let cfg = parse_httpupgrade_config(Some(&v)).unwrap();
        assert_eq!(cfg.header.get("X-Forwarded-For").unwrap(), "10.0.0.1");
    }

    #[test]
    fn parse_httpupgrade_config_accepts_header_singular() {
        let v: serde_json::Value = serde_json::from_str(r#"{"header":{"X-Custom":"v"}}"#).unwrap();
        let cfg = parse_httpupgrade_config(Some(&v)).unwrap();
        assert_eq!(cfg.header.get("X-Custom").unwrap(), "v");
    }

    #[test]
    fn parse_httpupgrade_config_header_preferred_over_headers() {
        // 同时给两种 key：header（proto）优先于 headers（用户）。
        let v: serde_json::Value =
            serde_json::from_str(r#"{"header":{"K":"from-proto"},"headers":{"K":"from-user"}}"#)
                .unwrap();
        let cfg = parse_httpupgrade_config(Some(&v)).unwrap();
        assert_eq!(cfg.header.get("K").unwrap(), "from-proto");
    }

    #[test]
    fn parse_httpupgrade_config_non_object_returns_err() {
        let v: serde_json::Value = serde_json::from_str(r#""not-an-object""#).unwrap();
        let r = parse_httpupgrade_config(Some(&v));
        assert!(r.is_err());
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn parse_httpupgrade_config_rejects_non_string_header_values() {
        // bd x0f0r：Go `Headers map[string]string` 解码即失败 → Rust 硬错，
        // 不再静默丢 header（wire 上头凭空消失）。
        let v: serde_json::Value =
            serde_json::from_str(r#"{"headers":{"good":"v","bad":123}}"#).unwrap();
        let err = parse_httpupgrade_config(Some(&v)).expect_err("non-string header must reject");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("\"bad\""), "error must name the key: {err}");
    }

    #[test]
    fn parse_httpupgrade_config_accept_proxy_protocol() {
        let v: serde_json::Value = serde_json::from_str(r#"{"acceptProxyProtocol":true}"#).unwrap();
        let cfg = parse_httpupgrade_config(Some(&v)).unwrap();
        assert!(cfg.accept_proxy_protocol);
    }

    #[test]
    fn register_dialer_registers_protocol_name() {
        register_dialer().unwrap();
        assert!(get_transport_dialer("httpupgrade").is_some());
    }

    #[tokio::test]
    async fn dial_httpupgrade_connects_to_local_server() {
        use std::net::Ipv4Addr;

        use xray_common::net::{address::Address, network::Network, port::Port};

        // 启动本地 TCP listener 模拟 HTTPUpgrade 服务端。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        #[allow(clippy::disallowed_methods, reason = "测试：mock HTTPUpgrade server 任务")]
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            // 读客户端请求
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap();
            let req = std::str::from_utf8(&buf[..n]).unwrap();
            assert!(req.starts_with("GET /ws HTTP/1.1"));
            // 回 101 响应
            let resp = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
            stream.write_all(resp).await.unwrap();
            stream.flush().await.unwrap();
        });

        let dest = Destination::new(
            Address::IPv4(Ipv4Addr::LOCALHOST),
            Port::new(addr.port()),
            Network::TCP,
        );
        let settings = StreamSettings {
            protocol: "httpupgrade".to_string(),
            transport_json: Some(serde_json::json!({"path":"/ws"})),
            ..StreamSettings::tcp()
        };
        let sockopt = SocketOptions::default();
        let result = dial_httpupgrade(&dest, &sockopt, &settings).await;
        assert!(result.is_ok(), "dial should succeed: {:?}", result.err());
        let conn = result.unwrap();
        // 验证 Connection 可用
        assert!(conn.remote_addr().is_ok());
        server.await.unwrap();
    }

    /// md5i 验收：httpupgrade 出站 fingerprint=chrome → btls 真实 chrome
    /// ClientHello（多 cipher + GREASE，rustls 从不发送），ALPN 仅 http/1.1
    /// （Go `WebsocketHandshakeContext` 语义）。
    #[tokio::test]
    async fn dial_tls_fingerprint_chrome_sends_btls_hello_with_h1_alpn() {
        use std::{net::Ipv4Addr, time::Duration};

        use tokio::io::AsyncReadExt;
        use xray_common::net::{address::Address, network::Network, port::Port};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        #[allow(clippy::disallowed_methods, reason = "测试：mock HTTPUpgrade server 任务")]
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
                    .await
                    .expect("hello read timeout")
                    .unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 5 && buf[0] == 0x16 {
                    let want = 5 + (usize::from(buf[3]) << 8) + usize::from(buf[4]);
                    if buf.len() >= want {
                        break;
                    }
                }
            }
            buf
        });

        let dest = Destination::new(
            Address::IPv4(Ipv4Addr::LOCALHOST),
            Port::new(addr.port()),
            Network::TCP,
        );
        let settings = StreamSettings {
            protocol: "httpupgrade".to_string(),
            transport_json: Some(serde_json::json!({"path":"/hu"})),
            security: "tls".to_string(),
            security_json: Some(serde_json::json!({"fingerprint": "chrome"})),
            ..StreamSettings::tcp()
        };
        let result = dial_httpupgrade(&dest, &SocketOptions::default(), &settings).await;
        assert!(result.is_err(), "capture server drops conn → dial must fail");

        let hello = server.await.unwrap();
        assert_eq!(hello[0], 0x16, "TLS handshake record");
        let mut c = 43usize;
        c += 1 + usize::from(hello[c]); // session_id
        let len = (usize::from(hello[c]) << 8) + usize::from(hello[c + 1]);
        let suites = &hello[c + 2..c + 2 + len];
        assert!(len / 2 >= 12, "chrome hello must carry many ciphers");
        assert!(
            suites.chunks_exact(2).any(|s| s[0] == s[1] && (s[0] & 0x0f) == 0x0a),
            "GREASE cipher absent → not a btls chrome hello"
        );
        let mut h1_wire = vec![0x00, 0x09, 0x08];
        h1_wire.extend_from_slice(b"http/1.1");
        assert!(
            hello.windows(h1_wire.len()).any(|w| w == h1_wire.as_slice()),
            "ALPN must be http/1.1-only"
        );
    }

    /// `?ed=` 端到端往返：path 提取 ed → 客户端 0-RTT（101 前先写 early data）→
    /// 延迟读解析 101 → 读到服务端 payload。对齐 Go `dialer.go:114-118`（Ed!=0 时不预读响应）。
    #[tokio::test]
    async fn dial_httpupgrade_path_ed_early_data_roundtrip() {
        use std::{net::Ipv4Addr, time::Duration};

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use xray_common::net::{address::Address, network::Network, port::Port};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        #[allow(clippy::disallowed_methods, reason = "测试：mock HTTPUpgrade server 任务")]
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            // 1. 读完整请求头；path 应已剥离 ?ed=2048。 early data 可能与请求头同段到达（TCP
            //    合并）——保留 \r\n\r\n 之后的余留， 与生产端 hub.rs handshake_io 返回 leftover
            //    的做法一致。
            let mut req = Vec::new();
            let hdr_end = loop {
                let n = stream.read(&mut buf).await.unwrap();
                assert!(n > 0);
                req.extend_from_slice(&buf[..n]);
                if let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let req_str = String::from_utf8_lossy(&req[..hdr_end]);
            assert!(
                req_str.starts_with("GET /ws HTTP/1.1"),
                "path 应剥离 ?ed=2048，实际: {req_str}"
            );
            // 2. 收 early data（ed=0 时客户端会阻塞等 101 → 此处 5s 超时失败而非挂死）
            let mut early = req[hdr_end..].to_vec();
            while early.len() < 5 {
                let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
                    .await
                    .expect("early data 应在 101 响应之前到达")
                    .expect("stream read");
                assert!(n > 0);
                early.extend_from_slice(&buf[..n]);
            }
            assert_eq!(&early[..5], b"early");
            // 3. 回 101 + 服务端首包
            stream
                .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\npong")
                .await
                .unwrap();
            stream.flush().await.unwrap();
        });

        let dest = Destination::new(
            Address::IPv4(Ipv4Addr::LOCALHOST),
            Port::new(addr.port()),
            Network::TCP,
        );
        let settings = StreamSettings {
            protocol: "httpupgrade".to_string(),
            transport_json: Some(serde_json::json!({"path":"/ws?ed=2048"})),
            ..StreamSettings::tcp()
        };
        let mut conn = dial_httpupgrade(&dest, &SocketOptions::default(), &settings)
            .await
            .expect("dial should succeed");

        // dial 返回即可写 early data（0-RTT，无需先等 101）
        conn.write_all(b"early").await.unwrap();
        conn.flush().await.unwrap();

        // 首次 read：DeferredResponseReader 解析 101 后透传 payload
        let mut out = vec![0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(5), conn.read(&mut out))
            .await
            .expect("read 应在 101 后返回")
            .expect("read should succeed");
        assert_eq!(&out[..n], b"pong");
        server.await.unwrap();
    }

    /// Tcpmask round-trip（o54c，Go httpupgrade/dialer.go:55-60 + hub.go:145-147）：
    /// dial 与 hub 双端配置 fragment mask 后 e2e echo 收发。
    #[tokio::test]
    async fn httpupgrade_dial_hub_tcpmask_roundtrip() {
        use std::{net::Ipv4Addr, time::Duration};

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use xray_common::net::{address::Address, network::Network, port::Port};

        let finalmask = serde_json::json!({
            "tcp": [{"type": "fragment", "settings": {
                "packets_from": 1, "packets_to": 2,
                "length": {"from": 8, "to": 16}, "interval": {"from": 0, "to": 0}
            }}]
        });
        let settings = StreamSettings {
            protocol: "httpupgrade".to_string(),
            transport_json: Some(serde_json::json!({"path":"/hu"})),
            finalmask_json: Some(finalmask),
            ..StreamSettings::tcp()
        };

        let handler: ConnHandler = Arc::new(|conn| {
            #[allow(clippy::disallowed_methods, reason = "测试：echo handler 任务")]
            tokio::spawn(async move {
                let mut conn = conn;
                let mut buf = [0u8; 1024];
                loop {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if conn.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        },
                    }
                }
            });
        });
        let listener = listen_httpupgrade(
            "127.0.0.1:0".parse().unwrap(),
            &settings,
            &SocketOptions::default(),
            handler,
        )
        .await
        .expect("listen_httpupgrade");
        let addr = listener.local_addr().expect("local_addr");

        let dest = Destination::new(
            Address::IPv4(Ipv4Addr::LOCALHOST),
            Port::new(addr.port()),
            Network::TCP,
        );
        let mut conn = dial_httpupgrade(&dest, &SocketOptions::default(), &settings)
            .await
            .expect("dial_httpupgrade");

        conn.write_all(b"hello-hu-tcpmask").await.expect("write");
        // tcpmask 分片 + echo 按 chunk 回写：单次 read 可能只拿到一个分片
        // （8-16B），TCP 拆段即红（CI ubuntu 首跑实证）。循环读满 17 字节，
        // 总预算 5s；产品无问题（分片本来就不保证整段一次到达）。
        let payload = b"hello-hu-tcpmask";
        let mut got = Vec::with_capacity(payload.len());
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while got.len() < payload.len() {
            let mut buf = [0u8; 64];
            let budget = deadline.saturating_duration_since(tokio::time::Instant::now());
            let n = tokio::time::timeout(budget, conn.read(&mut buf))
                .await
                .expect("echo timeout")
                .expect("read ok");
            assert!(n > 0, "echo closed early at {}/{} bytes", got.len(), payload.len());
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(&got, payload);
    }

    /// ③ transport 级 unix 监听 roundtrip（bd lfrg③）：注册 → listen_unix →
    /// UDS 建连 → 真实 HTTP upgrade 握手（`HttpUpgradeClient::dial_over_io`
    /// over UDS）→ 字节 echo 往返 → close 后 socket 释放新连接被拒。对应 Go
    /// hub.go:134-139 `port == net.Port(0)` 分支。unix-only。
    #[cfg(unix)]
    #[tokio::test]
    async fn listen_unix_httpupgrade_roundtrip() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let _ = register_unix_listener();

        let path = std::env::temp_dir().join(format!(
            "xray-hu-unix-hub-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        let path_str = path.to_str().unwrap().to_string();
        let _ = std::fs::remove_file(&path_str);

        let handler: ConnHandler = Arc::new(|mut conn| {
            #[allow(
                clippy::disallowed_methods,
                reason = "测试：UDS echo handler 任务（unix 门控路径，Windows 不编译）"
            )]
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if conn.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        },
                    }
                }
            });
        });

        let settings = StreamSettings {
            protocol: "httpupgrade".to_string(),
            transport_json: Some(serde_json::json!({"path": "/hu"})),
            ..StreamSettings::tcp()
        };
        let listener = xray_transport::listener_registry::listen_unix(
            &path_str,
            settings,
            SocketOptions::default(),
            handler,
        )
        .await
        .expect("listen_unix(httpupgrade) 失败");
        // unix listener 无 SocketAddr：全零占位（对齐 tcp/ws hub unix 契约）。
        assert_eq!(
            listener.local_addr().expect("local_addr 失败"),
            SocketAddr::from(([0, 0, 0, 0], 0))
        );

        // 客户端：UDS 建连 → 真实 HTTP upgrade 握手 → 字节 echo 往返。
        let uds = tokio::net::UnixStream::connect(&path_str).await.expect("UDS connect 失败");
        let client = crate::client::HttpUpgradeClient::new(
            "localhost".to_string(),
            crate::config::Config { path: "/hu".into(), ..Default::default() },
        );
        let (mut conn, _leftover) = client.dial_over_io(uds).await.expect("HTTP upgrade 握手失败");

        conn.write_all(b"ping-unix").await.expect("write 失败");
        let payload = b"ping-unix";
        let mut got = Vec::with_capacity(payload.len());
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while got.len() < payload.len() {
            let mut buf = [0u8; 64];
            let budget = deadline.saturating_duration_since(tokio::time::Instant::now());
            let n = tokio::time::timeout(budget, conn.read(&mut buf))
                .await
                .expect("echo 超时")
                .expect("read 失败");
            assert!(n > 0, "echo closed early at {}/{} bytes", got.len(), payload.len());
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(&got, payload);

        listener.close().expect("close 失败");
        // close 后 socket 释放，新连接被拒（close_rejects_new_connections 同款轮询）。
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match tokio::net::UnixStream::connect(&path_str).await {
                Err(_) => break,
                Ok(_) => {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "close 后 unix socket 仍接受连接（abort 通知丢失/循环未退出）"
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                },
            }
        }
        let _ = std::fs::remove_file(&path_str);
    }

    /// unix 监听 finalmask 拒绝路径（对齐 tcp/ws hub unix 惯例：非空显式拒绝，
    /// 不静默忽略）。错误在 bind 前返回——但被测函数本身 cfg(unix)，测试随行。
    #[cfg(unix)]
    #[tokio::test]
    async fn listen_unix_httpupgrade_rejects_finalmask() {
        let settings = StreamSettings {
            protocol: "httpupgrade".to_string(),
            finalmask_json: Some(serde_json::json!({"enabled": true})),
            ..StreamSettings::tcp()
        };
        let handler: ConnHandler = Arc::new(|_| {});
        let result = listen_unix_httpupgrade(
            "/tmp/xray-hu-unix-finalmask-reject.sock".into(),
            settings,
            SocketOptions::default(),
            handler,
        )
        .await;
        let Err(e) = result else { panic!("expected finalmask rejection, got a listener") };
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        assert!(e.to_string().contains("finalmask is not supported on unix listeners"));
    }

    #[test]
    fn host_fallback_config_host_wins() {
        assert_eq!(
            resolve_upgrade_host("cdn.example.com", true, Some("sni.example.com"), "1.2.3.4"),
            "cdn.example.com"
        );
    }

    #[test]
    fn host_fallback_server_name_only_with_tls() {
        // 票 gbgr：host 未配 + TLS 时 serverName 参与回退（Go dialer.go:84-86）。
        assert_eq!(
            resolve_upgrade_host("", true, Some("sni.example.com"), "1.2.3.4"),
            "sni.example.com"
        );
        // 无 TLS 配置：Go `tConfig != nil` 不成立，serverName 不参与。
        assert_eq!(resolve_upgrade_host("", false, Some("sni.example.com"), "1.2.3.4"), "1.2.3.4");
    }

    #[test]
    fn host_fallback_dest_address_is_last_resort() {
        // serverName 缺失/空串：Go `tConfig.ServerName` 空则落 dest（dialer.go:87-89）。
        assert_eq!(resolve_upgrade_host("", true, None, "1.2.3.4"), "1.2.3.4");
        assert_eq!(resolve_upgrade_host("", true, Some(""), "1.2.3.4"), "1.2.3.4");
        assert_eq!(resolve_upgrade_host("", false, None, "1.2.3.4"), "1.2.3.4");
    }
    /// close() 后 accept task 被 abort，端口释放、新连接被拒（票 x6sp 行为面：
    /// 修复前 AtomicBool 无唤醒，parked 在 accept() 的循环永久挂起）。
    #[tokio::test]
    async fn close_rejects_new_connections() {
        use std::time::Duration;
        let settings =
            StreamSettings { protocol: "httpupgrade".to_string(), ..StreamSettings::tcp() };
        let handler: ConnHandler = Arc::new(|_| {});
        let listener = listen_httpupgrade(
            "127.0.0.1:0".parse().unwrap(),
            &settings,
            &SocketOptions::default(),
            handler,
        )
        .await
        .expect("listen_httpupgrade");
        let addr = listener.local_addr().expect("local_addr");

        listener.close().expect("close");

        // abort → TcpListener drop 是异步的：轮询直至 connect 被拒。
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            match tokio::net::TcpStream::connect(addr).await {
                Err(_) => break,
                Ok(_) => {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "close 后端口仍接受连接（僵尸 listener 未解除）"
                    );
                    tokio::time::sleep(Duration::from_millis(50)).await;
                },
            }
        }
    }

    /// v7nqa 回归锚：停机只 drop 监听句柄、不显式 close()——无 `Drop → close`
    /// 兜底时 accept task 继续持有 socket，端口在进程内继续 accept（改前必挂）。
    #[tokio::test]
    async fn drop_without_close_rejects_new_connections() {
        use std::time::Duration;
        let settings =
            StreamSettings { protocol: "httpupgrade".to_string(), ..StreamSettings::tcp() };
        let handler: ConnHandler = Arc::new(|_| {});
        let listener = listen_httpupgrade(
            "127.0.0.1:0".parse().unwrap(),
            &settings,
            &SocketOptions::default(),
            handler,
        )
        .await
        .expect("listen_httpupgrade");
        let addr = listener.local_addr().expect("local_addr");
        tokio::net::TcpStream::connect(addr).await.expect("drop 前应可连接");

        drop(listener); // 只 drop，不调 close——走 Drop 兜底

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            match tokio::net::TcpStream::connect(addr).await {
                Err(_) => break,
                Ok(_) => {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "drop 后端口仍接受连接（Drop→close 未生效/accept task 未终止）"
                    );
                    tokio::time::sleep(Duration::from_millis(50)).await;
                },
            }
        }
    }

    /// x8ozl：accept_proxy 开启后「只连不发 PROXY 头」的连接不堵 accept 循环。
    /// 两段式机制（bd 0wvne 已落地，本票钉行为）：accept 循环只取裸连接（零
    /// 握手），PROXY 解析在 spawn 出的握手任务里受首字节窗（1s）+ 合并窗（4s）
    /// 约束——静默连接被清，正常客户端（PROXY 头 + GET upgrade）仍被立即服务。
    /// 缺陷形态（解析回 accept 循环内裸 read_exact）= A 占死循环，B 永不被
    /// accept → 8s 保险伞触发红。
    #[tokio::test]
    async fn accept_proxy_silent_conn_does_not_block_upgrade_loop() {
        use std::{
            sync::atomic::{AtomicUsize, Ordering},
            time::{Duration, Instant},
        };

        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let settings = StreamSettings {
            protocol: "httpupgrade".to_string(),
            transport_json: Some(serde_json::json!({
                "acceptProxyProtocol": true,
                "path": "/ws"
            })),
            ..StreamSettings::tcp()
        };
        let served = std::sync::Arc::new(AtomicUsize::new(0));
        let served_c = std::sync::Arc::clone(&served);
        let handler: ConnHandler = Arc::new(move |_| {
            served_c.fetch_add(1, Ordering::SeqCst);
        });
        let listener = listen_httpupgrade(
            "127.0.0.1:0".parse().unwrap(),
            &settings,
            &SocketOptions::default(),
            handler,
        )
        .await
        .expect("listen_httpupgrade");
        let addr = listener.local_addr().expect("local_addr");

        // 坏连接 A：连上不发任何字节，且保持打开（forget = 不发 FIN——EOF 会立即
        // 解除读阻塞，测不出「无界等头」）。
        let silent = tokio::net::TcpStream::connect(addr).await.expect("connect A");
        std::mem::forget(silent);

        // 好连接 B：完整 PROXY v2 头 + GET upgrade。
        let fake_src: SocketAddr = "198.51.100.20:40000".parse().unwrap();
        let mut good = tokio::net::TcpStream::connect(addr).await.expect("connect B");
        good.write_all(&xray_transport::build_proxy_header(2, fake_src, addr)).await.unwrap();
        good.write_all(
            b"GET /ws HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        )
        .await
        .unwrap();

        // B 必须被立即服务（101 响应）；缺陷形态下 B 永不被 accept → 伞触发红。
        let started = Instant::now();
        let mut buf = vec![0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(8), good.read(&mut buf))
            .await
            .expect("B 未被静默连接堵住（accept 循环被 PROXY 解析占死，8s 保险伞触发）")
            .expect("server closed early");
        let elapsed = started.elapsed();
        let resp = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(resp.starts_with("HTTP/1.1 101"), "非 101 响应: {resp:?}");
        assert!(elapsed < Duration::from_secs(4), "B 被拖慢: {elapsed:?}");

        // 等 A 的首字节窗（1s）走完：A 不进 handler，恰好 B 一条被服务。
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert_eq!(
            served.load(Ordering::SeqCst),
            1,
            "只有 B 进 handler（A 被首字节窗清掉，未被误服务）"
        );

        listener.close().expect("close");
    }

    /// ADR-0004 §2.6 A2（transport 族关闸档）：`TransportListener::close()` 关闸
    /// 后拒新握手任务，**且**在途握手任务不由此口中止——放行后照样跑完。
    ///
    /// 反证：若 `close()` 把在途任务一起中止（或闸没关），本测试的「拒发」或
    /// 「放行后跑完」必红。
    #[tokio::test]
    async fn httpupgrade_listener_scope_a2_gate_closes_but_keeps_in_flight() {
        use std::sync::atomic::{AtomicBool, Ordering};

        // accept 泵停机信号：本测试不跑泵，只验 close() 的关闸面。
        let listener = HttpUpgradeListener {
            local: "127.0.0.1:0".parse().expect("addr"),
            stop: Arc::new(tokio::sync::Notify::new()),
            scope: ComponentScope::new("httpupgrade-accept:a2-test"),
        };

        let release = Arc::new(tokio::sync::Notify::new());
        let finished = Arc::new(AtomicBool::new(false));
        let (task_release, task_finished) = (Arc::clone(&release), Arc::clone(&finished));
        listener
            .scope
            .spawn(async move {
                task_release.notified().await;
                task_finished.store(true, Ordering::SeqCst);
            })
            .expect("新建 scope 必须受理握手任务");

        TransportListener::close(&listener).expect("close");
        assert!(listener.scope.spawn(async {}).is_err(), "关闸后必须拒新握手任务");
        assert_eq!(listener.scope.in_flight(), 1, "在途握手任务关闸后仍在账本内");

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
