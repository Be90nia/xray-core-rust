//! WebSocket transport dialer + listener 注册：
//!
//! 对应 Go `transport/internet/websocket/dialer.go::init()` 中的
//! `internet.RegisterTransportDialer(protocolName, Dial(...))` 和
//! `transport/internet/websocket/hub.go::init()` 中的
//! `internet.RegisterTransportListener(protocolName, ListenWS)`。
//!
//! ## 调用
//!
//! 进程启动时调用一次 [`register_dialer`] 和 [`register_listener`]；
//!
//! 对应 Go `transport/internet/websocket/dialer.go::init()` 中的
//! `internet.RegisterTransportDialer(protocolName, Dial(...))`。
//!
//! ## 调用
//!
//! 进程启动时调用一次 [`register_dialer`]；幂等——重复注册的 `AlreadyExists` 被忽略。

use std::{io, net::SocketAddr, sync::Arc};

use xray_common::net::destination::Destination;
use xray_frame::scope::ComponentScope;
use xray_transport::{
    accept_policy::{
        AcceptErrorKind, backoff_if_not_connection, repeat_hint, supervise_accept_loop,
    },
    connection::Connection,
    dialer::{StreamSettings, TransportDialFn, register_transport_dialer},
    handshake_gate::HandshakeGate,
    ignore_already_exists,
    listener_registry::{
        ConnHandler, TransportListenFn, TransportListener, register_transport_listener,
    },
};

use crate::{
    client::{DelayDialConn, DialFactory, DialParams, dial_with_params},
    config::Config,
    error::WsError,
    pool::{PoolKey, WsConnectionPool, global_pool, handshake_identity_digest},
};

/// 注册 WebSocket transport dialer。
///
/// 协议名同时注册 `"ws"` 和 `"websocket"`——Go 端用 `"websocket"`，JSON `network`
/// 字段在客户端配置里常写 `"ws"`，两者都映射到本 dialer。
///
/// 幂等：重复调用忽略 `AlreadyExists`（对齐 Go `init()` 在测试中多次执行的容错）。
pub fn register_dialer() -> io::Result<()> {
    let dialer: TransportDialFn = Arc::new(move |dest, sockopt, settings| {
        // TransportDialFn 返回 'static future，必须在进入 async block 前拥有数据。
        let dest = dest.clone();
        let sockopt = sockopt.clone();
        let settings = settings.clone();
        // bd w5jhf：socketSettings（含显式 receiveBufferSize）随拨号下发。
        Box::pin(async move { dial_ws(&dest, &sockopt, &settings).await })
    });
    // 幂等放行 `AlreadyExists`，其余失败上抛（bd k2tq1：禁 `let _ =`）。
    ignore_already_exists(register_transport_dialer("ws", dialer.clone()))?;
    ignore_already_exists(register_transport_dialer("websocket", dialer))?;
    Ok(())
}

/// 注册 WebSocket transport listener。
///
/// 协议名同时注册 `"ws"` 和 `"websocket"`，与 [`register_dialer`] 一致。
///
/// 当前实现：绑定 TCP + spawn accept loop（每个新连接做 WS 握手后调用 ConnHandler）。
/// TLS 包装由 stream settings 的 security 字段决定——`"tls"` 时自动包装 TLS accept。
///
/// 幂等：重复调用忽略 `AlreadyExists`。
pub fn register_listener() -> io::Result<()> {
    let listen_fn: TransportListenFn = Arc::new(move |addr, settings, sockopt, handler| {
        let settings = settings.clone();
        let handler = handler.clone();
        let trusted = sockopt.trusted_x_forwarded_for.clone();
        Box::pin(async move { listen_ws(addr, &settings, &handler, trusted).await })
    });
    ignore_already_exists(register_transport_listener("ws", listen_fn.clone()))?;
    ignore_already_exists(register_transport_listener("websocket", listen_fn))?;
    Ok(())
}

/// 注册 WebSocket transport 的 unix 监听（对应 Go hub.go:100-104 `port==0`
/// → `net.UnixAddr` 分支）。
///
/// 协议名同时注册 `"ws"` 和 `"websocket"`，与 [`register_listener`] 一致。
/// 必须在使用 `listener_registry::listen_unix("ws", ...)` 之前调用。
/// 幂等：重复调用忽略 `AlreadyExists`。
#[cfg(unix)]
pub fn register_unix_listener() -> io::Result<()> {
    use xray_transport::listener_registry::{
        UnixTransportListenFn, register_transport_unix_listener,
    };
    let listen_fn: UnixTransportListenFn = Arc::new(move |path, settings, sockopt, handler| {
        Box::pin(async move { listen_unix_ws(path, settings, sockopt, handler).await })
    });
    ignore_already_exists(register_transport_unix_listener("ws", listen_fn.clone()))?;
    ignore_already_exists(register_transport_unix_listener("websocket", listen_fn))?;
    Ok(())
}

/// 实际监听：解析 wsSettings → bind WsListener → spawn accept loop。
///
/// `trusted` = `sockopt.trustedXForwardedFor`（Go hub.go:117-121 socketSettings
/// 透传给 requestHandler；空名单 = 永不采纳 XFF）。
async fn listen_ws(
    addr: SocketAddr,
    settings: &StreamSettings,
    handler: &ConnHandler,
    trusted: Vec<String>,
) -> io::Result<Box<dyn TransportListener>> {
    let config = parse_ws_config(settings.transport_json.as_ref())?;
    let ws_config = Arc::new(config);

    let mut ws_listener =
        crate::server::WsListener::bind(addr, ws_config.clone()).await.map_err(io::Error::other)?;
    ws_listener.trusted_x_forwarded_for = trusted;

    // finalmask（bd dppv）：Go hub.go:107 `FinalMask.Listen` 替换底层 listener，
    // TLS/WS 握手跑在 mask 内——由 WsListener 在 ws 握手前 wrap 每条 accept
    // conn（空 manager = 恒等）。
    ws_listener.tcpmask =
        Some(Arc::new(xray_transport::finalmask::build_tcpmask_manager_from_json(
            settings.finalmask_json.as_ref(),
        )?));

    let local_addr = ws_listener.local_addr().map_err(io::Error::other)?;
    let tls_config = build_tls_config(settings)?;
    spawn_ws_accept_loop(
        ws_listener,
        tls_config,
        handler.clone(),
        "ws",
        local_addr.to_string(),
        local_addr,
    )
}

/// unix 路径 WS 监听（对应 Go hub.go:100-104 `port == net.Port(0)` 分支：
/// `net.UnixAddr` → `internet.ListenSystem`，TLS/WS 握手层全复用）。
///
/// Go 该分支支持 `FinalMask.Listen(ctx, unixAddr)`；Rust tcpmask 为 TCP 语义
/// 载体，unix 上无对应能力——非空显式拒绝而非静默忽略（对齐 tcp hub unix
/// finalmask 拒绝惯例）。
#[cfg(unix)]
async fn listen_unix_ws(
    path: String,
    settings: StreamSettings,
    sockopt: xray_transport::sockopt::SocketOptions,
    handler: ConnHandler,
) -> io::Result<Box<dyn TransportListener>> {
    if settings.finalmask_json.as_ref().is_some_and(|v| !v.is_null()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "finalmask is not supported on unix listeners; remove the finalmask key",
        ));
    }
    let config = parse_ws_config(settings.transport_json.as_ref())?;
    // trusted 来自 sockopt（Go socketSettings.TrustedXForwardedFor 同样作用于 unix）。
    let trusted = sockopt.trusted_x_forwarded_for.clone();
    let mut ws_listener =
        crate::server::WsListener::bind_unix(&path, sockopt, vec![Arc::new(config)])
            .await
            .map_err(io::Error::other)?;
    ws_listener.trusted_x_forwarded_for = trusted;

    let local_addr = ws_listener.local_addr().map_err(io::Error::other)?;
    let tls_config = build_tls_config(&settings)?;
    spawn_ws_accept_loop(ws_listener, tls_config, handler, "ws-unix", path, local_addr)
}

/// 按 security 构造可选 TLS acceptor（TCP 与 unix 监听共用）。
///
/// `build_server_config` 自洽：非 `tls`/`reality`（含 `"none"`/空）返回
/// `Ok(None)`——对应 Go hub.go:126-132 `tls.ConfigFromStreamSettings` 判空，
/// unix listener 同样可包。
fn build_tls_config(
    settings: &StreamSettings,
) -> io::Result<Option<Arc<tokio_rustls::rustls::ServerConfig>>> {
    xray_tls::server_config::build_server_config(
        &settings.security,
        settings.security_json.as_ref(),
    )
}

/// spawn ws accept 循环（TCP 与 unix 监听共用）：TLS 可选 + accept_policy
/// 错误处置（错误永不退出，唯一出口 close_notify）+ 意外退出监控。
///
/// `ident` 进日志标识监听（TCP = local_addr；unix = socket 路径，unix 无有
/// 意义的 local_addr）。
fn spawn_ws_accept_loop(
    ws_listener: crate::server::WsListener,
    tls_config: Option<Arc<tokio_rustls::rustls::ServerConfig>>,
    handler: ConnHandler,
    tag: &'static str,
    ident: String,
    local_addr: SocketAddr,
) -> io::Result<Box<dyn TransportListener>> {
    let close_notify = Arc::new(tokio::sync::Notify::new());
    let close_notify_clone = close_notify.clone();
    let log_ident = ident.clone();
    // 每连接握手模板（配置/信任名单/finalmask/TLS）一次取出，spawn 出的任务
    // clone 自持；listener 本体留在循环内 ⇒ close 后端口立即释放。
    let template = ws_listener.handshake_template(tls_config);
    // 握手闸（判据 3）：并发有界 + 满即 fail-fast（不排队）。生产 256MB 小机场，
    // 上界核算见 `xray_transport::handshake_gate::MAX_INFLIGHT_HANDSHAKES`。
    let gate = HandshakeGate::new(xray_transport::handshake_gate::effective_inflight_limit());
    // 握手任务托管口（CLAUDE.md §3.5.6 ①「接管类必须托管」）：
    // `xray_frame::scope::ComponentScope` 组合包装 udf `FxScope`。stop 面 =
    // transport 族关闸档（ADR-0004 §2.2 Q1）：close 只拒新握手，不杀已建立
    // 连接（Go 26.10.17 `listener.Close()` 口径，在途服务到 EOF）；无 drain 面
    // ⇒ 不声称 abort；Drop 不作中止保证（ADR-0004 §2.2 Q3）。
    let scope = ComponentScope::new(format!("ws-accept:{ident}"));
    // accept 泵住在同一本账（bd 29sgj）⇒ 泵内再 spawn 只持弱引用句柄（B2 破环）。
    let loop_scope = scope.downgrade();
    let accept_loop_handle = scope
        .spawn(async move {
        // Arc<str>：每连接任务都要日志标识，克隆不分配。
        let ident: Arc<str> = Arc::from(log_ident);
        loop {
            tokio::select! {
                // 只 accept 裸连接：握手（PROXY/TLS/WS upgrade）全部在 spawn 出的
                // 任务里（Go `http.Server.Serve` per-conn goroutine）。bd 0wvne：
                // 此前握手在循环内 await，单条「连了不握手」的探测连接独占循环
                // 4~7s（生产 75 次/分钟 ⇒ 循环 100% 被占住）。
                result = ws_listener.accept_raw() => {
                    match result {
                        Ok(raw) => {
                            // 握手闸满 ⇒ fail-fast 丢弃（drop = 对端见 FIN/RST），
                            // 不排队（排队 = 内存与请求数同涨）。
                            let Some(permit) = gate.try_admit() else {
                                gate.record_reject(tag);
                                drop(raw);
                                continue;
                            };
                            let template = template.clone();
                            let handler = handler.clone();
                            let ident = Arc::clone(&ident);
                            let task_gate = Arc::clone(&gate);
                            if loop_scope
                                .spawn(async move {
                                    // permit 随任务结束释放（并发上界的作用域）。
                                    let _permit = permit;
                                    match template.handshake(raw).await {
                                        Ok(accepted) => handler(accepted.conn),
                                        // 握手错误 = 单连接级（原 accept_conn 内握手错误的
                                        // 同口径分级）；退避只对 accept 错误有意义。
                                        Err(e) => {
                                            task_gate.record_failure(tag, &e);
                                            match accept_kind(&e) {
                                                AcceptErrorKind::Connection => crate::LOG.debug(format!(
                                                    "tag={tag} error={e} ws inbound: 单连接级握手错误，继续监听"
                                                )),
                                                kind => crate::LOG.warn(format!(
                                                    "tag={tag} local={ident} error={e} ws inbound: 握手错误（{kind:?}），继续监听"
                                                )),
                                            }
                                        },
                                    }
                                })
                                .is_err()
                            {
                                // scope 已关（停机中）：托管口自身已 warn 留痕，连接随 raw 释放。
                                gate.record_reject(tag);
                            }
                        }
                        // 错误永不退出（accept_policy 铁律）：退出唯一来源是
                        // close_notify 分支。生产杀手链：TLS 握手成功后客户端断开 →
                        // rustls PeerClosed（"peer closed connection without sending
                        // TLS alert"）→ tungstenite Error::Io → WsError::Tungstenite，
                        // 文本含小写 "closed" 曾命中旧 contains("closed") => break，
                        // 整个 443 监听静默消失且日志零线索。
                        Err(e) => {
                            match accept_kind(&e) {
                                AcceptErrorKind::Resource => {
                                    crate::LOG.warn(format!("tag={tag} local={ident} error={e} ws inbound: 资源/瞬时类 accept 错误，退避 500ms 后继续"));
                                    if let WsError::Io(io_err) = &e {
                                        backoff_if_not_connection(io_err).await;
                                    }
                                }
                                AcceptErrorKind::Connection => {
                                    crate::LOG.debug(format!("tag={tag} error={e} ws inbound: 单连接级 accept 错误，继续监听"));
                                }
                                AcceptErrorKind::Unknown => {
                                    // A3：同文本连续重复降 debug，且退避 500ms（改前裸 continue 会忙旋）。
                                    let io_err = io::Error::other(e.to_string());
                                    match repeat_hint(&io_err) {
                                        Some(n) => crate::LOG.debug(format!("tag={tag} local={ident} error={e} ws inbound: accept 错误（未知类别）连续第 {n} 次，退避 500ms 后继续")),
                                        None => crate::LOG.warn(format!("tag={tag} local={ident} error={e} ws inbound: accept 错误（未知类别），退避 500ms 后继续")),
                                    }
                                    backoff_if_not_connection(&io_err).await;
                                }
                            }
                        }
                    }
                }
                _ = close_notify_clone.notified() => break,
            }
        }
        })
        // 监听启动期 spawn（fresh scope 首批）：任何拒发（含容量触顶）⇒ 干净
        // 报错拒起（R3/F-2：禁 panic、禁半启动）。
        .map_err(|err| io::Error::other(format!("ws {ident} accept loop spawn rejected: {err}")))?;
    // 意外退出监控：循环只应经 close_notify 分支退出；panic（如 handler 回调
    // panic 沿任务栈炸掉 accept task）会静默杀掉监听——error! 兜底发声。
    // 监控与泵同账（bd 29sgj）：句柄两吃 `Spawned::join()`（TaskError 分类）。
    let supervise_label = ident.clone();
    scope.spawn(supervise_accept_loop(tag, ident, accept_loop_handle.join())).map_err(|err| {
        io::Error::other(format!("ws {supervise_label} supervise spawn rejected: {err}"))
    })?;

    Ok(Box::new(WsTransportListener { local_addr, close_notify, scope }))
}

/// WebSocket `TransportListener` wrapper。持有 local_addr + close 通知 + 握手任务托管口。
struct WsTransportListener {
    local_addr: SocketAddr,
    close_notify: Arc<tokio::sync::Notify>,
    /// 在途握手任务的托管口：`close()` 关闸（拒新 spawn，放行在途）。stop 面 =
    /// transport 族关闸档（ADR-0004 §2.2 Q1）：不杀已建立连接；Drop 不作中止
    /// 保证（ADR-0004 §2.2 Q3）。
    scope: ComponentScope,
}

impl TransportListener for WsTransportListener {
    fn close(&self) -> io::Result<()> {
        // notify_one 存 permit：close 落在 accept 循环重新注册 notified() 的窗口内
        // 也不丢失（notify_waiters 只唤醒已注册 waiter，会留下永久 accept 的僵尸）。
        // 底层 TcpListener 在 WsListener drop 时关闭。
        self.close_notify.notify_one();
        // 握手托管口关闸：停机后拒新握手任务（transport 族关闸档：在途按 Go 口径
        // 服务到 EOF，ADR-0004 §2.2 Q1；Drop 不作中止保证，§2.2 Q3）。
        self.scope.close_gate();
        Ok(())
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }
}

impl Drop for WsTransportListener {
    fn drop(&mut self) {
        // v7nqa：inbound 停机只 drop 监听句柄、不显式调 close——不通知则 accept
        // 循环继续持有 WsListener（含 socket），端口在进程内继续 accept（Go
        // worker.close 显式 hub.Close()，proxyman/inbound/worker.go:151-158；
        // ws 侧 hub.go:154-156 `Close()` = `listener.Close()`）。
        let _ = TransportListener::close(self);
    }
}

/// 有效 HTTP `Host` header：`wsSettings.host` → `tlsSettings.serverName` → dest
/// 地址（与 `client.rs::build_request` 的握手 Host 回退同源），归一化为 trim +
/// ASCII 小写（Host 大小写不敏感，避免仅大小写不同的配置互不复用）。
fn effective_host_header(config: &Config, sni: Option<&str>, dest: &Destination) -> String {
    let fallback = dest.address().to_string();
    let raw = if !config.host.is_empty() {
        config.host.as_str()
    } else if let Some(sni) = sni.filter(|s| !s.is_empty()) {
        sni
    } else {
        fallback.as_str()
    };
    raw.trim().to_ascii_lowercase()
}

/// 构造预连接池 key——`dial_ws` 与测试共用唯一构造点。
///
/// key 决定两条 outbound 能否复用同一条已握手连接，必须覆盖全部握手可见差异：
/// TCP 目标 / WS path / SNI / 指纹 / finalmask / **有效 Host header** /
/// **TLS 身份摘要**（GH #210）。
fn pool_key_for(
    dest: &Destination,
    settings: &StreamSettings,
    config: &Config,
    masked: bool,
) -> PoolKey {
    let tls_server_name = security_str(settings, "serverName");
    PoolKey {
        host: dest.address().to_string(),
        port: dest.port().value(),
        path: config.normalized_path(),
        host_header: effective_host_header(config, tls_server_name.as_deref(), dest),
        tls_server_name: tls_server_name.clone(),
        fingerprint: security_str(settings, "fingerprint"),
        mask: masked,
        handshake_identity: handshake_identity_digest(
            &settings.security,
            settings.security_json.as_ref(),
            &config.header,
        ),
    }
    .normalized()
}

/// 惰性拨号参数（GH #211）：TLS 客户端配置的构建（自定义根 / pin / 客户端
/// 证书 / 系统信任库解析）推迟到**真正要拨号**时。
///
/// 池命中路径交付的是已握手连接，配置再建一份纯属白付（`build_client_config`
/// 每次都要拷信任根，`useSystemCA` 还要读整份 OS 信任库）；补拨任务也要先过
/// `begin_preconnect` 名额闸门才值得建。
#[derive(Clone)]
struct LazyDialParams {
    config: Config,
    destination: Destination,
    /// `streamSettings.security`（`tls`/`reality`/空）。
    security: String,
    /// `tlsSettings` 原文（信任根 / verifier / ALPN 伪装解析用）。
    security_json: Option<serde_json::Value>,
    /// 缺省 SNI = dest 地址（与 Go `serverName = dest address` 一致）。
    default_sni: String,
    tls_server_name: Option<String>,
    fingerprint: Option<String>,
    tcpmask: Arc<xray_transport::finalmask::TcpmaskManager>,
    sockopt: xray_transport::sockopt::SocketOptions,
}

impl LazyDialParams {
    /// 构建一次 [`DialParams`]（含 TLS 客户端配置）；只在真要拨号时调用。
    fn build(&self) -> io::Result<DialParams> {
        Ok(DialParams {
            config: self.config.clone(),
            destination: self.destination.clone(),
            tls_config: ws_tls_config(
                &self.security,
                self.security_json.as_ref(),
                &self.default_sni,
            )?,
            tls_server_name: self.tls_server_name.clone(),
            fingerprint: self.fingerprint.clone(),
            security_json: self.security_json.clone(),
            tcpmask: Some(Arc::clone(&self.tcpmask)),
            sockopt: self.sockopt.clone(),
        })
    }
}

/// WS 客户端 TLS 配置：`build_client_config` + Go `websocket/dialer.go` 的
/// `tls.WithNextProto("http/1.1")`。
///
/// ALPN 只留 `http/1.1`：WS upgrade 是 HTTP/1.1 语义；默认 ALPN 含 "h2" 时 CDN
/// （Cloudflare）会协商 h2，随后 tungstenite 发 HTTP/1.1 upgrade 被 h2 帧流
/// 打断（httparse: invalid HTTP version）。
fn ws_tls_config(
    security: &str,
    security_json: Option<&serde_json::Value>,
    server_name: &str,
) -> io::Result<Option<Arc<rustls::ClientConfig>>> {
    let mut tls_config =
        xray_tls::client_config::build_client_config(security, security_json, server_name)?;
    if let Some(cfg) = tls_config.as_mut() {
        if let Some(c) = Arc::get_mut(cfg) {
            c.alpn_protocols = vec![b"http/1.1".to_vec()];
        }
    }
    Ok(tls_config)
}

/// 实际拨号：解析 wsSettings → 池查询/拨号 → 包装为 Connection。
/// （TLS 配置在真拨号前才构建，见 [`LazyDialParams`]。）
async fn dial_ws(
    dest: &Destination,
    sockopt: &xray_transport::sockopt::SocketOptions,
    settings: &StreamSettings,
) -> io::Result<Box<dyn Connection>> {
    let config = parse_ws_config(settings.transport_json.as_ref())?;
    let tls_server_name = security_str(settings, "serverName");
    let fingerprint = security_str(settings, "fingerprint");

    // finalmask（bd dppv）：manager 随 DialParams 进 dial()，在 TLS/WS 握手前套上
    // （Go dialer.go:49-62 NetDial 层序，首字节 = mask 头）；空 manager = 恒等。
    // 按配置内容复用（bd nzli6）：xmc 派生 67ms 只在首次构建付一次。
    let tcpmask = xray_transport::finalmask::shared_tcpmask_manager_from_json(
        settings.finalmask_json.as_ref(),
    )?;
    let lazy = LazyDialParams {
        config,
        destination: dest.clone(),
        security: settings.security.clone(),
        security_json: settings.security_json.clone(),
        default_sni: dest.address().to_string(),
        tls_server_name,
        fingerprint,
        tcpmask,
        sockopt: sockopt.clone(),
    };

    // Go dialer.go:24-33 + 168-221 delayDialConn：Ed > 0 时拨号推迟到首次
    // Write，首包 ≤ Ed 以 early data 进握手头（0-RTT），Read 阻塞至拨号完成。
    if lazy.config.ed > 0 {
        let ed = lazy.config.ed;
        // ED 路径必拨号：立即构建，配置错误仍在 dial 期（而非首写）暴露。
        let params = lazy.build()?;
        let factory: DialFactory = Arc::new(move |ed_bytes| {
            let params = params.clone();
            Box::pin(async move {
                let conn = dial_with_params(params, ed_bytes).await.map_err(io::Error::other)?;
                Ok(Box::new(conn) as Box<dyn Connection>)
            })
        });
        return Ok(Box::new(DelayDialConn::new(ed, factory)));
    }

    // ===== 预连接池（virgin-connection pool，bd k9qg → ss-ws 池票修订）=====
    // 池启用条件：`Config::pool_size > 0`（**缺省 12 = 开池**；bd s8eio 复议：
    // 缺省 0 关池实测经 CF 的 ws 节点 TTFB 慢 33%，判为真倒退）。显式
    // `wsSettings.poolSize: 0` 关池（需严格对齐 Go 无池时用）。key 必须包含
    // 全部握手可见差异（host/port/path/SNI/指纹/有效 Host header/TLS 身份），
    // 构造点唯一 = [`pool_key_for`]（GH #210）。
    let pool_key = pool_key_for(dest, settings, &lazy.config, !lazy.tcpmask.tcpmasks.is_empty());
    let pool = global_pool();
    // 首次解析到 wsSettings 时按 Config::pool_size 重新配置全局池；后续 inbound
    // 配置变更不传播（单进程池容量固定）。
    if lazy.config.pool_size > 0 && !pool.config_initialized() {
        pool.init_config(lazy.config.pool_size as usize);
    }
    let pool_enabled = lazy.config.pool_size > 0 && pool.enabled();

    if pool_enabled {
        // 只取预连接（握手完成、零内层字节）；交付即触发后台补拨维持库存。
        // 命中路径**不构建** TLS 配置（GH #211）——配置只在真拨号时付一次。
        if let Some(cached) = pool.try_acquire(&pool_key).await {
            spawn_replenish(&pool, &pool_key, lazy.clone());
            // finalmask 已在拨号内（TLS/WS 握手前）套上——直接交付，禁二次 wrap。
            return Ok(cached);
        }
    }

    // 预连接未命中 / 池未启用：现拨（finalmask 在 dial 内 TLS/WS 握手前套上，
    // 首字节 = mask 头，Go dialer.go:49-62 层序）。
    let dial_params = lazy.build()?;
    let raw_conn = dial_with_params(dial_params.clone(), None).await.map_err(io::Error::other)?;

    // 交付后 burst 补拨：缓存未命中说明池空，burst 触发并行拨号尽快填到
    // `max_idle_per_key`，下一波 dial_ws 即可命中预连接。池未启用时 +
    // 缓存命中后 + delayDial（ED）路径不调用 burst——前者浪费 spawn，后者
    // 由 [`register_dialer`] 后续 dial_ws 触发各自的 replenish。
    if pool_enabled {
        spawn_replenish_burst(&pool, &pool_key, lazy);
    }
    Ok(Box::new(raw_conn))
}

/// 预连接补拨：spawn 后台拨号（完整 TCP+TLS+ws 握手），成功入池、失败放弃名额。
///
/// 预连接尽力而为：补拨失败不影响交付路径（caller 已拿到连接），失败原因
/// debug 记录；名额在任务内 begin/end 配对，不漏记。
fn spawn_replenish(pool: &Arc<WsConnectionPool>, key: &PoolKey, lazy: LazyDialParams) {
    let pool = pool.clone();
    let key = key.clone();
    // §3.5.6 托管接线：池为进程级单例（global_pool LazyLock），补拨任务寿命 =
    // 池 ⇒ 归进程级托管 scope（compat::spawn）；闸关（进程收尾）即不补（尽力
    // 而为语义，debug 留痕非静默）。
    if xray_frame::compat::spawn(async move {
        if !pool.begin_preconnect(&key).await {
            return;
        }
        // 闸门放行才构建 TLS 配置（GH #211）：池满时补拨被拒，零配置构建。
        let result = match lazy.build() {
            Ok(params) => dial_with_params(params, None)
                .await
                .map(|conn| Box::new(conn) as Box<dyn Connection>)
                .map_err(io::Error::other),
            Err(e) => Err(e),
        };
        pool.end_preconnect(&key);
        match result {
            Ok(conn) => pool.release(key, conn).await,
            Err(e) => crate::LOG.debug(format!(
                "key={} error={e} ws pool replenish dial failed",
                key.short_label()
            )),
        }
    })
    .is_err()
    {
        crate::LOG.debug("ws pool replenish: process scope closed at shutdown, skipped");
    }
}

/// 预连接 burst 补拨：一次性发起 `BURST_REPLENISH_FANOUT` 个并行拨号，全部由
/// 池的 `begin_preconnect` 名额闸门把关——池满时多余的 spawn 任务立刻被闸门
/// 拒绝，零额外开销。Chrome 整页 burst（>5 个 subresource 同时打开）场景下，
/// 单条 replenish 任务跟不上拨号节拍；fanout=3 让 burst 后第一波后续 dial
/// 拿到预连接的命中率从 ~40% 提升到 ~80%（与 `poolSize` 容量叠加生效）。
///
/// 设计约束：virgin-only / used 永不回池红线由 [`spawn_replenish`] 内 `release`
/// 路径守住，本函数仅在 `spawn_replenish` 之外多发起若干拨号线——每条仍是
/// 干净拨号 → 握手完成 → 入池（承载 0 字节）。
///
/// ponytail: fanout 选 3 而非更大——burst 实际就是 6-15 并发 dial_ws，每条
/// dial_ws 已自带 1 条 replenish；fanout=3 叠加 → 总并发补拨 ≈ caller 数 × 3，
/// 已能填满 12 的池（实际网关/握手端瓶颈 100-300ms/条，3-4 条并发是甜点）。
/// 上限硬约束由池的 `max_idle_per_key` 兜底，配置改大 fanout 也无需改此处。
const BURST_REPLENISH_FANOUT: usize = 3;

/// 触发一次 burst：除主 [`spawn_replenish`] 外多发起 `BURST_REPLENISH_FANOUT`
/// 条平行补拨——caller 已在缓存未命中分支（或首次现拨后）调一次，池空期一并
/// 填满库存。命名 `replenish_burst` 强调「短时高并发补充」而非持续后台补拨。
fn spawn_replenish_burst(pool: &Arc<WsConnectionPool>, key: &PoolKey, lazy: LazyDialParams) {
    spawn_replenish(pool, key, lazy.clone());
    for _ in 1..BURST_REPLENISH_FANOUT {
        spawn_replenish(pool, key, lazy.clone());
    }
}

/// security_json 顶层字符串字段提取（serverName / fingerprint）。
fn security_str(settings: &StreamSettings, key: &str) -> Option<String> {
    settings
        .security_json
        .as_ref()
        .and_then(|v| v.get(key))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

/// 从 path 提取 `?ed=N` 早期数据参数。
///
/// 对应 Go `infra/conf/transport_internet.go::WebSocketConfig.Build`：
///
/// ```go
/// if u, err := url.Parse(path); err == nil {
///     if q := u.Query(); q.Get("ed") != "" {
///         Ed, _ := strconv.Atoi(q.Get("ed"))
///         ed = uint32(Ed)
///         q.Del("ed")
///         u.RawQuery = q.Encode()
///         path = u.String()
///     }
/// }
/// ```
///
/// 语义逐条对齐 httpupgrade 的 [`xray_transport_httpupgrade::config::extract_ed_from_path`]：
/// - **提取门**：首个 `ed` query 值为非空字符串才提取（`?ed=`、`?ed` 或首值空 → 整体不动）。
/// - **数值**：`strconv.Atoi` 语法错误 → 0（溢出时 Go 返回钳制值且错误被忽略）； `uint32(Ed)`
///   截断低 32 位，负数回绕。
/// - **删除**：提取触发时删除**全部** `ed` 参数（即使 Atoi 失败）。
/// - **重编码**：剩余参数按 Go `Values.Encode()`——键稳定排序、`QueryEscape`。
/// - **fragment**：`#` 后内容不参与解析，结果原样回接。
/// - **解析失败**：path 部分含非法 `%` 转义时 Go `url.Parse` 报错 → 整体跳过提取。
///
/// 返回 `(清理后 path, 提取的 ed)`；未触发提取时 ed 为 `None`（path 原样返回）。
fn extract_ed_from_path(path: &str) -> (String, Option<u32>) {
    let (before_frag, frag) = match path.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (path, None),
    };
    let Some((base, query)) = before_frag.split_once('?') else {
        return (path.to_string(), None);
    };
    // Go `url.Parse`：path 部分非法 % 转义 → err → 整体不提取。
    if has_invalid_escape(base) {
        return (path.to_string(), None);
    }
    // Go `parseQuery`：`&` 分割、首个 `=` 分 k/v、非法转义跳过该 pair、空 kv 跳过。
    let mut pairs: Vec<(String, String)> = Vec::new();
    for kv in query.split('&') {
        if kv.is_empty() {
            continue;
        }
        let (k, v) = match kv.split_once('=') {
            Some((k, v)) => (k, v),
            None => (kv, ""),
        };
        if let (Some(k), Some(v)) = (query_unescape(k), query_unescape(v)) {
            pairs.push((k, v));
        }
    }
    // Go `Values.Get`：取首个 ed 值；非空字符串才触发提取。
    let Some(ed_value) = pairs.iter().find(|(k, _)| k == "ed").map(|(_, v)| v.clone()) else {
        return (path.to_string(), None);
    };
    if ed_value.is_empty() {
        return (path.to_string(), None);
    }
    let ed = Some(go_atoi_u32(&ed_value));
    // Go `Values.Del("ed")` + `Values.Encode()`：删全部 ed，剩余按键排序 + QueryEscape。
    pairs.retain(|(k, _)| k != "ed");
    let mut out = base.to_string();
    if !pairs.is_empty() {
        pairs.sort_by(|a, b| a.0.cmp(&b.0)); // 稳定排序：同键多值保持插入序
        let encoded: Vec<String> =
            pairs.iter().map(|(k, v)| format!("{}={}", query_escape(k), query_escape(v))).collect();
        out.push('?');
        out.push_str(&encoded.join("&"));
    }
    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }
    (out, ed)
}

/// Go `strconv.Atoi` + `uint32(...)` 转换语义（错误时返回值仍被采用）。
fn go_atoi_u32(s: &str) -> u32 {
    let (neg, digits) = match s.as_bytes().first() {
        Some(b'+') => (false, &s[1..]),
        Some(b'-') => (true, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return 0; // 语法错误 → Go Atoi 返回 0 + err（err 被忽略）
    }
    // 溢出：Go ParseInt ErrRange 返回钳制值（正 → MaxInt64，负 → MinInt64=−2^63）。
    let limit: i128 = if neg { 1i128 << 63 } else { i64::MAX as i128 };
    let mut v: i128 = 0;
    for b in digits.bytes() {
        v = (v * 10 + i128::from(b - b'0')).min(limit);
    }
    (if neg { -v } else { v }) as u32 // 截断低 32 位，负数回绕（同 Go uint32(int)）
}

/// Go `url.QueryUnescape`：`+`→空格、`%XX`（大小写十六进制）解码；非法转义返回 `None`。
fn query_unescape(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            },
            b'%' => {
                if i + 2 >= b.len() {
                    return None;
                }
                let hi = hex_val(b[i + 1])?;
                let lo = hex_val(b[i + 2])?;
                out.push(hi << 4 | lo);
                i += 3;
            },
            c => {
                out.push(c);
                i += 1;
            },
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// Go `url.QueryEscape`：`[A-Za-z0-9-_.~]` 保留，空格→`+`，其余 `%XX` 大写。
fn query_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &c in s.as_bytes() {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(c as char)
            },
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{c:02X}")),
        }
    }
    out
}

/// path 部分是否含非法 `%` 转义（Go `unescape(path, encodePath)` 报错场景）。
fn has_invalid_escape(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len() || hex_val(b[i + 1]).is_none() || hex_val(b[i + 2]).is_none() {
                return true;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    false
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// 从 `wsSettings` JSON 解析为强类型 [`Config`]。
///
/// 接受的 JSON 字段（对齐 Go proto JSON + 用户配置两种写法）：
/// - `host` / `path`：字符串
/// - `header` 或 `headers`：`map<string,string>`（同时支持两种 key 兼容客户端配置）
/// - `ed`：u32（Early Data 长度）
/// - `heartbeatPeriod`：u32（秒，camelCase 对齐 proto JSON）
/// - `poolSize`：u32（预连接池空闲上限，**缺省 12 = 开池**；显式 `0` 关池以严格对齐 Go 无池）
///
/// `None` 或非 object 返回 [`Config::default`]。
fn parse_ws_config(json: Option<&serde_json::Value>) -> io::Result<Config> {
    let Some(v) = json else {
        return Ok(Config::default());
    };
    let Some(obj) = v.as_object() else {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "wsSettings must be a JSON object"));
    };

    let mut host = obj.get("host").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let mut path = obj.get("path").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let mut ed = obj.get("ed").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
    // Bug-B（bd cqyj）：缺省 30s 心跳；显式 0 = 关闭。
    let heartbeat_period =
        obj.get("heartbeatPeriod").and_then(|x| x.as_u64()).map(|v| v as u32).unwrap_or(30);
    // bd s8eio 复议（2026-11-02）：poolSize 缺省 → 12（开池）。
    // s8eio 曾把缺省改成 0（理由「Go 无池」），但那是**服务端连接数**维度，
    // 不是 wire 语义维度——预连接池不改数据面 wire，只让客户端少付一个握手
    // RTT。实测（v2rayN → Cloudflare Argo → 176，shadowsocks+ws+tls）：
    // 缺省 0 关池 TTFB median 4489ms vs 显式 poolSize=12 的 3001ms（慢 33%），
    // 且开池后与旧内核（默认 12）持平（3001 vs 2938，噪声内）→ 判定为真倒退，
    // 恢复缺省 12。显式 `poolSize: 0` 仍可关池（服务端敏感/严格对齐 Go 时）。
    let pool_size = obj.get("poolSize").and_then(|x| x.as_u64()).unwrap_or(12) as u32;

    // Go `infra/conf/transport_internet.go::WebSocketConfig.Build`：
    // path 中 `?ed=N` 提取为 Ed 字段并从 path 删除（其余 query 参数保留）。
    let (cleaned, path_ed) = extract_ed_from_path(&path);
    path = cleaned;
    // bd vkirx③：`wsSettings.ed` 是 **Rust 独有 JSON 键**——Go `WebSocketConfig`
    // （infra/conf/transport_method.go:618-624）无该字段，Go 只认 path 里的 `?ed=`。
    // 同一份配置在 Go 是空操作、在这里会改 wire（Sec-WebSocket-Protocol 头），
    // 故显式告警（保留功能：early data 本身有效）。
    if obj.contains_key("ed") {
        crate::LOG.warn(
            "wsSettings.ed is a Rust-only JSON key (Go 26.10.17 only honors `?ed=` inside \
             wsSettings.path); this changes the wire (Sec-WebSocket-Protocol header)",
        );
    }
    if let Some(e) = path_ed {
        ed = e;
    }
    // Go：headers 里的 host（大小写不敏感）提升为 Host 字段并从 headers 删除。
    let mut header = match parse_headers(obj.get("header"))? {
        Some(h) => h,
        None => parse_headers(obj.get("headers"))?.unwrap_or_default(),
    };

    if let Some(host_key) = header.keys().find(|k| k.eq_ignore_ascii_case("host")).cloned() {
        let v = header.remove(&host_key).unwrap_or_default();
        if host.is_empty() {
            host = v;
        }
    }
    let accept_proxy_protocol =
        obj.get("acceptProxyProtocol").and_then(|x| x.as_bool()).unwrap_or(false);

    Ok(Config { host, path, header, accept_proxy_protocol, ed, heartbeat_period, pool_size })
}

/// 把 JSON 子对象解析为 `HashMap<String, String>`。非 object 或缺失返回 `None`。
///
/// 非 string 值 → 硬错：Go `WebSocketConfig.Headers map[string]string`
/// （infra/conf/transport_method.go:621）在 JSON 解码期就失败；静默丢 header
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
                format!("wsSettings header {k:?} must be a string, got {val}"),
            ));
        };
        map.insert(k.clone(), s.to_string());
    }
    Ok(Some(map))
}

/// [`WsError`] → 共享 accept 分类（`xray_transport::accept_policy`）。
///
/// 非 `Io` 变体都发生在已 accept 的连接上（TLS/WS 握手、升级请求、帧解析——含
/// 生产杀手链「TLS 握手成功后对端断开」的 rustls `UnexpectedEof`/
/// "peer closed ... close_notify" 文本两条落地路径：tungstenite `Error::Io` 包装
/// 与 `HandshakeFailed("tls accept: ...")`），一律单连接级；`Io` 再按 kind 细分。
fn accept_kind(e: &WsError) -> AcceptErrorKind {
    match e {
        WsError::HandshakeFailed(_)
        | WsError::InvalidUpgradeRequest { .. }
        | WsError::InvalidOpcode(_)
        | WsError::FrameTooLarge(_)
        | WsError::Tungstenite(_) => AcceptErrorKind::Connection,
        WsError::Io(io_err) => xray_transport::accept_policy::classify(io_err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ws_config_none_returns_default() {
        let cfg = parse_ws_config(None).unwrap();
        assert!(cfg.host.is_empty());
        assert!(cfg.path.is_empty());
        assert_eq!(cfg.ed, 0);
    }

    #[test]
    fn parse_ws_config_basic_fields() {
        let v: serde_json::Value = serde_json::from_str(
            r#"{"host":"h.example.com","path":"/ws","ed":2048,"heartbeatPeriod":30}"#,
        )
        .unwrap();
        let cfg = parse_ws_config(Some(&v)).unwrap();
        assert_eq!(cfg.host, "h.example.com");
        assert_eq!(cfg.path, "/ws");
        assert_eq!(cfg.ed, 2048);
        assert_eq!(cfg.heartbeat_period, 30);
    }

    /// poolSize 缺省 = 12（开池；bd s8eio 复议——缺省 0 关池实测慢 33%）。
    #[test]
    fn parse_ws_config_pool_size_default_on() {
        let v: serde_json::Value = serde_json::from_str(r#"{"path":"/ws"}"#).unwrap();
        let cfg = parse_ws_config(Some(&v)).unwrap();
        assert_eq!(cfg.pool_size, 12);
    }

    /// poolSize=0 显式关池。
    #[test]
    fn parse_ws_config_pool_size_zero_disables() {
        let v: serde_json::Value = serde_json::from_str(r#"{"path":"/ws","poolSize":0}"#).unwrap();
        let cfg = parse_ws_config(Some(&v)).unwrap();
        assert_eq!(cfg.pool_size, 0);
    }

    /// poolSize=N 启用 N 条空闲上限。
    #[test]
    fn parse_ws_config_pool_size_custom() {
        let v: serde_json::Value = serde_json::from_str(r#"{"path":"/ws","poolSize":6}"#).unwrap();
        let cfg = parse_ws_config(Some(&v)).unwrap();
        assert_eq!(cfg.pool_size, 6);
    }

    #[test]
    fn parse_ws_config_accepts_headers_plural() {
        let v: serde_json::Value =
            serde_json::from_str(r#"{"headers":{"X-Forwarded-For":"10.0.0.1"}}"#).unwrap();
        let cfg = parse_ws_config(Some(&v)).unwrap();
        assert_eq!(cfg.header.get("X-Forwarded-For").unwrap(), "10.0.0.1");
    }

    #[test]
    fn parse_ws_config_accepts_header_singular() {
        let v: serde_json::Value = serde_json::from_str(r#"{"header":{"X-Custom":"v"}}"#).unwrap();
        let cfg = parse_ws_config(Some(&v)).unwrap();
        assert_eq!(cfg.header.get("X-Custom").unwrap(), "v");
    }

    #[test]
    fn parse_ws_config_header_preferred_over_headers() {
        // 同时给两种 key：header（proto）优先于 headers（用户）。
        let v: serde_json::Value =
            serde_json::from_str(r#"{"header":{"K":"from-proto"},"headers":{"K":"from-user"}}"#)
                .unwrap();
        let cfg = parse_ws_config(Some(&v)).unwrap();
        assert_eq!(cfg.header.get("K").unwrap(), "from-proto");
    }

    #[test]
    fn parse_ws_config_non_object_returns_err() {
        let v: serde_json::Value = serde_json::from_str(r#""not-an-object""#).unwrap();
        let r = parse_ws_config(Some(&v));
        assert!(r.is_err());
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn parse_ws_config_rejects_non_string_header_values() {
        // bd x0f0r：Go `WebSocketConfig.Headers map[string]string` 解码即失败 →
        // Rust 硬错，不再静默丢 header（伪装/鉴权头凭空消失）。
        let v: serde_json::Value =
            serde_json::from_str(r#"{"headers":{"good":"v","bad":123}}"#).unwrap();
        let err = parse_ws_config(Some(&v)).expect_err("non-string header must reject");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("\"bad\""), "error must name the key: {err}");
    }

    /// 对齐 Go `WebSocketConfig.Build`：`path:"/ws?ed=2048"` → ed=2048, path="/ws"。
    #[test]
    fn parse_ws_config_path_ed_extraction() {
        let v: serde_json::Value =
            serde_json::from_str(r#"{"path":"/ws?ed=2048","acceptProxyProtocol":true}"#).unwrap();
        let cfg = parse_ws_config(Some(&v)).unwrap();
        assert_eq!(cfg.path, "/ws");
        assert_eq!(cfg.ed, 2048);
        assert!(cfg.accept_proxy_protocol);
    }

    /// 其余 query 参数保留，仅剥离 ed。
    #[test]
    fn parse_ws_config_path_ed_keeps_other_params() {
        let v: serde_json::Value =
            serde_json::from_str(r#"{"path":"/ws?x=1&ed=1024&y=2"}"#).unwrap();
        let cfg = parse_ws_config(Some(&v)).unwrap();
        assert_eq!(cfg.path, "/ws?x=1&y=2");
        assert_eq!(cfg.ed, 1024);
    }

    /// Go 兼容：headers 里的 host 提升为 Host 字段并从 headers 删除。
    #[test]
    fn parse_ws_config_headers_host_promotion() {
        let v: serde_json::Value =
            serde_json::from_str(r#"{"headers":{"Host":"h.example.com","X-Foo":"1"}}"#).unwrap();
        let cfg = parse_ws_config(Some(&v)).unwrap();
        assert_eq!(cfg.host, "h.example.com");
        assert!(!cfg.header.contains_key("Host"));
        assert_eq!(cfg.header.get("X-Foo").map(String::as_str), Some("1"));
    }

    // ---------------------------------------------------------------------
    // `extract_ed_from_path` Go 语义边界（与 httpupgrade 完整版对齐）
    // ---------------------------------------------------------------------

    /// 键排序：剩余参数按字母序拼成 early data，ed=2048 提取后 path="/ws?x=1&y=2"。
    #[test]
    fn extract_ed_key_sort() {
        let v: serde_json::Value =
            serde_json::from_str(r#"{"path":"/ws?y=2&ed=2048&x=1"}"#).unwrap();
        let cfg = parse_ws_config(Some(&v)).unwrap();
        assert_eq!(cfg.path, "/ws?x=1&y=2");
        assert_eq!(cfg.ed, 2048);
    }

    /// Atoi 边界 — 超过 u32 上限 (> 65535 区段展示)：截断低 32 位（Go uint32(int) 语义）。
    #[test]
    fn extract_ed_atoi_clamps_overflow() {
        // 4294967297 = 2^32 + 1 → 截断后为 1
        let v: serde_json::Value = serde_json::from_str(r#"{"path":"/ws?ed=4294967297"}"#).unwrap();
        let cfg = parse_ws_config(Some(&v)).unwrap();
        assert_eq!(cfg.ed, 1);
        assert_eq!(cfg.path, "/ws");
        // 99999999999999999999 → Go ParseInt ErrRange 钳到 MaxInt64 → uint32 截断 = 0xFFFFFFFF
        let v: serde_json::Value =
            serde_json::from_str(r#"{"path":"/ws?ed=99999999999999999999"}"#).unwrap();
        let cfg = parse_ws_config(Some(&v)).unwrap();
        assert_eq!(cfg.ed, u32::MAX);
        assert_eq!(cfg.path, "/ws");
        // -99999999999999999999 → Go ErrRange 钳到 MinInt64 → uint32 截断 = 0
        let v: serde_json::Value =
            serde_json::from_str(r#"{"path":"/ws?ed=-99999999999999999999"}"#).unwrap();
        let cfg = parse_ws_config(Some(&v)).unwrap();
        assert_eq!(cfg.ed, 0);
        assert_eq!(cfg.path, "/ws");
    }

    /// Atoi 边界 — 负数回绕（Go `uint32(int)` 截断低 32 位）。
    #[test]
    fn extract_ed_atoi_negative_wraps() {
        let v: serde_json::Value = serde_json::from_str(r#"{"path":"/ws?ed=-1"}"#).unwrap();
        let cfg = parse_ws_config(Some(&v)).unwrap();
        assert_eq!(cfg.ed, u32::MAX);
        assert_eq!(cfg.path, "/ws");
    }

    /// Atoi 边界 — 非数字字符串：Go Atoi 返回 err，ed=0，参数仍删除。
    #[test]
    fn extract_ed_atoi_non_numeric_zero() {
        let v: serde_json::Value = serde_json::from_str(r#"{"path":"/ws?ed=abc"}"#).unwrap();
        let cfg = parse_ws_config(Some(&v)).unwrap();
        assert_eq!(cfg.ed, 0);
        assert_eq!(cfg.path, "/ws");
    }

    /// 空值门：ed 值缺失 / 空字符串 / 仅 `ed` 无 `=` → 整体不动，cfg.ed 默认 0。
    #[test]
    fn extract_ed_empty_gate_keeps_path() {
        // "?ed=" → 首值空 → 整体不动
        let v: serde_json::Value = serde_json::from_str(r#"{"path":"/ws?ed="}"#).unwrap();
        let cfg = parse_ws_config(Some(&v)).unwrap();
        assert_eq!(cfg.path, "/ws?ed=");
        assert_eq!(cfg.ed, 0);
        // "?ed" 无 = → 整体不动
        let v: serde_json::Value = serde_json::from_str(r#"{"path":"/ws?ed"}"#).unwrap();
        let cfg = parse_ws_config(Some(&v)).unwrap();
        assert_eq!(cfg.path, "/ws?ed");
        assert_eq!(cfg.ed, 0);
        // "?ed=&ed=2048" → 首值空 → 整体不动（Go Get 取首个，非空才触发）
        let v: serde_json::Value = serde_json::from_str(r#"{"path":"/ws?ed=&ed=2048"}"#).unwrap();
        let cfg = parse_ws_config(Some(&v)).unwrap();
        assert_eq!(cfg.path, "/ws?ed=&ed=2048");
        assert_eq!(cfg.ed, 0);
    }

    /// 多 ed 键：Get 取首个，Del 删全部（即使首值空 → 不触发）。
    #[test]
    fn extract_ed_multiple_ed_first_non_empty() {
        let v: serde_json::Value = serde_json::from_str(r#"{"path":"/ws?ed=1&ed=2"}"#).unwrap();
        let cfg = parse_ws_config(Some(&v)).unwrap();
        assert_eq!(cfg.ed, 1);
        assert_eq!(cfg.path, "/ws");
    }

    /// 单元测直接测 `extract_ed_from_path` 助手（Go 语义全矩阵）。
    #[test]
    fn extract_ed_from_path_go_semantics() {
        let f = |p: &str| extract_ed_from_path(p);
        // 基本提取 + 删除
        assert_eq!(f("/ws?ed=2048"), ("/ws".to_string(), Some(2048)));
        // 无 query / 无 ed：原样
        assert_eq!(f("/ws"), ("/ws".to_string(), None));
        assert_eq!(f("/ws?x=1"), ("/ws?x=1".to_string(), None));
        // 提取门
        assert_eq!(f("/ws?ed="), ("/ws?ed=".to_string(), None));
        assert_eq!(f("/ws?ed"), ("/ws?ed".to_string(), None));
        // 多 ed 取首
        assert_eq!(f("/ws?ed=1&ed=2"), ("/ws".to_string(), Some(1)));
        // ed=0 仍触发（值非空）+ 删除
        assert_eq!(f("/ws?ed=0"), ("/ws".to_string(), Some(0)));
        // 非法数值 → 0 + 删除
        assert_eq!(f("/ws?ed=abc"), ("/ws".to_string(), Some(0)));
        // 负数 → uint32 回绕
        assert_eq!(f("/ws?ed=-1"), ("/ws".to_string(), Some(u32::MAX)));
        // 溢出钳制
        assert_eq!(f("/ws?ed=99999999999999999999"), ("/ws".to_string(), Some(u32::MAX)));
        assert_eq!(f("/ws?ed=-99999999999999999999"), ("/ws".to_string(), Some(0)));
        // u32 范围内截断低 32 位
        assert_eq!(f("/ws?ed=4294967297"), ("/ws".to_string(), Some(1)));
        // 剩余按键排序 + QueryEscape
        assert_eq!(f("/ws?y=2&ed=1024&x=1"), ("/ws?x=1&y=2".to_string(), Some(1024)));
        // fragment 保留
        assert_eq!(f("/ws?ed=2048#frag"), ("/ws#frag".to_string(), Some(2048)));
        // path 部分非法 % 转义 → 整体不动
        assert_eq!(f("/w%zz?ed=2048"), ("/w%zz?ed=2048".to_string(), None));
    }

    /// ed>0 走 delayDial（Go dialer.go:24-32）：dial_ws 立即返回成功且不拨号。
    #[tokio::test]
    async fn dial_ws_with_ed_defers_dialing() {
        use xray_common::net::{address::Address, network::Network, port::Port};

        // 127.0.0.1:1 不可达：立即拨号会 Err；delayDial 首写前必须成功返回。
        let settings = StreamSettings {
            transport_json: Some(serde_json::json!({"path": "/ws?ed=2048"})),
            ..Default::default()
        };
        let dest = Destination::new(Address::new_domain("127.0.0.1"), Port::new(1), Network::TCP);
        let conn = dial_ws(&dest, &Default::default(), &settings)
            .await
            .expect("delayDial must return without dialing");
        drop(conn);
    }
    /// Tcpmask round-trip（o54c，Go websocket/dialer.go:56-63 + hub.go:132-134）：
    /// dial 与 hub 双端配置 fragment mask 后 e2e echo 收发。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)] // 测试/装配逐字段赋值对齐 Go 表意
    async fn ws_dial_hub_tcpmask_roundtrip() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use xray_common::net::{address::Address, network::Network, port::Port};

        let finalmask = serde_json::json!({
            "tcp": [{"type": "fragment", "settings": {
                "packets_from": 1, "packets_to": 2,
                "length": {"from": 8, "to": 16}, "interval": {"from": 0, "to": 0}
            }}]
        });
        let mut settings = StreamSettings::default();
        settings.protocol = "websocket".to_string();
        settings.transport_json = Some(serde_json::json!({"path": "/ws"}));
        settings.finalmask_json = Some(finalmask);

        // echo handler：读到什么写回什么。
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
        let listener = listen_ws("127.0.0.1:0".parse().unwrap(), &settings, &handler, Vec::new())
            .await
            .expect("listen_ws");
        let addr = listener.local_addr().expect("local_addr");

        let dest = Destination::new(
            Address::new_domain("127.0.0.1"),
            Port::new(addr.port()),
            Network::TCP,
        );
        let mut conn = dial_ws(&dest, &Default::default(), &settings).await.expect("dial_ws");

        conn.write_all(b"hello-ws-tcpmask").await.expect("write");
        // tcpmask 分片 + echo 按 chunk 回写：单次 read 可能只拿到一个分片
        // （8-16B），TCP 拆段即红（与 httpupgrade 同款 flaky，CI ubuntu 实证）。
        // 循环读满 16 字节，总预算 5s。
        let payload = b"hello-ws-tcpmask";
        let mut got = Vec::with_capacity(payload.len());
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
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
    /// close() 后 accept 循环退出、socket 释放，新连接被拒（票 n8k8/x6sp 行为面）。
    /// notify_one 的 permit 保证 close 与循环重新注册 notified() 之间的窗口不丢通知；
    /// pre-spawn close 竞态窗锚在 xray-transport tcp/hub.rs。
    #[tokio::test]
    async fn close_rejects_new_connections() {
        let settings = StreamSettings { protocol: "websocket".into(), ..Default::default() };
        let handler: ConnHandler = Arc::new(|_| {});
        let listener = listen_ws("127.0.0.1:0".parse().unwrap(), &settings, &handler, Vec::new())
            .await
            .expect("listen_ws");
        let addr = listener.local_addr().expect("local_addr");

        listener.close().expect("close");

        // 循环退出 → WsListener drop 是异步的：轮询直至 connect 被拒。
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match tokio::net::TcpStream::connect(addr).await {
                Err(_) => break,
                Ok(_) => {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "close 后端口仍接受连接（close 通知丢失/循环未退出）"
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                },
            }
        }
    }

    /// v7nqa 回归锚：停机只 drop 监听句柄、不显式 close()——无 `Drop → close`
    /// 兜底时 accept 循环继续持有 WsListener（含 socket），端口在进程内继续
    /// accept（改前本测试必挂）。
    #[tokio::test]
    async fn drop_without_close_rejects_new_connections() {
        let settings = StreamSettings { protocol: "websocket".into(), ..Default::default() };
        let handler: ConnHandler = Arc::new(|_| {});
        let listener = listen_ws("127.0.0.1:0".parse().unwrap(), &settings, &handler, Vec::new())
            .await
            .expect("listen_ws");
        let addr = listener.local_addr().expect("local_addr");
        tokio::net::TcpStream::connect(addr).await.expect("drop 前应可连接");

        drop(listener); // 只 drop，不调 close——走 Drop 兜底

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match tokio::net::TcpStream::connect(addr).await {
                Err(_) => break,
                Ok(_) => {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "drop 后端口仍接受连接（Drop→close 未生效/循环未退出）"
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                },
            }
        }
    }

    /// ③ transport 级 unix 监听 roundtrip（bd lfrg③）：注册 → listen_unix →
    /// UDS 建连 → 真实 WS 握手（tungstenite client_async over UDS）→ 文本帧
    /// echo 往返 → close 后 socket 释放新连接被拒。对应 Go hub.go:100-104
    /// `port == net.Port(0)` 分支。unix-only。
    #[cfg(unix)]
    #[tokio::test]
    async fn listen_unix_ws_roundtrip() {
        use futures_util::{SinkExt, StreamExt};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_tungstenite::tungstenite::Message;

        let _ = register_unix_listener();

        let path = std::env::temp_dir().join(format!(
            "xray-ws-unix-hub-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        let path_str = path.to_str().unwrap().to_string();
        let _ = std::fs::remove_file(&path_str);

        // echo 服务端：WsConnection 对 handler 透明为字节流（帧编解码在桥层）；
        // 循环读（单次 read 在桥层缓冲分片下可能拿不全，已验证形态同 tcpmask 测试）。
        let handler: ConnHandler = Arc::new(|mut conn| {
            #[allow(
                clippy::disallowed_methods,
                reason = "测试：echo 服务端任务（unix 门控路径，Windows 不编译）"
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
                            let _ = conn.flush().await;
                        },
                    }
                }
            });
        });

        let settings = StreamSettings { protocol: "websocket".into(), ..Default::default() };
        let listener = xray_transport::listener_registry::listen_unix(
            &path_str,
            settings,
            xray_transport::sockopt::SocketOptions::default(),
            handler,
        )
        .await
        .expect("listen_unix(ws) 失败");
        // unix listener 无 SocketAddr：全零占位（对齐 tcp hub unix 契约）。
        assert_eq!(
            listener.local_addr().expect("local_addr 失败"),
            SocketAddr::from(([0, 0, 0, 0], 0))
        );

        // 客户端：UDS 建连 → 真实 WS upgrade 握手 → 文本帧往返。
        let uds = tokio::net::UnixStream::connect(&path_str).await.expect("UDS connect 失败");
        let ws_request = http::Request::builder()
            .method("GET")
            .uri("ws://localhost/")
            .header("Host", "localhost")
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
            .body(())
            .unwrap();
        let (mut ws_client, resp) =
            tokio_tungstenite::client_async(ws_request, uds).await.expect("WS 握手失败");
        assert_eq!(resp.status(), http::StatusCode::SWITCHING_PROTOCOLS);

        // WsConnection 桥层只支持 binary 帧（Xray WS = 字节流，Go gorilla 同语义）。
        ws_client.send(Message::binary("ping-unix")).await.expect("send 失败");
        let msg = tokio::time::timeout(std::time::Duration::from_secs(5), ws_client.next())
            .await
            .expect("echo 超时")
            .expect("流提前结束")
            .expect("帧错误");
        assert_eq!(msg, Message::binary("ping-unix"));

        listener.close().expect("close 失败");
        // close 后 socket 释放，新连接被拒（close_rejects_new_connections 同款轮询）。
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match tokio::net::UnixStream::connect(&path_str).await {
                Err(_) => break,
                Ok(_) => {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "close 后 unix socket 仍接受连接（close 通知丢失/循环未退出）"
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                },
            }
        }
        let _ = std::fs::remove_file(&path_str);
    }

    /// unix 监听的 finalmask 拒绝路径（对齐 tcp hub unix 惯例：非空显式拒绝，
    /// 不静默忽略）。错误在 bind 前返回，不触 unix API——但被测函数本身
    /// cfg(unix)，测试随行。
    #[cfg(unix)]
    #[tokio::test]
    async fn listen_unix_ws_rejects_finalmask() {
        let settings = StreamSettings {
            protocol: "websocket".into(),
            finalmask_json: Some(serde_json::json!({"enabled": true})),
            ..Default::default()
        };
        let handler: ConnHandler = Arc::new(|_| {});
        let result = listen_unix_ws(
            "/tmp/xray-ws-unix-finalmask-reject.sock".into(),
            settings,
            xray_transport::sockopt::SocketOptions::default(),
            handler,
        )
        .await;
        let Err(e) = result else { panic!("expected finalmask rejection, got a listener") };
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        assert!(e.to_string().contains("finalmask is not supported on unix listeners"));
    }

    /// 预连接池语义（ss-ws 池复用死会话修复）：dial_ws 交付的连接承载过会话
    /// 数据后 Drop 绝不回池；池里出现的是补拨（replenish）的 virgin 连接。
    /// 服务端给每条 echo 回显附上本连接序号——从池取出的连接 roundtrip 得到的
    /// 序号 ≠ 已用会话的序号，即证明「used 连接不复现」。
    #[tokio::test]
    async fn dial_ws_used_connection_never_returns_and_replenish_fires() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use xray_common::net::{address::Address, network::Network, port::Port};

        let settings = StreamSettings {
            protocol: "websocket".to_string(),
            // bd s8eio：池默认关（对齐 Go 无池）——本测试测池语义，显式开启。
            transport_json: Some(serde_json::json!({"path": "/ws", "poolSize": 12})),
            ..Default::default()
        };
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_handler = Arc::clone(&accepted);
        let handler: ConnHandler = Arc::new(move |conn| {
            let id = accepted_handler.fetch_add(1, Ordering::SeqCst) as u8;
            #[allow(clippy::disallowed_methods, reason = "测试：echo handler 任务")]
            tokio::spawn(async move {
                let mut conn = conn;
                let mut buf = [0u8; 512];
                loop {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            // 回显带本连接序号：client 用它识别「哪条连接」。
                            let mut resp = Vec::with_capacity(n + 1);
                            resp.push(id);
                            resp.extend_from_slice(&buf[..n]);
                            if conn.write_all(&resp).await.is_err() {
                                break;
                            }
                        },
                    }
                }
            });
        });
        let listener = listen_ws("127.0.0.1:0".parse().unwrap(), &settings, &handler, Vec::new())
            .await
            .expect("listen_ws");
        let port = listener.local_addr().expect("local_addr").port();
        let dest =
            Destination::new(Address::new_domain("127.0.0.1"), Port::new(port), Network::TCP);

        // key 与 dial_ws 内部同源构造（同一 pool_key_for 构造点）。
        let key = pool_key_for(
            &dest,
            &settings,
            &parse_ws_config(settings.transport_json.as_ref()).expect("parse"),
            false,
        );

        // 写读一轮，返回服务端连接序号。
        async fn roundtrip(conn: &mut Box<dyn Connection>, marker: &[u8]) -> u8 {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            conn.write_all(marker).await.expect("write");
            let mut buf = vec![0u8; marker.len() + 1];
            tokio::time::timeout(std::time::Duration::from_secs(5), conn.read_exact(&mut buf))
                .await
                .expect("echo timeout")
                .expect("read ok");
            buf[0]
        }

        // 轮询等补拨连接入池（后台握手有时延，最多 ~2s）——证明 acquire 后
        // replenish 被触发且池里出现的是 virgin 连接。
        async fn wait_preconnection(key: &PoolKey) -> Box<dyn Connection> {
            for _ in 0..40 {
                if let Some(c) = global_pool().try_acquire(key).await {
                    return c;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            panic!("replenished preconnection never arrived in pool (polled {:?})", key);
        }

        // 会话 #1：池空 → 现拨 → 承载会话数据（服务端序号 0）。
        let mut session = dial_ws(&dest, &Default::default(), &settings).await.expect("dial #1");
        let id0 = roundtrip(&mut session, b"one").await;
        assert_eq!(id0, 0, "first dial must land on server connection #0");
        drop(session); // used 连接：结构性不回池（交付侧无归还路径）。

        // 交付触发的补拨入池；直接从池取出的连接必须是 virgin（序号 ≠ 0）。
        let mut preconn = wait_preconnection(&key).await;
        let id1 = roundtrip(&mut preconn, b"two").await;
        assert_ne!(
            id1, id0,
            "pool entry must be a fresh replenished connection, never the used session one"
        );
        drop(preconn); // 预连接被用掉 = used：不回池（不经 dial_ws 交付，无补拨）。

        // 顺序两连发（生产 caller 路径）：#2 命中预连接（补拨来得及）或退化为
        // 现拨——两条路径都必须拿到 virgin 连接。
        let mut session2 = dial_ws(&dest, &Default::default(), &settings).await.expect("dial #2");
        let id2 = roundtrip(&mut session2, b"three").await;
        assert_ne!(id2, id0, "second session must never see the first session's connection");
        assert_ne!(id2, id1, "second session must get a distinct virgin connection");
        drop(session2);

        let mut session3 = dial_ws(&dest, &Default::default(), &settings).await.expect("dial #3");
        let id3 = roundtrip(&mut session3, b"four").await;
        assert_ne!(id3, id0, "third session must never see any earlier connection");
        assert_ne!(id3, id1);
        assert_ne!(id3, id2);
        drop(session3);
    }

    /// finalmask 套接层位置回归（bd dppv）：mask 在 dial 内 TCP 后、TLS/WS 握手前
    /// 套上（首字节 = mask 头）；补拨连接入池时已含 mask，交付直接用、不再二次
    /// 包装（PoolKey.mask 隔离 masked/unmasked 出站，无 wrap 串台）。
    #[tokio::test]
    async fn dial_ws_finalmask_wrapping_untouched_by_pool() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use xray_common::net::{address::Address, network::Network, port::Port};

        let finalmask = serde_json::json!({
            "tcp": [{"type": "fragment", "settings": {
                "packets_from": 1, "packets_to": 2,
                "length": {"from": 8, "to": 16}, "interval": {"from": 0, "to": 0}
            }}]
        });
        let settings = StreamSettings {
            protocol: "websocket".to_string(),
            transport_json: Some(serde_json::json!({"path": "/ws"})),
            finalmask_json: Some(finalmask),
            ..Default::default()
        };
        let handler: ConnHandler = Arc::new(|conn| {
            #[allow(clippy::disallowed_methods, reason = "测试：echo handler 任务")]
            tokio::spawn(async move {
                let mut conn = conn;
                let mut buf = [0u8; 512];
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
        let listener = listen_ws("127.0.0.1:0".parse().unwrap(), &settings, &handler, Vec::new())
            .await
            .expect("listen_ws");
        let port = listener.local_addr().expect("local_addr").port();
        let dest =
            Destination::new(Address::new_domain("127.0.0.1"), Port::new(port), Network::TCP);

        let mut conn =
            dial_ws(&dest, &Default::default(), &settings).await.expect("dial_ws with finalmask");
        conn.write_all(b"fm-roundtrip").await.expect("write");
        // tcpmask 分片 + echo 按 chunk 回写：循环读满，总预算 5s。
        let payload = b"fm-roundtrip";
        let mut got = Vec::with_capacity(payload.len());
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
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

    /// bd dppv 大载荷复现床：fragment mask + ws 双端新层序下大 payload echo。
    /// 历史残留已修：`WsConnection::poll_write` 背压语义（bd mvw2）把断流阈值从 16KB
    /// 抬到 64KB，finalmask 桥的头阻塞（bd xuaa，fragment.rs `fragment_bridge` 改双向
    /// 独立 task）把 64KB 以上那段也清掉——本床在 fragment 下 64/128/256/512KB 全 PASS。
    /// 复现：`REPRO_FM=fragment REPRO_LEN=262144 cargo test -p xray-transport-websocket
    /// --lib dial_ws_finalmask_large_payload_roundtrip -- --ignored --nocapture`
    /// （`REPRO_FM=none` / `xmc` 作对照；`REPRO_CHUNK` 调上行分块大小）。
    #[tokio::test]
    #[ignore = "人工复现床（REPRO_FM/REPRO_LEN/REPRO_CHUNK 驱动、逐块进度诊断输出）；默认大载荷回归见 dial_ws_finalmask_large_payload_regression"]
    #[allow(clippy::print_stderr)] // 复现工具：进度/停点诊断输出是本测试的功能
    async fn dial_ws_finalmask_large_payload_roundtrip() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use xray_common::net::{address::Address, network::Network, port::Port};

        let fm_type = std::env::var("REPRO_FM").unwrap_or_else(|_| "fragment".into());
        let finalmask = if fm_type == "none" {
            serde_json::Value::Null
        } else if fm_type == "xmc" {
            serde_json::json!({
                "tcp": [{"type": "xmc", "settings": {
                    "hostname": "mc.example.com", "password": "xmc-interop-password-01",
                    "profiles": [{"username": "steve_1",
                                  "uuid": "069a79f4-44e9-4726-a5be-fca90e38aaf5",
                                  "texturesValue": "v", "texturesSignature": "s"}]
                }}]
            })
        } else {
            serde_json::json!({
                "tcp": [{"type": "fragment", "settings": {
                    "packets_from": 1, "packets_to": 2,
                    "length": {"from": 8, "to": 16}, "interval": {"from": 0, "to": 0}
                }}]
            })
        };
        let mut settings = StreamSettings {
            protocol: "websocket".to_string(),
            transport_json: Some(serde_json::json!({"path": "/ws"})),
            ..Default::default()
        };
        if !finalmask.is_null() {
            settings.finalmask_json = Some(finalmask);
        }
        let handler: ConnHandler = Arc::new(|conn| {
            #[allow(clippy::disallowed_methods, reason = "测试：echo handler 任务")]
            tokio::spawn(async move {
                let mut conn = conn;
                let mut buf = vec![0u8; 16384];
                let mut total = 0usize;
                loop {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => {
                            eprintln!("srv handler end at total={total}");
                            break;
                        },
                        Ok(n) => {
                            total += n;
                            if total % 65536 < n {
                                eprintln!("srv handler recv total={total}");
                            }
                            if conn.write_all(&buf[..n]).await.is_err() {
                                eprintln!("srv handler echo write err at total={total}");
                                break;
                            }
                        },
                    }
                }
            });
        });
        let listener = listen_ws("127.0.0.1:0".parse().unwrap(), &settings, &handler, Vec::new())
            .await
            .expect("listen_ws");
        let port = listener.local_addr().expect("local_addr").port();
        let dest =
            Destination::new(Address::new_domain("127.0.0.1"), Port::new(port), Network::TCP);

        let mut conn =
            dial_ws(&dest, &Default::default(), &settings).await.expect("dial_ws with finalmask");
        let len: usize =
            std::env::var("REPRO_LEN").ok().and_then(|v| v.parse().ok()).unwrap_or(131072);
        let chunk: usize =
            std::env::var("REPRO_CHUNK").ok().and_then(|v| v.parse().ok()).unwrap_or(16384);
        let payload: Vec<u8> = (0..len).map(|i| (i & 0xFF) as u8).collect();
        // 逐块 write 观测上行停点：write_all 是原子的，看不到部分进度。
        let mut sent = 0usize;
        while sent < payload.len() {
            let chunk = &payload[sent..(sent + chunk).min(payload.len())];
            match tokio::time::timeout(std::time::Duration::from_secs(10), conn.write(chunk)).await
            {
                Ok(Ok(n)) => sent += n,
                Ok(Err(e)) => panic!("write error at {sent}: {e}"),
                Err(_) => {
                    panic!("UPSTREAM STALL: write blocked at {sent}/{} bytes", payload.len());
                },
            }
        }
        eprintln!("write complete: {sent} bytes");
        let mut got = Vec::with_capacity(payload.len());
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        while got.len() < payload.len() {
            let mut buf = vec![0u8; 16384];
            let budget = deadline.saturating_duration_since(tokio::time::Instant::now());
            let n = tokio::time::timeout(budget, conn.read(&mut buf))
                .await
                .expect("echo timeout (payload stall)")
                .expect("read ok");
            assert!(n > 0, "echo closed early at {}/{} bytes", got.len(), payload.len());
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got.len(), payload.len());
    }

    /// bd mvw2 / bd xuaa 回归：fragment mask 下 ws 双端层序的大 payload 必须完整
    /// 往返（断流阈值曾卡在 16 KB，修后到 64 KB 以上）。上一条是带诊断输出的
    /// 人工复现床；本条是默认套件里的确定性回归（128 KiB，无诊断输出、无 env 依赖）。
    #[tokio::test]
    async fn dial_ws_finalmask_large_payload_regression() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use xray_common::net::{address::Address, network::Network, port::Port};

        let settings = StreamSettings {
            protocol: "websocket".to_string(),
            transport_json: Some(serde_json::json!({"path": "/ws"})),
            finalmask_json: Some(serde_json::json!({
                "tcp": [{"type": "fragment", "settings": {
                    "packets_from": 1, "packets_to": 2,
                    "length": {"from": 8, "to": 16}, "interval": {"from": 0, "to": 0}
                }}]
            })),
            ..Default::default()
        };
        let handler: ConnHandler = Arc::new(|conn| {
            #[allow(clippy::disallowed_methods, reason = "测试：echo handler 任务")]
            tokio::spawn(async move {
                let mut conn = conn;
                let mut buf = vec![0u8; 16384];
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
        let listener = listen_ws("127.0.0.1:0".parse().unwrap(), &settings, &handler, Vec::new())
            .await
            .expect("listen_ws");
        let port = listener.local_addr().expect("local_addr").port();
        let dest =
            Destination::new(Address::new_domain("127.0.0.1"), Port::new(port), Network::TCP);

        let mut conn =
            dial_ws(&dest, &Default::default(), &settings).await.expect("dial_ws with finalmask");
        let payload: Vec<u8> = (0..128 * 1024).map(|i| (i & 0xFF) as u8).collect();
        let mut sent = 0usize;
        while sent < payload.len() {
            let chunk = &payload[sent..(sent + 16384).min(payload.len())];
            let n = tokio::time::timeout(std::time::Duration::from_secs(10), conn.write(chunk))
                .await
                .unwrap_or_else(|_| panic!("UPSTREAM STALL: write blocked at {sent} bytes"))
                .expect("write");
            sent += n;
        }
        let mut got = Vec::with_capacity(payload.len());
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        while got.len() < payload.len() {
            let mut buf = vec![0u8; 16384];
            let budget = deadline.saturating_duration_since(tokio::time::Instant::now());
            let n = tokio::time::timeout(budget, conn.read(&mut buf))
                .await
                .expect("echo timeout (payload stall)")
                .expect("read");
            assert!(n > 0, "echo closed early at {}/{} bytes", got.len(), payload.len());
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, payload, "large payload roundtrip must be byte-identical");
    }

    /// ADR-0004 §2.6 A2（transport 族关闸档）：`TransportListener::close()` 关闸
    /// 后拒新握手任务，**且**在途握手任务不由此口中止——放行后照样跑完。
    ///
    /// 反证：若 `close()` 把在途任务一起中止（或闸没关），本测试的「拒发」或
    /// 「放行后跑完」必红。
    #[tokio::test]
    async fn ws_listener_scope_a2_gate_closes_but_keeps_in_flight() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let listener = WsTransportListener {
            local_addr: "127.0.0.1:0".parse().expect("addr"),
            close_notify: Arc::new(tokio::sync::Notify::new()),
            scope: ComponentScope::new("ws-accept:a2-test"),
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

    fn test_dest() -> Destination {
        use xray_common::net::{address::Address, network::Network, port::Port};
        Destination::new(Address::new_domain("dest.example"), Port::new(443), Network::TCP)
    }

    fn tls_settings(security_json: serde_json::Value) -> StreamSettings {
        StreamSettings {
            protocol: "websocket".to_string(),
            security: "tls".to_string(),
            security_json: Some(security_json),
            ..Default::default()
        }
    }

    /// GH #210：同一 dest/path/SNI，仅 `wsSettings.host` 不同 → key 不同
    /// （不得跨虚拟主机复用已握手连接）。
    #[test]
    fn pool_key_isolates_http_host_header() {
        let dest = test_dest();
        let settings = tls_settings(serde_json::json!({"serverName": "cdn.example"}));
        let cfg_a = Config { path: "/ws".into(), host: "a.example".into(), ..Default::default() };
        let cfg_b = Config { path: "/ws".into(), host: "b.example".into(), ..Default::default() };
        let key_a = pool_key_for(&dest, &settings, &cfg_a, false);
        let key_b = pool_key_for(&dest, &settings, &cfg_b, false);
        assert_ne!(key_a, key_b, "different HTTP Host must not share pool entries");
        assert_eq!(key_a.host_header, "a.example");
    }

    /// GH #210：同一 dest/Host/SNI，TLS 策略或客户端身份不同 → key 不同；
    /// 等价配置仍共享。
    #[test]
    fn pool_key_isolates_tls_identity() {
        let dest = test_dest();
        let cfg = Config { path: "/ws".into(), host: "a.example".into(), ..Default::default() };
        let strict = tls_settings(serde_json::json!({"serverName": "cdn.example"}));
        let insecure =
            tls_settings(serde_json::json!({"serverName": "cdn.example", "allowInsecure": true}));
        let pinned = tls_settings(serde_json::json!({
            "serverName": "cdn.example",
            "pinnedPeerCertificateChainSha256": ["AA"]
        }));
        let key_strict = pool_key_for(&dest, &strict, &cfg, false);
        let key_insecure = pool_key_for(&dest, &insecure, &cfg, false);
        let key_pinned = pool_key_for(&dest, &pinned, &cfg, false);
        assert_ne!(key_strict, key_insecure, "allowInsecure diff must isolate");
        assert_ne!(key_strict, key_pinned, "pin diff must isolate");
        assert_ne!(key_insecure, key_pinned, "different TLS policies must isolate");
        assert_eq!(key_strict, pool_key_for(&dest, &strict, &cfg, false), "same identity shares");
    }

    /// GH #210：自定义请求头（认证/Cookie 等）不同 → key 不同。
    #[test]
    fn pool_key_isolates_custom_request_headers() {
        let dest = test_dest();
        let settings = tls_settings(serde_json::json!({"serverName": "cdn.example"}));
        let mut headers_a = std::collections::HashMap::new();
        headers_a.insert("authorization".to_string(), "Bearer a".to_string());
        let cfg_a = Config {
            path: "/ws".into(),
            host: "a.example".into(),
            header: headers_a,
            ..Default::default()
        };
        let cfg_b = Config { path: "/ws".into(), host: "a.example".into(), ..Default::default() };
        assert_ne!(
            pool_key_for(&dest, &settings, &cfg_a, false),
            pool_key_for(&dest, &settings, &cfg_b, false),
            "auth header diff must isolate"
        );
    }

    /// GH #210：Host 三级回退与 `build_request` 同源（cfg.host → SNI → dest），
    /// 且归一化（大小写）。
    #[test]
    fn pool_key_host_header_matches_request_fallback() {
        let dest = test_dest();
        let cfg = Config { path: "/ws".into(), ..Default::default() };

        let no_sni = StreamSettings {
            protocol: "websocket".to_string(),
            security: "tls".to_string(),
            ..Default::default()
        };
        assert_eq!(
            pool_key_for(&dest, &no_sni, &cfg, false).host_header,
            "dest.example",
            "no cfg.host/SNI → dest address"
        );

        let sni = tls_settings(serde_json::json!({"serverName": "SNI.Example.com"}));
        assert_eq!(
            pool_key_for(&dest, &sni, &cfg, false).host_header,
            "sni.example.com",
            "no cfg.host → SNI, normalized"
        );

        let cfg_host =
            Config { path: "/ws".into(), host: "Host.Example.com".into(), ..Default::default() };
        assert_eq!(
            pool_key_for(&dest, &sni, &cfg_host, false).host_header,
            "host.example.com",
            "cfg.host wins and is normalized"
        );
    }

    /// GH #211：池命中路径**不得**重建 TLS 客户端配置。
    ///
    /// 举证手法：用「构建必失败」的 TLS 配置（ECH DoH + 指纹，本栈无法在指纹下
    /// 查 DoH）。池里有同 key 的已握手连接时仍必须交付连接（Ok）——说明没有重建；
    /// 池空后同一配置现拨即报错——说明真拨号路径仍完整构建并 fail-visible。
    #[tokio::test]
    async fn dial_ws_warm_pool_hit_skips_tls_config_build() {
        use xray_common::net::{address::Address, network::Network, port::Port};

        // 池容量是进程级一次性配置：确保已启用（其他用例同样用 12）。
        global_pool().init_config(12);
        assert!(global_pool().enabled(), "pool must be enabled for this test");

        let transport = serde_json::json!({"path": "/ws-gh211", "poolSize": 12});
        let plain = StreamSettings {
            protocol: "websocket".to_string(),
            transport_json: Some(transport.clone()),
            ..Default::default()
        };
        let bad_tls = StreamSettings {
            protocol: "websocket".to_string(),
            transport_json: Some(transport),
            security: "tls".to_string(),
            security_json: Some(serde_json::json!({
                "serverName": "dest.example",
                "echConfigList": "https://doh.example/dns-query",
                "fingerprint": "chrome"
            })),
            ..Default::default()
        };

        // 连接必须保活：池 acquire 会探活（GH #478 引入），服务端提前关闭会被丢弃。
        let handler: ConnHandler = Arc::new(|conn| {
            #[allow(clippy::disallowed_methods, reason = "测试：保活 mock 连接")]
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt;

                let mut conn = conn;
                let mut buf = [0u8; 512];
                while matches!(conn.read(&mut buf).await, Ok(n) if n > 0) {}
            });
        });
        let listener = listen_ws("127.0.0.1:0".parse().unwrap(), &plain, &handler, Vec::new())
            .await
            .expect("listen_ws");
        let port = listener.local_addr().expect("local_addr").port();
        let dest =
            Destination::new(Address::new_domain("127.0.0.1"), Port::new(port), Network::TCP);

        // 先拿一条真实 ws 连接（明文），再按「坏 TLS 配置」的 key 放进池——模拟池里
        // 已有可用预连接。
        let conn = dial_ws(&dest, &Default::default(), &plain).await.expect("plain dial");
        let cfg_bad = parse_ws_config(bad_tls.transport_json.as_ref()).expect("parse");
        let key_bad = pool_key_for(&dest, &bad_tls, &cfg_bad, false);
        global_pool().release(key_bad.clone(), conn).await;

        // 命中：配置构建必然失败，却必须交付池里的连接（没有重建配置）。
        let pooled = dial_ws(&dest, &Default::default(), &bad_tls)
            .await
            .expect("warm pool hit must not rebuild the TLS config");
        drop(pooled);

        // 池空后同一配置现拨：必须构建失败并上抛（顺序优化没有削弱校验）。
        assert!(global_pool().try_acquire(&key_bad).await.is_none(), "pool must be drained");
        let err = match dial_ws(&dest, &Default::default(), &bad_tls).await {
            Ok(_) => panic!("pool miss must build the config and surface its error"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("echConfigList"), "unexpected error: {err}");

        listener.close().expect("close listener");
    }
}

#[cfg(test)]
mod accept_kind_tests {
    use super::*;

    // 生产杀手（443 静默死亡）：两步客户端——TLS 握手成功后立刻断开（≤11 秒即可
    // 打死监听）。rustls PeerClosed 的 Display 含小写 "closed"，旧
    // `contains("closed") => break` 命中即整个 443 监听消失、进程仍活、其余 inbound
    // 正常、日志零线索。以下断言：这类单连接级错误分类为 Connection（debug + 继续）；
    // "退出"不在动作表示域内（accept_policy 铁律 1，退出只来自 close_notify 分支）。

    #[test]
    fn tungstenite_connection_closed_maps_to_connection() {
        let e = WsError::Tungstenite(tokio_tungstenite::tungstenite::Error::ConnectionClosed);
        assert!(e.to_string().contains("closed"), "前置：文本须命中旧触发条件: {e}");
        assert_eq!(accept_kind(&e), AcceptErrorKind::Connection);
    }

    #[test]
    fn rustls_peer_closed_via_tungstenite_io_maps_to_connection() {
        // 生产触发链（本仓 vendored rustls）：TLS 握手成功后对端断开 → conn.rs 的
        // UNEXPECTED_EOF_MESSAGE（"peer closed connection without sending TLS
        // close_notify: ..."，ErrorKind::UnexpectedEof）→ tokio-rustls 透传 →
        // tungstenite Error::Io → WsError::Tungstenite（上游 rustls 同义错误为
        // Error::PeerClosed "peer closed connection without sending TLS alert"；
        // 两者文本都含小写 "closed"）
        let e = WsError::Tungstenite(tokio_tungstenite::tungstenite::Error::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "peer closed connection without sending TLS close_notify",
        )));
        assert!(e.to_string().contains("closed"), "前置：文本须命中旧触发条件: {e}");
        assert_eq!(accept_kind(&e), AcceptErrorKind::Connection);
    }

    #[test]
    fn tls_accept_handshake_failed_path_maps_to_connection() {
        // rustls 错误的另一条落地路径：accept_tls 把失败包装成
        // HandshakeFailed("tls accept: ...")
        let e = WsError::HandshakeFailed(
            "tls accept: IO error: peer closed connection without sending TLS alert".into(),
        );
        assert!(e.to_string().contains("closed"));
        assert_eq!(accept_kind(&e), AcceptErrorKind::Connection);
    }

    #[test]
    fn listener_level_io_errors_classify_resource_with_any_case() {
        // EMFILE/ENFILE：glibc "Too many open files" 大写开头——退避判定大小写不敏感
        let emfile = WsError::Io(io::Error::other("Too many open files"));
        assert_eq!(accept_kind(&emfile), AcceptErrorKind::Resource);
        let lower = WsError::Io(io::Error::other("too many open files"));
        assert_eq!(accept_kind(&lower), AcceptErrorKind::Resource);
    }

    #[test]
    fn connection_dropped_mid_handshake_maps_to_connection() {
        // 客户端在 PROXY protocol / WS 握手读取中途断开 → 继续，绝不杀监听
        for kind in [
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
        ] {
            assert_eq!(
                accept_kind(&WsError::Io(io::Error::from(kind))),
                AcceptErrorKind::Connection
            );
        }
    }
}
