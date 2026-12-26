//! inbound 协议臂构造函数（T4.2 phase 1 抽臂）。
//!
//! 每个 [`crate::inbound::spawn_one_inbound`] match 臂的构造逻辑原样搬迁至此。
//! UDS 形态（T4.2 W2 / bd 7y07s）同样在此：`UnixInboundCtx`/`UnixTransportCtx`
//! 两类 ctx + 每协议一个构造器，由 [`crate::arm_builders::INBOUND_CTORS`] 的
//! `uds_stream`/`uds_transport` 槽登记——「协议 → 可构造监听形态」单源，入口不再
//! 有内联 match 或手写白名单。

use std::sync::Arc;

use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use xray_app_dispatcher::{OutboundHandlerManager, default::SimpleOhm};
use xray_common::net::network::Network;
use xray_conf::BuiltInbound;
// InboundListener trait：anytls/naive/tuic/wireguard/hysteria/blackhole/freedom
// 构造函数尾部的 `.start()` 方法来源（与拆分前 spawn_one_inbound 同一 trait 面）。
use xray_features::inbound::InboundListener as _;
use xray_proxy_blackhole::BlackholeInboundHandler;
use xray_proxy_dns::DnsInbound;
use xray_proxy_freedom::FreedomInboundHandler;
use xray_proxy_trojan::serve_trojan;
use xray_proxy_vless::{Validator as VlessValidator, VlessInboundOptions, serve_vless};
use xray_proxy_vmess::serve_vmess;
// Connection trait：UDS 臂的 per-conn 闭包要调 `conn.remote_addr()`（trait 方法）。
use xray_transport::{connection::Connection as _, system_listener::InboundTcpListener};

use crate::{
    inbound::{
        DokodemoConnMeta, DokodemoTcpOptions, HysteriaTcpDispatch, InboundRuntime, PeekAhead,
        SpawnAtShutdown as _, SsInboundMode, bind_ss_udp, build_tls_acceptor,
        build_trojan_fallbacks, build_trojan_users, build_trojan_validator_shared,
        build_vless_decryption, build_vless_fallbacks, build_vless_validator,
        build_vmess_validator, handle_dokodemo_conn, handshake_timeout_for, inbound_tcpmask,
        inbound_udpmask, is_transport_listener_protocol, parse_anytls_tls_acceptor,
        parse_blackhole_inbound_response, parse_dns_inbound_config, parse_dokodemo_settings,
        parse_freedom_inbound_dest, parse_http_config, parse_hysteria_inbound_config,
        parse_naive_inbound_settings, parse_reality_config, parse_socks_http_configs,
        parse_socks_server_config, parse_ss_inbound_config, parse_tuic_inbound_config,
        parse_wireguard_inbound_config, register_hysteria_user_manager, register_ss_user_manager,
        register_trojan_user_manager, register_vless_user_manager, register_vmess_user_manager,
        register_wg_user_manager, serve_dns, serve_dokodemo, serve_dokodemo_udp_on,
        serve_http_with_xudp, serve_mixed_conn_with_xudp, serve_mixed_with_xudp,
        serve_reality_trojan, serve_reality_vless, serve_ss, serve_unix_listener,
        spawn_inbound_serve, spawn_transport_listener_inbound, ss_legacy_pipeline,
        ss_mode_conn_pipeline, ss_udp_listen_allowed, transport_conn_addrs,
    },
    outbound::dns_idle_timeout_for,
};

// e7le：入站 sockopt（streamSettings.sockopt JSON；缺省 tcp_nodelay=true）
// 统一喂给 InboundTcpListener——此前 9 处裸 bind+accept 无 nodelay，
// 与 Go net 默认（NoDelay=true）相反，流式下行每 chunk 受 Nagle 拖累。
// finalmask.tcp（bd dppv）：裸 TCP 入站统一在 accept 后套 mask（Go hub.go
// WrapListener）；未配 → None，accept 路径零包装。
// （原 spawn_one_inbound 前置注释随构造逻辑一并迁移；各构造函数内
// `settings.socket_options()` 与拆分前预计算值逐字段一致。）

#[allow(clippy::too_many_arguments)]
pub(crate) async fn build_socks_inbound(
    ib: &BuiltInbound,
    ohm: Arc<SimpleOhm>,
    policy: Option<Arc<dyn xray_features::policy::PolicyManager>>,
    shutdown_token: CancellationToken,
    addr: &str,
    settings: &xray_transport::dialer::StreamSettings,
    plugin_ctx: std::sync::Arc<xray_frame::PluginContext>,
    xudp_manager: Option<Arc<xray_mux::session::XUDPManager>>,
) -> std::io::Result<Option<JoinHandle<()>>> {
    let inbound_sockopts = settings.socket_options();
    let listener = InboundTcpListener::bind(addr, inbound_sockopts.clone())
        .await?
        .with_tcpmask_manager(inbound_tcpmask(settings)?);
    // Go `proxy/socks/server.go:38-43`：socks 端口的 Server **无条件**构造一个
    // httpServer，首字节 ∉ {0x05,0x04} 即转 `httpServer.ProcessWithFirstbyte`
    // （`:87-90`）——即 Go 的 socks 端口同时服务 SOCKS5 与 HTTP 代理。故这里复用
    // mixed 的 serve 栈（同一 listener 上 socks + http），不另造一份 HTTP 实现。
    // 双配置构造与 UDS 路径共用 `parse_socks_http_configs`（同一份语义）。
    let (config, http_cfg) = parse_socks_http_configs(&ib.entry.data)?;
    let config = Arc::new(config);
    let http_cfg = Arc::new(http_cfg);
    // 握手限时（Go proxy/socks：SetReadDeadline(policy().Timeouts.Handshake)）
    let handshake_timeout = handshake_timeout_for(&policy, config.user_level);
    // UDP associate 空闲时限（Go server.go:171-175 `SetTimeout(
    // plcy.Timeouts.ConnectionIdle)`，ForLevel 按 userLevel 查档）。
    let udp_idle = policy
        .as_ref()
        .map(|pm| pm.policy_for_level(config.user_level).timeout.connection_idle)
        .unwrap_or(xray_features::policy::TimeoutPolicy::default().connection_idle);
    tracing::info!(tag = %ib.tag, addr = %addr, auth = ?config.auth_type, udp = config.udp_enabled, "socks5 inbound listening (http proxy fallback on non-SOCKS first byte)");
    Ok(Some(spawn_inbound_serve(&plugin_ctx, ib.tag.clone(), shutdown_token, {
        let plugin_ctx = Arc::clone(&plugin_ctx);
        async move {
            serve_mixed_with_xudp(
                listener,
                ohm,
                config,
                http_cfg,
                Some(handshake_timeout),
                udp_idle,
                plugin_ctx,
                xudp_manager,
            )
            .await
        }
    })?))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn build_mixed_inbound(
    ib: &BuiltInbound,
    ohm: Arc<SimpleOhm>,
    policy: Option<Arc<dyn xray_features::policy::PolicyManager>>,
    shutdown_token: CancellationToken,
    addr: &str,
    settings: &xray_transport::dialer::StreamSettings,
    plugin_ctx: std::sync::Arc<xray_frame::PluginContext>,
    xudp_manager: Option<Arc<xray_mux::session::XUDPManager>>,
) -> std::io::Result<Option<JoinHandle<()>>> {
    let inbound_sockopts = settings.socket_options();
    // V2RayN / Go xray mixed 协议 = socks + http 复合 listener。
    // 单 listener peek 首字节嗅探:0x05 → socks;ASCII 字母开头 → http。
    let socks_cfg = Arc::new(parse_socks_server_config(&ib.entry.data)?);
    let http_cfg = Arc::new(parse_http_config(&ib.entry.data)?);
    // 嗅探/socks/http 三段握手读共用一个限时；对齐 Go mixed mux 的两个
    // handler（socks/http 均按 policy().Timeouts.Handshake 限时）。
    let handshake_timeout = handshake_timeout_for(&policy, http_cfg.user_level);
    // mixed socks 分支 UDP relay 空闲时限（同 socks inbound 的 policy 查询，
    // Go server.go:171-175 ConnectionIdle；UDP 属 socks 域故用 socks_cfg 档）
    let udp_idle = policy
        .as_ref()
        .map(|pm| pm.policy_for_level(socks_cfg.user_level).timeout.connection_idle)
        .unwrap_or(xray_features::policy::TimeoutPolicy::default().connection_idle);
    let listener = InboundTcpListener::bind(addr, inbound_sockopts.clone())
        .await?
        .with_tcpmask_manager(inbound_tcpmask(settings)?);
    tracing::info!(tag = %ib.tag, addr = %addr, "mixed (socks+http) inbound listening");
    Ok(Some(spawn_inbound_serve(&plugin_ctx, ib.tag.clone(), shutdown_token, {
        let plugin_ctx = Arc::clone(&plugin_ctx);
        async move {
            serve_mixed_with_xudp(
                listener,
                ohm,
                socks_cfg,
                http_cfg,
                Some(handshake_timeout),
                udp_idle,
                plugin_ctx,
                xudp_manager,
            )
            .await
        }
    })?))
}

/// portal 侧反向接入选项（bd nip4p）：settings 里的 user `reverse.tag` →
/// `enable_reverse` + registry（tag → `v1.rvs.cool`）+ 出站解析面 `ohm`。
///
/// 对应 Go `proxy/vless/inbound/inbound.go:191-215 GetReverse`：portal 侧的
/// portal outbound handler 由反向装配（[`crate::reverse`]）登记进 ohm，本函数
/// 只做入站侧三个开关的赋值；handler 不在场即拒启（配置声明了 reverse、
/// 却无人接 Rvs 的静默失效形态必须消失）。
fn apply_vless_reverse(
    options: &mut VlessInboundOptions,
    settings: &[u8],
    ohm: &Arc<SimpleOhm>,
) -> std::io::Result<()> {
    let tags = crate::reverse::vless_inbound_reverse_tags(settings);
    if tags.is_empty() {
        return Ok(());
    }
    let registry = xray_proxy_vless::ReverseRegistry::new();
    for tag in &tags {
        registry
            .add_reverse(xray_proxy_vless::PortalConfig::new(tag.clone()))
            .map_err(|e| std::io::Error::other(format!("vless reverse tag `{tag}`: {e}")))?;
        if ohm.get_handler(tag).is_none() {
            return Err(std::io::Error::other(format!(
                "vless reverse tag `{tag}`: portal outbound handler not registered \
                 (reverse assembly missing)"
            )));
        }
    }
    options.enable_reverse = true;
    options.reverse_registry = Some(Arc::new(registry));
    options.reverse_ohm = Some(Arc::clone(ohm));
    Ok(())
}

pub(crate) async fn build_vless_inbound(
    ib: &BuiltInbound,
    ohm: Arc<SimpleOhm>,
    policy: Option<Arc<dyn xray_features::policy::PolicyManager>>,
    shutdown_token: CancellationToken,
    addr: &str,
    api: Option<&InboundRuntime>,
    plugin_ctx: std::sync::Arc<xray_frame::PluginContext>,
) -> std::io::Result<Option<JoinHandle<()>>> {
    let validator: Arc<dyn VlessValidator> = build_vless_validator(&ib.entry.data)?;
    // bd hl8q6：用户热更接线（validator 与 serve loop 共享同一 Arc）
    register_vless_user_manager(api, &ib.tag, &validator);
    // ENC decryption（Go inbound.go:104-114 handler.decryption）：settings
    // 级 "mlkem768x25519plus.*" 字符串 → handler 级共享 ServerInstance。
    let decryption = build_vless_decryption(&ib.entry.data, Arc::clone(&plugin_ctx))?;
    let mut options = VlessInboundOptions {
        decryption: decryption.clone(),
        // sm80④：policy Timeouts.Handshake 下传（Go inbound.go:281-284）
        handshake_timeout: Some(handshake_timeout_for(&policy, 0)),
        ..Default::default()
    };
    // portal 侧反向接入（bd nip4p）：用户 `reverse.tag` 即 portal tag（Go
    // `inbound.go:191-215 GetReverse`）。三件缺一即拒启——配置写了 reverse 却
    // 收 Rvs 时只 warn+close 的静默失效形态必须消失。
    apply_vless_reverse(&mut options, &ib.entry.data, &ohm)?;
    let settings =
        xray_transport::dialer::StreamSettings::from_json(ib.stream_settings_json.as_ref());
    // splithttp 入站 AllowedNetwork（Go proxyman inbound.go:177-179）
    if settings.protocol == "splithttp" {
        options.allowed_network = Some(Network::UDP);
    }
    if is_transport_listener_protocol(&settings.protocol) {
        // transport 分支（ws/grpc/kcp/httpupgrade/splithttp）：listener_registry
        // 承载监听，TLS/security 在 transport hub 内部终结——勿再叠
        // build_tls_acceptor（双重握手）。
        let bind_addr: std::net::SocketAddr = addr.parse().map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("parse addr: {e}"))
        })?;
        let on_conn = vless_transport_on_conn(
            ib,
            &ohm,
            &settings,
            validator,
            options,
            bind_addr,
            addr,
            &plugin_ctx,
        )?;
        return spawn_transport_listener_inbound(
            &plugin_ctx,
            &ib.tag,
            bind_addr,
            settings,
            shutdown_token,
            on_conn,
            api,
        )
        .await;
    } else if settings.security == "reality" {
        // REALITY：server_tls 验证 → Verified 走 VLESS；Invalid fallback 到 dest
        let listener = InboundTcpListener::bind(addr, settings.socket_options())
            .await?
            // tcpSettings.header 伪装头（Go hub.go:85-95 authConfig；无 header
            // → None 零开销；serve 层在 reality 解包后应用，hub.go:106-120）。
            .with_header_auth(xray_transport::headers::conn::auth_from_json(
                settings.transport_json.as_ref(),
            )?)
            // finalmask.tcp（Go hub.go WrapListener；wire 最外层，reality 之前）
            .with_tcpmask_manager(inbound_tcpmask(&settings)?);
        let reality = parse_reality_config(&settings)?;
        tracing::info!(tag = %ib.tag, addr = %addr, users = validator.get_uuid_count(), fallback = %reality.fallback_dest, "vless+reality inbound listening");
        Ok(Some(spawn_inbound_serve(&plugin_ctx, ib.tag.clone(), shutdown_token, {
            let task_ctx = Arc::clone(&plugin_ctx);
            async move {
                serve_reality_vless(listener, ohm, validator, reality, Some(options), task_ctx)
                    .await
            }
        })?))
    } else {
        let tls = build_tls_acceptor(ib.stream_settings_json.as_ref())?;
        // VLESS fallbacks：Go napfb（name→alpn→path→dest+xver）
        let fallbacks = build_vless_fallbacks(&ib.entry.data)?;
        // tcpSettings.header 伪装头（Go hub.go:85-95；无 header → None 零开销）。
        let listener = InboundTcpListener::bind(addr, settings.socket_options())
            .await?
            .with_header_auth(xray_transport::headers::conn::auth_from_json(
                settings.transport_json.as_ref(),
            )?)
            // finalmask.tcp（Go hub.go WrapListener；wire 最外层，TLS 之前）
            .with_tcpmask_manager(inbound_tcpmask(&settings)?);
        tracing::info!(tag = %ib.tag, addr = %addr, users = validator.get_uuid_count(), tls = tls.is_some(), fallbacks = fallbacks.as_ref().map_or(0, |f| f.len()), enc = decryption.is_some(), "vless inbound listening");
        Ok(Some(spawn_inbound_serve(&plugin_ctx, ib.tag.clone(), shutdown_token, {
            // spawn 面与任务体各持一份，避免 borrow-then-move 冲突。
            let task_ctx = Arc::clone(&plugin_ctx);
            async move {
                serve_vless(listener, ohm, validator, tls, fallbacks, Some(options), task_ctx).await
            }
        })?))
    }
}

pub(crate) async fn build_trojan_inbound(
    ib: &BuiltInbound,
    ohm: Arc<SimpleOhm>,
    policy: Option<Arc<dyn xray_features::policy::PolicyManager>>,
    shutdown_token: CancellationToken,
    addr: &str,
    api: Option<&InboundRuntime>,
    plugin_ctx: std::sync::Arc<xray_frame::PluginContext>,
) -> std::io::Result<Option<JoinHandle<()>>> {
    let users = build_trojan_users(&ib.entry.data)?;
    // bd hl8q6：trojan 用户热更——validator 由 builder 造、与 serve 循环共享。
    let validator: Arc<xray_proxy_trojan::Validator> =
        build_trojan_validator_shared(&users).map_err(std::io::Error::other)?;
    register_trojan_user_manager(api, &ib.tag, &validator);
    // Trojan fallback：解析 JSON fallbacks 数组构建决策树
    // （dest 数字/缺失对齐 Go trojan.go:151-198，解析失败即启动失败）
    let fallbacks = build_trojan_fallbacks(&ib.entry.data)?;
    let settings =
        xray_transport::dialer::StreamSettings::from_json(ib.stream_settings_json.as_ref());
    if is_transport_listener_protocol(&settings.protocol) {
        // transport 分支：listener_registry 承载，TLS 在 hub 内终结。
        let bind_addr: std::net::SocketAddr = addr.parse().map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("parse addr: {e}"))
        })?;
        let on_conn = trojan_transport_on_conn(
            ib,
            &ohm,
            &policy,
            &settings,
            validator,
            fallbacks,
            bind_addr,
            addr,
            &plugin_ctx,
        )?;
        return spawn_transport_listener_inbound(
            &plugin_ctx,
            &ib.tag,
            bind_addr,
            settings,
            shutdown_token,
            on_conn,
            api,
        )
        .await;
    } else if settings.security == "reality" {
        // REALITY：server_tls 验证 → Verified 走 Trojan；Invalid fallback 到 dest。
        // （39436 修复：此前误走 build_tls_acceptor 标准 rustls——客户端
        // REALITY 证书校验必败，trojan header 永远读不到。对齐 Go：
        // trojan inbound 收到的 iConn 已是 *reality.Conn。）
        let reality = parse_reality_config(&settings)?;
        let listener = InboundTcpListener::bind(addr, settings.socket_options())
            .await?
            // tcpSettings.header 伪装头（Go hub.go:85-95 authConfig；无 header
            // → None 零开销；serve 层在 reality 解包后应用，hub.go:106-120）。
            .with_header_auth(xray_transport::headers::conn::auth_from_json(
                settings.transport_json.as_ref(),
            )?)
            // finalmask.tcp（Go hub.go WrapListener；wire 最外层，reality 之前）
            .with_tcpmask_manager(inbound_tcpmask(&settings)?);
        tracing::info!(tag = %ib.tag, addr = %addr, users = validator.get_key_count(), fallback = %reality.fallback_dest, "trojan+reality inbound listening");
        Ok(Some(spawn_inbound_serve(&plugin_ctx, ib.tag.clone(), shutdown_token, {
            let validator = Arc::clone(&validator);
            async move {
                serve_reality_trojan(
                    listener,
                    ohm,
                    validator,
                    fallbacks,
                    reality,
                    handshake_timeout_for(&policy, 0),
                    policy,
                )
                .await
            }
        })?))
    } else {
        let tls = build_tls_acceptor(ib.stream_settings_json.as_ref())?;
        let listener = InboundTcpListener::bind(addr, settings.socket_options())
            .await?
            .with_header_auth(xray_transport::headers::conn::auth_from_json(
                settings.transport_json.as_ref(),
            )?)
            // finalmask.tcp（Go hub.go WrapListener；wire 最外层，TLS 之前）
            .with_tcpmask_manager(inbound_tcpmask(&settings)?);
        tracing::info!(tag = %ib.tag, addr = %addr, users = validator.get_key_count(), tls = tls.is_some(), "trojan inbound listening");
        Ok(Some(spawn_inbound_serve(&plugin_ctx, ib.tag.clone(), shutdown_token, {
            let plugin_ctx = Arc::clone(&plugin_ctx);
            async move {
                serve_trojan(
                    plugin_ctx,
                    listener,
                    ohm,
                    validator,
                    fallbacks,
                    tls,
                    handshake_timeout_for(&policy, 0),
                    policy,
                )
                .await
            }
        })?))
    }
}

pub(crate) async fn build_vmess_inbound(
    ib: &BuiltInbound,
    ohm: Arc<SimpleOhm>,
    policy: Option<Arc<dyn xray_features::policy::PolicyManager>>,
    shutdown_token: CancellationToken,
    addr: &str,
    api: Option<&InboundRuntime>,
    plugin_ctx: std::sync::Arc<xray_frame::PluginContext>,
) -> std::io::Result<Option<JoinHandle<()>>> {
    let validator = build_vmess_validator(&ib.entry.data)?;
    // bd hl8q6：用户热更接线（validator 与 serve loop 共享同一 Arc）
    register_vmess_user_manager(api, &ib.tag, &validator, &ib.entry.data);
    let settings =
        xray_transport::dialer::StreamSettings::from_json(ib.stream_settings_json.as_ref());
    if is_transport_listener_protocol(&settings.protocol) {
        // transport 分支：listener_registry 承载，TLS 在 hub 内终结。
        let bind_addr: std::net::SocketAddr = addr.parse().map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("parse addr: {e}"))
        })?;
        let on_conn = vmess_transport_on_conn(
            ib,
            &ohm,
            &policy,
            &settings,
            validator,
            bind_addr,
            addr,
            &plugin_ctx,
        )?;
        return spawn_transport_listener_inbound(
            &plugin_ctx,
            &ib.tag,
            bind_addr,
            settings,
            shutdown_token,
            on_conn,
            api,
        )
        .await;
    } else {
        let tls = build_tls_acceptor(ib.stream_settings_json.as_ref())?;
        let listener = InboundTcpListener::bind(addr, settings.socket_options())
            .await?
            .with_header_auth(xray_transport::headers::conn::auth_from_json(
                settings.transport_json.as_ref(),
            )?)
            // finalmask.tcp（Go hub.go WrapListener；wire 最外层，TLS 之前）
            .with_tcpmask_manager(inbound_tcpmask(&settings)?);
        tracing::info!(tag = %ib.tag, addr = %addr, tls = tls.is_some(), "vmess inbound listening");
        Ok(Some(spawn_inbound_serve(&plugin_ctx, ib.tag.clone(), shutdown_token, {
            let plugin_ctx = Arc::clone(&plugin_ctx);
            async move {
                serve_vmess(
                    plugin_ctx,
                    listener,
                    ohm,
                    validator,
                    tls,
                    handshake_timeout_for(&policy, 0),
                )
                .await
            }
        })?))
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn build_http_inbound(
    ib: &BuiltInbound,
    ohm: Arc<SimpleOhm>,
    policy: Option<Arc<dyn xray_features::policy::PolicyManager>>,
    shutdown_token: CancellationToken,
    addr: &str,
    settings: &xray_transport::dialer::StreamSettings,
    plugin_ctx: std::sync::Arc<xray_frame::PluginContext>,
    xudp_manager: Option<Arc<xray_mux::session::XUDPManager>>,
) -> std::io::Result<Option<JoinHandle<()>>> {
    let inbound_sockopts = settings.socket_options();
    let config = parse_http_config(&ib.entry.data)?;
    // userLevel 生效：policy_for_level(UserLevel).timeout.handshake →
    // serve_http 读首请求超时。对应 Go proxy/http/server.go:47-51 policy()
    // + :112 SetReadDeadline(Timeouts.Handshake)；无 policy manager（如
    // 无 policy 配置块）时对齐 Go SessionDefault 兜底 60s
    // （features/policy/policy.go:130），不再无限时。
    let handshake_timeout = handshake_timeout_for(&policy, config.user_level);
    let listener = InboundTcpListener::bind(addr, inbound_sockopts.clone())
        .await?
        .with_tcpmask_manager(inbound_tcpmask(settings)?);
    tracing::info!(tag = %ib.tag, addr = %addr, "http inbound listening");
    Ok(Some(spawn_inbound_serve(&plugin_ctx, ib.tag.clone(), shutdown_token, {
        let plugin_ctx = Arc::clone(&plugin_ctx);
        async move {
            serve_http_with_xudp(
                listener,
                ohm,
                Arc::new(config),
                Some(handshake_timeout),
                plugin_ctx,
                xudp_manager,
            )
            .await
        }
    })?))
}

pub(crate) async fn build_dokodemo_inbound(
    ib: &BuiltInbound,
    ohm: Arc<SimpleOhm>,
    shutdown_token: CancellationToken,
    addr: &str,
    settings: &xray_transport::dialer::StreamSettings,
    plugin_ctx: std::sync::Arc<xray_frame::PluginContext>,
) -> std::io::Result<Option<JoinHandle<()>>> {
    let inbound_sockopts = settings.socket_options();
    // 先取 finalmask（此处 `settings` 还是 streamSettings，下一行被
    // dokodemo 自身 settings 遮蔽）
    let tcpmask = inbound_tcpmask(settings)?;
    let udp_mask = inbound_udpmask(settings)?;
    let settings = parse_dokodemo_settings(&ib.entry.data)?;
    let dest = settings.dest.clone();
    // TLS（streamSettings security=tls）：对应 Go tls.NewListener 包裹，
    // SNI 在 serve_dokodemo 内用于 follow_redirect 未覆盖时的 dest 改写。
    let tls = build_tls_acceptor(ib.stream_settings_json.as_ref())?;
    // followRedirect 的 SO_ORIGINAL_DST 仅 Linux 可用；非 Linux 拿不到
    // 原始目标 → 连接被拒（Go dokodemo.go:137 unable to get destination）。
    #[cfg(not(target_os = "linux"))]
    if settings.follow_redirect {
        tracing::warn!(
            tag = %ib.tag,
            "dokodemo followRedirect requires Linux (SO_ORIGINAL_DST / UDP TPROXY); connections without original destination will be rejected"
        );
    }
    // listener serve 任务归 component 域（bd 34nb2）：scope 归底部 serve future
    // 持有，两个 listener task 终局（或 token cancel 时本 future 被 drop → scope
    // drop abort）即收；协作退出仍走任务内 token select（bd jezb）。
    let fx = xray_frame::scope::ComponentScope::new(format!("dokodemo-{}", ib.tag));
    let mut handles = Vec::new();
    if settings.allow_tcp {
        let listener = InboundTcpListener::bind(addr, inbound_sockopts.clone())
            .await?
            .with_tcpmask_manager(tcpmask);
        tracing::info!(tag = %ib.tag, addr = %addr, dest = ?dest, tls = tls.is_some(), "dokodemo TCP inbound listening");
        let ohm_tcp = Arc::clone(&ohm);
        let opts = DokodemoTcpOptions {
            dest: dest.clone(),
            port_map: settings.port_map,
            follow_redirect: settings.follow_redirect,
            tls,
            // settings.userLevel → dispatch access level（Go dokodemo.go:142）
            user_level: settings.user_level,
        };
        // bd jezb：内层 listener task 必须自己感知 shutdown token——旧形态由外层
        // await 持有 JoinHandle，token cancel 时 drop = detach（accept loop 继续跑，
        // RemoveInbound 后端口仍可连）。
        let stop = shutdown_token.clone();
        let tcp_ctx = Arc::clone(&plugin_ctx);
        let serve = fx
            .spawn(async move {
                tokio::select! {
                    r = serve_dokodemo(listener, ohm_tcp, opts, tcp_ctx) => {
                        if let Err(e) = r {
                            tracing::error!(error = %e, "dokodemo TCP inbound stopped");
                        }
                    },
                    _ = stop.cancelled() => {},
                }
            })
            .at_shutdown_handle("dokodemo tcp serve");
        handles.extend(serve);
    }
    if settings.allow_udp {
        let bind_addr: std::net::SocketAddr = addr.parse().map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("parse addr: {e}"))
        })?;
        let dispatch = ohm.get_default_handler().ok_or_else(|| {
            std::io::Error::other("dokodemo UDP inbound requires a default outbound handler")
        })?;
        tracing::info!(tag = %ib.tag, addr = %addr, dest = ?dest, "dokodemo UDP inbound listening");
        let dest_udp = dest.clone();
        let follow_redirect = settings.follow_redirect;
        // settings.userLevel → UDP 会话 access level（Go dokodemo.go:142，TCP/UDP 同源）
        let user_level = settings.user_level;
        let stop = shutdown_token.clone();
        let udp_ctx = Arc::clone(&plugin_ctx);
        // bind 提前到 spawn 之前：Go 的 dokodemo 在 handler 构造期同步
        // ListenUDP（proxy/dokodemo/dokodemo.go），端口占用属于「入站创建
        // 失败」→ 启动失败。旧形态把 bind 藏在 spawn 出去的任务里：调用方
        // 返回时端口还没监听（发包早于 bind 会丢包，CI 高负载下必现），且
        // bind 失败只落 tracing::error（无人订阅时静默死亡）。
        let hub = xray_transport::udp::hub::UdpHub::listen(
            bind_addr,
            &[Box::new(xray_transport::udp::hub::ReceiveOriginalDestination(follow_redirect))],
            udp_mask,
        )
        .await?;
        let serve = fx
            .spawn(async move {
                tokio::select! {
                    r = serve_dokodemo_udp_on(hub, dispatch, dest_udp, user_level, udp_ctx) => {
                        if let Err(e) = r {
                            tracing::error!(error = %e, "dokodemo UDP inbound stopped");
                        }
                    },
                    _ = stop.cancelled() => {},
                }
            })
            .at_shutdown_handle("dokodemo udp serve");
        handles.extend(serve);
    }
    if handles.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "dokodemo: no valid network specified (need tcp and/or udp)",
        ));
    }
    // 合并所有 listener handle；token cancel 时 combined 被取消（本 future drop
    // → scope drop abort 子任务，listener socket 随任务体 drop 释放）。
    Ok(Some(spawn_inbound_serve(&plugin_ctx, ib.tag.clone(), shutdown_token, async move {
        let _scope = fx;
        for h in handles {
            // panic 不得静默（bd 16uis S7）：同 `spawn_inbound_serve` 外层壳的
            // `TaskError::Panicked` 留痕语义——旧实现 `let _` 把 JoinError 丢掉，
            // 任务 panic 后监听静默消失且无任何日志。
            if let Err(e) = h.join().await {
                tracing::error!(error = ?e, "dokodemo inbound task ended abnormally");
            }
        }
        Ok(())
    })?))
}

pub(crate) async fn build_shadowsocks_inbound(
    ib: &BuiltInbound,
    ohm: Arc<SimpleOhm>,
    policy: Option<Arc<dyn xray_features::policy::PolicyManager>>,
    shutdown_token: CancellationToken,
    addr: &str,
    api: Option<&InboundRuntime>,
    plugin_ctx: std::sync::Arc<xray_frame::PluginContext>,
) -> std::io::Result<Option<JoinHandle<()>>> {
    let settings =
        xray_transport::dialer::StreamSettings::from_json(ib.stream_settings_json.as_ref());
    // transport 分支（grpc/kcp/ws hub 承载）：Legacy 与 SS2022（单用户/
    // 多用户/中继）统一接线，对齐 Go proxyman 语义（streamSettings 包好
    // transport 后调用 Process，见 shadowsocks_2022/inbound.go）。
    if is_transport_listener_protocol(&settings.protocol) {
        let bind_addr: std::net::SocketAddr = addr.parse().map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("parse addr: {e}"))
        })?;
        let on_conn = ss_transport_on_conn(ib, &ohm, &policy, api, &settings, addr, &plugin_ctx)?;
        return spawn_transport_listener_inbound(
            &plugin_ctx,
            &ib.tag,
            bind_addr,
            settings,
            shutdown_token,
            on_conn,
            api,
        )
        .await;
    }
    let inbound_sockopts = settings.socket_options();
    let listener = InboundTcpListener::bind(addr, inbound_sockopts.clone())
        .await?
        // finalmask.tcp（Go tcp/hub.go:50-54 ListenTCP 语义；wire 最外层，ss 握手之前）
        .with_tcpmask_manager(inbound_tcpmask(&settings)?);
    let inbound = parse_ss_inbound_config(&ib.entry.data)?;
    register_ss_user_manager(api, &ib.tag, &inbound);
    // finalmask.udp（bd 05js，Go udp/hub.go:61-62）：同端口 UDP relay 装配。
    // bd zhjhv：bind + mask 包装在**装配期**完成——地址取 TCP listener 的实际
    // 绑定地址（= 配置 `listen`，Go worker.go:413 `udp.ListenUDP(ctx, w.address,
    // w.port)`），失败即 `?` 拒启（Go udpWorker.Start() 返回 err）。
    // Go 缺省网络面：legacy `Server.Network()` 兜底 `[TCP]`；SS-2022 单/多/中继
    // （`NewServer`/`NewMultiServer`/`NewRelayServer`）兜底 `[TCP, UDP]`（GH #525）。
    let ss2022_face = matches!(
        inbound,
        SsInboundMode::Ss2022(_) | SsInboundMode::Ss2022Multi(_) | SsInboundMode::Ss2022Relay(_)
    );
    let inbound_udp = if ss_udp_listen_allowed(&ib.entry.data, ss2022_face)? {
        Some(bind_ss_udp(&listener, inbound_udpmask(&settings)?).await?)
    } else {
        // `network` 显式排除 udp（Go server.go:81-87 `Server.Network()`）→ 不 bind UDP。
        tracing::info!(tag = %ib.tag, "shadowsocks inbound: network excludes udp, UDP relay disabled");
        None
    };
    tracing::info!(tag = %ib.tag, addr = %addr, "shadowsocks inbound listening");
    Ok(Some(spawn_inbound_serve(&plugin_ctx, ib.tag.clone(), shutdown_token, {
        let plugin_ctx = Arc::clone(&plugin_ctx);
        async move {
            serve_ss(
                listener,
                ohm,
                inbound,
                handshake_timeout_for(&policy, 0),
                inbound_udp,
                plugin_ctx,
            )
            .await
        }
    })?))
}

// hysteria inbound：HysteriaInboundHandler impl InboundListener（rxw：接 dispatcher）
pub(crate) async fn build_hysteria_inbound(
    ib: &BuiltInbound,
    ohm: Arc<SimpleOhm>,
    shutdown_token: CancellationToken,
    addr: &str,
    api: Option<&InboundRuntime>,
    plugin_ctx: std::sync::Arc<xray_frame::PluginContext>,
) -> std::io::Result<Option<JoinHandle<()>>> {
    let bind_addr: std::net::SocketAddr = addr.parse().map_err(|e| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, format!("parse addr: {e}"))
    })?;
    // bd a3tos：finalmask 必须取 `streamSettings.finalmask` 子对象——此前误传整个
    // streamSettings，`parse_udp_obfs`/`parse_quic_params` 读的顶层 `udp`/
    // `quicParams` 键永不命中 → 配了 obfs 的 hysteria2 入站照样裸 QUIC 收包，
    // 非法混淆配置也不报错。取法与出站侧（`arm_builders/outbound.rs` 的
    // `StreamSettings.finalmask_json`）同源。
    let stream =
        xray_transport::dialer::StreamSettings::from_json(ib.stream_settings_json.as_ref());
    let (config, factory, users) =
        parse_hysteria_inbound_config(&ib.entry.data, bind_addr, stream.finalmask_json.as_ref())?;
    let dispatch = ohm.get_default_handler().ok_or_else(|| {
        std::io::Error::other("hysteria inbound requires a default outbound handler")
    })?;
    // bd ctiwx：users[] 多用户形态——`MultiUserValidator` 与 hub serve loop 共享
    // 同一 Arc 并登记进 gRPC 用户管理面（Go server.go:62-75 UserManager）；单
    // auth 形态不登记（NotUserManager 拒绝，见 register_hysteria_user_manager）。
    let multi = if users.is_empty() {
        None
    } else {
        let validator = xray_proxy_hysteria::MultiUserValidator::from_users(&users)
            .map_err(|e| std::io::Error::other(format!("hysteria inbound users: {e}")))?;
        Some(Arc::new(validator))
    };
    if let Some(validator) = &multi {
        register_hysteria_user_manager(api, &ib.tag, validator);
    }
    let handler =
        xray_proxy_hysteria::HysteriaInboundHandler::new(&ib.tag, config, bind_addr, factory)
            .map_err(|e| std::io::Error::other(format!("hysteria inbound: {e}")))?
            .with_multi_validator(multi.clone())
            .with_dispatcher(Some(Arc::new(HysteriaTcpDispatch(Arc::clone(&dispatch)))))
            .with_udp_dispatcher(Some(dispatch));
    tracing::info!(tag = %ib.tag, addr = %addr, users = multi.as_ref().map_or(0, |v| v.count()), "hysteria inbound listening");
    handler.start().await.map_err(|e| std::io::Error::other(format!("{e}")))?;
    // **保活持有 handler**（anytls/naive 同款，bd cv1af）：hysteria 的 QUIC accept 泵
    // 住在 quic listener 自有 scope（owner = handler 的 slot → quic_listener → scope）。
    // handler 提前 drop ⇒ scope owner 归零 ⇒ JoinSet drop abort 掉 accept 泵 ⇒
    // quinn endpoint 释放 ⇒ **UDP 端口随之关闭**（日志仍打 listener started，实测
    // bind 探测显示端口从未被占）。
    // 与 tuic 的区别：tuic 的 accept 泵在组件级 fx scope（handler drop 不影响泵），
    // hysteria 的泵在 listener 级 ⇒ 必须由 handler 保活。
    Ok(Some(spawn_inbound_serve(&plugin_ctx, ib.tag.clone(), shutdown_token, async move {
        let _keep = handler;
        std::future::pending::<()>().await;
        Ok(())
    })?))
}

// anytls inbound：AnytlsInboundHandler impl InboundListener
pub(crate) async fn build_anytls_inbound(
    ib: &BuiltInbound,
    ohm: Arc<SimpleOhm>,
    shutdown_token: CancellationToken,
    addr: &str,
    plugin_ctx: std::sync::Arc<xray_frame::PluginContext>,
) -> std::io::Result<Option<JoinHandle<()>>> {
    let bind_addr: std::net::SocketAddr = addr.parse().map_err(|e| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, format!("parse addr: {e}"))
    })?;
    let (tls_acceptor, password) =
        parse_anytls_tls_acceptor(&ib.entry.data, ib.stream_settings_json.as_ref())?;
    // bd b5e77：缺 dispatcher 时 anytls 服务端退回 mock 直连分支——TCP 绕过
    // router（不烘焙 DNS/fake-IP/路由规则），UoT 直接拒会话。故与 hysteria/tuic
    // 同款 fail-visible：无默认出站 = 启动期硬错，禁静默退回直连。
    let dispatch = ohm.get_default_handler().ok_or_else(|| {
        std::io::Error::other("anytls inbound requires a default outbound handler")
    })?;
    // 适配器把 fire-and-forget 的 dispatch 转成「Link 双侧完成」阻塞语义（GH #602），
    // 实现与单测在 xray-proxy-anytls::dispatch_adapter。
    let handler = xray_proxy_anytls::AnytlsInboundHandler::new(&ib.tag, bind_addr, tls_acceptor)
        .with_password(password)
        .with_dispatch(Arc::new(xray_proxy_anytls::DispatchUntilLinkClosed::new(dispatch)));
    handler.start().await.map_err(|e| std::io::Error::other(format!("{e}")))?;
    // start() 是 spawn-后-返回的短方法：slot.server 持 MockServer stop_tx，
    // handler drop → serve_loop 的 sender-dropped 分支退出 → listener 关闭。
    // 留 pending 保活（同 blackhole/freedom arm），shutdown 时随 task drop 停服。
    Ok(Some(spawn_inbound_serve(&plugin_ctx, ib.tag.clone(), shutdown_token, async move {
        let _keep = handler;
        std::future::pending::<()>().await;
        Ok(())
    })?))
}

// tuic inbound：QUIC listener + auth + Connect → dispatcher/router 分发
pub(crate) async fn build_tuic_inbound(
    ib: &BuiltInbound,
    ohm: Arc<SimpleOhm>,
    shutdown_token: CancellationToken,
    addr: &str,
    plugin_ctx: std::sync::Arc<xray_frame::PluginContext>,
) -> std::io::Result<Option<JoinHandle<()>>> {
    let dispatch = ohm
        .get_default_handler()
        .ok_or_else(|| std::io::Error::other("tuic inbound requires a default outbound handler"))?;
    let handler = Arc::new(
        parse_tuic_inbound_config(&ib.entry.data, addr, ib.stream_settings_json.as_ref())?
            .with_dispatch(dispatch),
    );
    Ok(Some(spawn_tuic_serve(&plugin_ctx, ib.tag.clone(), shutdown_token, handler)?))
}

/// tuic 入站 serve 装配——生产路径与契约测试共用的唯一形态。
///
/// tuic 的 `start()` 只把 accept 循环投进 handler 自持 scope 便返回（不是 serve
/// loop），故这里交出的 serve future 必须是「等主任务结局」：**停机令牌先到 ⇒ Ok**；
/// **主任务自行结束 ⇒ Err（reason 即真实原因）**，由 `spawn_inbound_serve` 落死亡
/// 台账（bd kl09u：改前把 `start()` 当 serve future，每次启动都记一条假死亡）。
///
/// 令牌同时交给主任务自听：监视壳在 select 里先判令牌、把本 future drop 掉时，
/// 主任务仍会自己退出（不押在 future drop 上）。
pub(crate) fn spawn_tuic_serve(
    plugin_ctx: &Arc<xray_frame::PluginContext>,
    tag: String,
    shutdown_token: CancellationToken,
    handler: Arc<xray_proxy_tuic::TuicInboundHandler>,
) -> std::io::Result<JoinHandle<()>> {
    let main_shutdown = {
        let token = shutdown_token.clone();
        async move { token.cancelled().await }
    };
    spawn_inbound_serve(plugin_ctx, tag, shutdown_token, async move {
        handler.serve_until_exit(main_shutdown).await
    })
}

// naive inbound：TLS + h2 CONNECT（naiveproxy 服务端语义，bd 88vp）
pub(crate) async fn build_naive_inbound(
    ib: &BuiltInbound,
    ohm: Arc<SimpleOhm>,
    shutdown_token: CancellationToken,
    addr: &str,
    plugin_ctx: std::sync::Arc<xray_frame::PluginContext>,
) -> std::io::Result<Option<JoinHandle<()>>> {
    let bind_addr: std::net::SocketAddr = addr.parse().map_err(|e| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, format!("parse addr: {e}"))
    })?;
    let (auth, tls_config) =
        parse_naive_inbound_settings(&ib.entry.data, ib.stream_settings_json.as_ref())?;
    let dispatch = ohm.get_default_handler().ok_or_else(|| {
        std::io::Error::other("naive inbound requires a default outbound handler")
    })?;
    let handler =
        xray_transport_naive::NaiveInboundHandler::new(&ib.tag, bind_addr, tls_config, auth)
            .with_dispatch(dispatch);
    handler.start().await.map_err(|e| std::io::Error::other(format!("{e}")))?;
    // 保活持有（anytls 同款）：`NaiveInboundHandler` 的 Drop impl 显式
    // `accept_task.abort()` 关端口（注意：tokio 里 JoinHandle 丢弃只是 detach，不会中止任务），
    // shutdown 随本 task 被 token cancel 时 abort 生效。
    Ok(Some(spawn_inbound_serve(&plugin_ctx, ib.tag.clone(), shutdown_token, async move {
        let _keep = handler;
        std::future::pending::<()>().await;
        Ok(())
    })?))
}

// masque inbound：CONNECT-IP 服务端（transport+proxy 一体，wireguard 同族）——
// users/address 从 proxy settings 解析，hub（TLS+h2+gate）由 xray-proxy-masque
// 一体装配；B4.5 装配负向（缺 address / 空 users / 非 TLS）在 parse/serve 内
// fail-visible。
pub(crate) async fn build_masque_inbound(
    ib: &BuiltInbound,
    ohm: Arc<SimpleOhm>,
    shutdown_token: CancellationToken,
    addr: &str,
    api: Option<&InboundRuntime>,
    plugin_ctx: std::sync::Arc<xray_frame::PluginContext>,
) -> std::io::Result<Option<JoinHandle<()>>> {
    let raw: serde_json::Value = serde_json::from_slice(&ib.entry.data)
        .map_err(|e| std::io::Error::other(format!("masque inbound settings: {e}")))?;
    let server_settings =
        xray_proxy_masque::server::parse_server_settings(&raw).map_err(std::io::Error::other)?;
    let settings =
        xray_transport::dialer::StreamSettings::from_json(ib.stream_settings_json.as_ref());
    // 装配门「network 必须 masque」（Go proxy/masque/server.go:127-129 构造器类型
    // 断言同文案：非 masque settings → "not masque transport"）。
    if settings.protocol != "masque" {
        return Err(std::io::Error::other("not masque transport"));
    }
    // 装配门 MASQUE-TLS-REQUIRED（extra 条款；hub 内部同判——装配期先行报语义清晰）。
    if settings.security != "tls" {
        return Err(std::io::Error::other("masque inbound requires \"security\": \"tls\""));
    }
    let bind_addr: std::net::SocketAddr = addr.parse().map_err(|e| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("parse addr: {e}"))
    })?;
    let dispatch = ohm.get_default_handler().ok_or_else(|| {
        std::io::Error::other("masque inbound requires a default outbound handler")
    })?;
    let sockopt = settings.socket_options();
    let scope = xray_frame::scope::ComponentScope::new(format!("masque-inbound-{}", ib.tag));
    // GH #730：users 闸登记进所属 Instance 的认证登记表（transport 形态 listener
    // 注入同一张表）；`server.close()` 按世代撤销本条登记。api=None（测试装配）
    // 不登记，不留进程级陈旧闸。
    let masque_auth = api.map(|a| Arc::clone(a.masque_auth()));
    let (listener, server) = xray_proxy_masque::server::serve(
        bind_addr,
        ib.tag.clone(),
        server_settings,
        dispatch,
        scope,
        settings,
        sockopt,
        masque_auth,
    )
    .await?;
    tracing::info!(tag = %ib.tag, addr = %addr, "masque inbound listening (h2/h3 by ALPN)");

    // 停机面：token cancel → 关 listener（accept 闸）+ 关 server scope（隧道泵）。
    Ok(Some(spawn_inbound_serve(
        &plugin_ctx,
        ib.tag.clone(),
        shutdown_token.clone(),
        async move {
            shutdown_token.cancelled().await;
            let _ = listener.close();
            server.close();
            Ok(())
        },
    )?))
}

// wireguard inbound：WireguardInboundHandler impl InboundListener
pub(crate) async fn build_wireguard_inbound(
    ib: &BuiltInbound,
    ohm: Arc<SimpleOhm>,
    shutdown_token: CancellationToken,
    addr: &str,
    api: Option<&InboundRuntime>,
    plugin_ctx: std::sync::Arc<xray_frame::PluginContext>,
) -> std::io::Result<Option<JoinHandle<()>>> {
    // `addr` 未消费（wireguard 自管 UDP 端口，Go 同：listen_port 由 settings 给）；
    // 参数保留与其它 builder 同形。
    let _ = addr;
    let (config, listen_port) = parse_wireguard_inbound_config(&ib.entry.data)?;
    let dispatch = ohm.get_default_handler().ok_or_else(|| {
        std::io::Error::other("wireguard inbound requires a default outbound handler")
    })?;
    let handler =
        xray_proxy_wireguard::WireguardInboundHandler::new(&ib.tag, &config, listen_port, dispatch)
            .await
            .map_err(|e| std::io::Error::other(format!("wireguard inbound: {e}")))?;
    // bd hl8q6：用户热更接线（注册表与 accept loop 共享同一 Arc）。
    let handler = Arc::new(handler);
    register_wg_user_manager(api, &ib.tag, &handler);
    Ok(Some(spawn_wireguard_serve(&plugin_ctx, ib.tag.clone(), shutdown_token, handler)?))
}

/// wireguard 入站 serve 装配——生产路径与契约测试共用的唯一形态。
///
/// WG 的 `start()` 只把主任务投进 handler 自持 scope 便返回（不是 serve loop），
/// 故这里交出的 serve future 必须是「等主任务结局」：**停机令牌先到 ⇒ Ok**；
/// **主任务自行结束 ⇒ Err（reason 即真实原因）**，由 `spawn_inbound_serve` 落死亡
/// 台账（bd i1kgv：改前把 `start()` 当 serve future，每次启动都记一条假死亡）。
///
/// 令牌同时交给主任务自听：监视壳在 select 里先判令牌、把本 future drop 掉时，
/// 主任务仍会自己退出（不押在 future drop 上）。
pub(crate) fn spawn_wireguard_serve(
    plugin_ctx: &Arc<xray_frame::PluginContext>,
    tag: String,
    shutdown_token: CancellationToken,
    handler: Arc<xray_proxy_wireguard::WireguardInboundHandler>,
) -> std::io::Result<JoinHandle<()>> {
    let main_shutdown = {
        let token = shutdown_token.clone();
        async move { token.cancelled().await }
    };
    spawn_inbound_serve(plugin_ctx, tag, shutdown_token, async move {
        handler.serve_until_exit(main_shutdown).await
    })
}

// dns inbound：UDP+TCP listener → handle_packet/handle_conn
pub(crate) async fn build_dns_inbound(
    ib: &BuiltInbound,
    policy: Option<Arc<dyn xray_features::policy::PolicyManager>>,
    shutdown_token: CancellationToken,
    addr: &str,
    settings: &xray_transport::dialer::StreamSettings,
    plugin_ctx: std::sync::Arc<xray_frame::PluginContext>,
) -> std::io::Result<Option<JoinHandle<()>>> {
    let inbound_sockopts = settings.socket_options();
    // G14（Go dns.go:85）：空闲超时取 policy ConnectionIdle；inbound
    // settings JSON 无 userLevel 概念，固定 level 0。无 manager 时
    // dns_idle_timeout_for 内显式回退 SessionDefault 并 warn 一次。
    let dns_idle = dns_idle_timeout_for(policy.as_deref(), 0);
    let (handler, outbound) = parse_dns_inbound_config(&ib.entry.data, &ib.tag, dns_idle)?;
    let inbound = Arc::new(DnsInbound::new(&ib.tag, handler, outbound));
    let udp = xray_transport::udp::bind_udp_no_connreset(addr).await?;
    let tcp = InboundTcpListener::bind(addr, inbound_sockopts.clone())
        .await?
        .with_tcpmask_manager(inbound_tcpmask(settings)?);
    tracing::info!(tag = %ib.tag, addr = %addr, "dns inbound listening (UDP+TCP)");
    Ok(Some(spawn_inbound_serve(&plugin_ctx, ib.tag.clone(), shutdown_token, {
        let plugin_ctx = Arc::clone(&plugin_ctx);
        async move { serve_dns(udp, tcp, inbound, plugin_ctx).await }
    })?))
}

// loopback 入站臂：**无监听、无 handler**（loopback 是出站件）。
//
// Go 侧 loopback 只实现 `proxy.Outbound`（`proxy/loopback/loopback.go`
// `Process(ctx, link, dialer)`），把它写进 `inbounds[]` 时 `core.AddInboundHandler`
// 的类型断言失败（`core/xray.go:107-109` "not an InboundHandler" → 启动失败）。
// Rust 保留该入站臂只为「配置里写了 loopback 入站」不至于炸掉整配置：本臂
// 只校验 settings 可解析（`inboundTag` 在场，含 sniffing 段一并校验），
// 不 bind、不注册 handler —— 即**本臂没有任何运行期效果**。
//
// 真正的 loopback 能力在出站臂（[`super::outbound::build_loopback_outbound`]，
// 与 Go 同侧）：那里由 `crate::outbound::parse_loopback_config` 解析
// `inboundTag` + `sniffing` 并经 `with_sniffing_request` 注入
// （k873k G-6：重分发嗅探已在出站臂接线；本臂此前 `LoopbackHandler::new(...)`
// 构造完即 drop，是死构造）。
pub(crate) async fn build_loopback_inbound(
    ib: &BuiltInbound,
) -> std::io::Result<Option<JoinHandle<()>>> {
    // 复用出站臂的解析（tag + sniffing 同一份），settings 写坏在装配期 fail-visible。
    crate::outbound::parse_loopback_config(&ib.entry.data)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    tracing::info!(tag = %ib.tag, "loopback inbound accepted (outbound-only; no listener)");
    Ok(None)
}

// blackhole inbound：accept 连接后静默关闭/写 403 后关闭
pub(crate) async fn build_blackhole_inbound(
    ib: &BuiltInbound,
    shutdown_token: CancellationToken,
    addr: &str,
    plugin_ctx: Arc<xray_frame::PluginContext>,
) -> std::io::Result<Option<JoinHandle<()>>> {
    let response = parse_blackhole_inbound_response(&ib.entry.data)?;
    let handler =
        Arc::new(BlackholeInboundHandler::new(Arc::clone(&plugin_ctx), &ib.tag, response, addr));
    handler.start().await.map_err(|e| std::io::Error::other(format!("blackhole inbound: {e}")))?;
    // 停机面（§3.5.6 ①类，bd efnk4）：accept 环与每连接响应任务记在 handler 自有
    // 账本里，stop 面 = handler.close()（关闸 + abort 在途 + 等净；listener 释放后
    // 端口才归零）。本任务先观察入站 token，再自己跑完 close，**最后**才把壳看的
    // `watch` 令牌取消——否则壳的 select! 与 token 竞争会在 close 前 drop 本任务
    // （实测 321µs 结束），close 永不执行、停机只剩 drop-abort 兜底。
    let watch = CancellationToken::new();
    Ok(Some(spawn_inbound_serve(&plugin_ctx, ib.tag.clone(), watch.clone(), async move {
        shutdown_token.cancelled().await;
        handler.close().await.map_err(std::io::Error::other)?;
        watch.cancel();
        Ok(())
    })?))
}

// freedom inbound：accept 连接后 dial 预定义目标并双向转发
pub(crate) async fn build_freedom_inbound(
    ib: &BuiltInbound,
    ohm: Arc<SimpleOhm>,
    shutdown_token: CancellationToken,
    addr: &str,
    plugin_ctx: std::sync::Arc<xray_frame::PluginContext>,
) -> std::io::Result<Option<JoinHandle<()>>> {
    let dest = parse_freedom_inbound_dest(&ib.entry.data)?;
    let handler = FreedomInboundHandler::new(&ib.tag, addr, dest, Arc::clone(&ohm));
    handler.start().await.map_err(|e| std::io::Error::other(format!("freedom inbound: {e}")))?;
    // accept 循环在 start() 内部 spawn，此 task 保持 handler 存活并监听 shutdown。
    Ok(Some(spawn_inbound_serve(&plugin_ctx, ib.tag.clone(), shutdown_token, async move {
        std::future::pending::<()>().await;
        Ok(())
    })?))
}

// （bd 9tots 的「arm scope 闸关拒发观测」文件级 meter 已删，R3：拒发分流
// （预期停机 DEBUG / 容量限频 WARN / NoRuntime ERROR）与计数统一收口在
// xray-frame `ArmScope::spawn` 的共享分流件——本文件 4 站不再各自记账，
// 容量拒绝不再被折成「scope closed / lifecycle anomaly」的错误诊断。）

// ============ transport 分支 ConnHandler 共享构造（bd lfrg） ============
//
// TCP（`spawn_transport_listener_inbound`）与 unix（`spawn_unix_transport_inbound`）
// 两条监听路径共用同一份 per-协议 on_conn 构造——unix 路径禁另写一份。
// `fallback_addr` 作 peer/local 解析兜底：TCP = bind 地址，unix = 0.0.0.0:0
// （对齐 Go UnixConnWrapper.RemoteAddr）。

/// vless transport 分支 ConnHandler（ws/grpc/kcp/httpupgrade/splithttp）。
// 8 参 = TCP/unix 双路径直译签名，打包聚合体属内部 API 变更（同 trojan_transport_on_conn 先例）。
#[allow(clippy::too_many_arguments)]
pub(crate) fn vless_transport_on_conn(
    ib: &BuiltInbound,
    ohm: &Arc<SimpleOhm>,
    settings: &xray_transport::dialer::StreamSettings,
    validator: Arc<dyn VlessValidator>,
    mut options: VlessInboundOptions,
    fallback_addr: std::net::SocketAddr,
    ident: &str,
    plugin_ctx: &Arc<xray_frame::PluginContext>,
) -> std::io::Result<xray_transport::listener_registry::ConnHandler> {
    // splithttp 入站 AllowedNetwork（Go proxyman inbound.go:177-179）
    if settings.protocol == "splithttp" {
        options.allowed_network = Some(Network::UDP);
    }
    let handler = ohm
        .get_default_handler()
        .ok_or_else(|| std::io::Error::other("no default outbound handler registered"))?;
    let fallbacks = build_vless_fallbacks(&ib.entry.data)?;
    tracing::info!(tag = %ib.tag, addr = %ident, network = %settings.protocol, security = %settings.security, users = validator.get_uuid_count(), "vless transport inbound listening");
    let plugin_ctx = Arc::clone(plugin_ctx);
    Ok(Arc::new(move |conn| {
        let handler = Arc::clone(&handler);
        let validator = Arc::clone(&validator);
        let fallbacks = fallbacks.clone();
        // bd lqvkk：transport hub 已终结 TLS / 上传流并报告读批窗口（httpupgrade/
        // splithttp 64KiB；ws/grpc 报 0 不变）——传进本连接 options 供下游建读器。
        let mut options = options.clone();
        options.tls_readbuf_size = conn.tls_readbuf_size();
        let (peer, local) = transport_conn_addrs(conn.as_ref(), fallback_addr);
        // 每连接任务归 conn 域（ConnScope::child_of(arm)，bd 34nb2）：不占 arm
        // 并发许可，停机随父 scope 级联取消；拒发 typed 由 ConnScope 分流件留痕，
        // 句柄即弃 = 拒发即丢本连接（conn 随闭包 drop ⇒ 对端读 EOF）。
        // spawn 面与任务体各持一份（闭包是 Fn，不可把捕获值移出）。
        let task_ctx = Arc::clone(&plugin_ctx);
        let _ = plugin_ctx.spawn_conn(async move {
            // TLS 已在 transport hub 内终结，name/alpn 不可得
            if let Err(e) = xray_proxy_vless::handle_connection_with_fallback(
                conn,
                &handler,
                &validator,
                fallbacks,
                peer,
                local,
                String::new(),
                String::new(),
                Some(options),
                None,
                &task_ctx,
            )
            .await
            {
                // Go vless inbound.go:522：拒绝 AtInfo + RemoteAddr。
                tracing::info!(peer = %peer, error = %e, "vless transport connection ended with error");
            }
        });
    }))
}

/// trojan transport 分支 ConnHandler。
#[allow(clippy::too_many_arguments)] // 9 参 = TCP/unix 双路径直译签名，打包聚合体属内部 API 变更
pub(crate) fn trojan_transport_on_conn(
    ib: &BuiltInbound,
    ohm: &Arc<SimpleOhm>,
    policy: &Option<Arc<dyn xray_features::policy::PolicyManager>>,
    settings: &xray_transport::dialer::StreamSettings,
    // bd hl8q6：validator 由装配层构造并共享（用户热更句柄）。
    validator: Arc<xray_proxy_trojan::Validator>,
    fallbacks: Option<Arc<xray_proxy_trojan::fallback::FallbackPolicy>>,
    fallback_addr: std::net::SocketAddr,
    ident: &str,
    plugin_ctx: &Arc<xray_frame::PluginContext>,
) -> std::io::Result<xray_transport::listener_registry::ConnHandler> {
    let handler = ohm
        .get_default_handler()
        .ok_or_else(|| std::io::Error::other("no default outbound handler registered"))?;
    tracing::info!(tag = %ib.tag, addr = %ident, network = %settings.protocol, security = %settings.security, users = validator.get_key_count(), "trojan transport inbound listening");
    let hs_timeout = handshake_timeout_for(policy, 0);
    // GH #582：policy manager 随连接闭包 move（UDP relay 按认证用户 level 取
    // ConnectionIdle）。
    let udp_policy = policy.clone();
    let plugin_ctx = Arc::clone(plugin_ctx);
    Ok(Arc::new(move |conn| {
        let validator = Arc::clone(&validator);
        let handler = Arc::clone(&handler);
        let fb_policy = fallbacks.clone();
        let policy = udp_policy.clone();
        // bd lqvkk 同族传号（bd o2uko）：transport hub 已终结 TLS/上传流并报告读
        // 批窗口（httpupgrade/splithttp 64KiB；ws/grpc/纯 TCP 报 0 = 池化 8KiB
        // 不变）——对齐 vless_transport_on_conn 传号语义。
        let readbuf = conn.tls_readbuf_size();
        let (peer, local) = transport_conn_addrs(conn.as_ref(), fallback_addr);
        // 每连接任务归 conn 域（ConnScope::child_of(arm)，bd 34nb2）：不占 arm
        // 并发许可，停机随父 scope 级联取消；拒发 typed 由 ConnScope 分流件留痕。
        let _ = plugin_ctx.spawn_conn(async move {
            xray_proxy_trojan::serve_trojan_conn(
                conn,
                validator,
                handler,
                fb_policy,
                peer,
                local,
                String::new(),
                String::new(),
                hs_timeout,
                policy,
                readbuf,
            )
            .await;
        });
    }))
}

/// vmess transport 分支 ConnHandler。
// 8 参 = TCP/unix 双路径直译签名，打包聚合体属内部 API 变更（同 trojan_transport_on_conn 先例）。
#[allow(clippy::too_many_arguments)]
pub(crate) fn vmess_transport_on_conn(
    ib: &BuiltInbound,
    ohm: &Arc<SimpleOhm>,
    policy: &Option<Arc<dyn xray_features::policy::PolicyManager>>,
    settings: &xray_transport::dialer::StreamSettings,
    validator: Arc<xray_proxy_vmess::TimedUserValidator>,
    fallback_addr: std::net::SocketAddr,
    ident: &str,
    plugin_ctx: &Arc<xray_frame::PluginContext>,
) -> std::io::Result<xray_transport::listener_registry::ConnHandler> {
    let handler = ohm
        .get_default_handler()
        .ok_or_else(|| std::io::Error::other("no default outbound handler registered"))?;
    let history = Arc::new(xray_proxy_vmess::SessionHistory::new());
    // 长驻清理循环归 component 域（bd 34nb2）；scope 随 on_conn 闭包存活。
    let cleanup_scope =
        Arc::new(xray_frame::scope::ComponentScope::new(format!("vmess-transport-{}", ib.tag)));
    history.start_cleanup(&cleanup_scope);
    tracing::info!(tag = %ib.tag, addr = %ident, network = %settings.protocol, security = %settings.security, "vmess transport inbound listening");
    let hs_timeout = handshake_timeout_for(policy, 0);
    let plugin_ctx = Arc::clone(plugin_ctx);
    Ok(Arc::new(move |conn| {
        let _cleanup_keep = &cleanup_scope;
        let handler = Arc::clone(&handler);
        let validator = Arc::clone(&validator);
        let history = Arc::clone(&history);
        let (peer, _local) = transport_conn_addrs(conn.as_ref(), fallback_addr);
        // GH #546 / Go inbound.go:233-237：drain 准入由**具体连接类型**决定，不看
        // TLS 配置。`is_raw_tcp()` 只对未包装的裸 TCP 为 true；ws/grpc/xhttp 等
        // transport 包装层、TLS、header-auth、finalmask 均不转发该信号。
        let is_drain = conn.is_raw_tcp();
        // 每连接任务归 conn 域（ConnScope::child_of(arm)，bd 34nb2）。
        let _ = plugin_ctx.spawn_conn(async move {
            if let Err(e) = xray_proxy_vmess::handle_vmess_connection(
                conn, &handler, &validator, &history, is_drain, hs_timeout,
            )
            .await
            {
                // Go vmess inbound.go:250：拒绝 AtInfo + RemoteAddr。
                tracing::info!(peer = %peer, error = %e, "vmess transport connection ended with error");
            }
        });
    }))
}

/// shadowsocks transport 分支 ConnHandler（Legacy 与 SS2022 统一；含 gRPC
/// 用户管理面登记，对齐 Go proxyman 语义）。
pub(crate) fn ss_transport_on_conn(
    ib: &BuiltInbound,
    ohm: &Arc<SimpleOhm>,
    policy: &Option<Arc<dyn xray_features::policy::PolicyManager>>,
    api: Option<&crate::inbound::InboundRuntime>,
    settings: &xray_transport::dialer::StreamSettings,
    ident: &str,
    plugin_ctx: &Arc<xray_frame::PluginContext>,
) -> std::io::Result<xray_transport::listener_registry::ConnHandler> {
    let mode = parse_ss_inbound_config(&ib.entry.data)?;
    register_ss_user_manager(api, &ib.tag, &mode);
    let handler = ohm
        .get_default_handler()
        .ok_or_else(|| std::io::Error::other("no default outbound handler registered"))?;
    tracing::info!(tag = %ib.tag, addr = %ident, network = %settings.protocol, security = %settings.security, "ss transport inbound listening");
    let hs_timeout = handshake_timeout_for(policy, 0);
    let plugin_ctx = Arc::clone(plugin_ctx);
    Ok(Arc::new(move |conn| {
        let mode = mode.clone();
        let handler = Arc::clone(&handler);
        // 每连接任务归 conn 域（ConnScope::child_of(arm)，bd 34nb2）：不占 arm
        // 并发许可，停机随父 scope 级联取消；拒发 typed 由 ConnScope 分流件留痕。
        let _ = plugin_ctx.spawn_conn(async move {
            ss_mode_conn_pipeline(mode, handler, conn, hs_timeout).await;
        });
    }))
}

// ============ T4.2 W2：UDS 形态构造器（同一张表的 uds_stream / uds_transport 槽） ============
//
// 表条目把「协议 → 可构造监听形态」收成单源；本节 9 个构造器就是删除前
// `spawn_unix_inbound` / `spawn_unix_transport_inbound` 内联 match 的逐臂搬迁
// （臂内逻辑、日志文案、错误变体与拆分前逐字一致）。UDS listener / 默认 handler
// 由入口绑定后经 ctx 传入，且 ctx 类型不含平台专属类型（listener 走
// `dyn SystemListener`、连接走 `Box<dyn Connection>`），故本节与非 unix 平台同源
// 编译——非 unix 平台永不调用（`spawn_unix_inbound` 有 Unsupported 拒绝臂）。

/// UDS 无 SocketAddr；对齐 Go `UnixConnWrapper.RemoteAddr` 的 `0.0.0.0:0`
/// （TCP 侧同位置传 bind 地址）。
fn uds_fallback_addr() -> std::net::SocketAddr {
    std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
}

/// socks over UDS：与 TCP 走同一份 mixed 复合栈（bd q2crg：socks 端口的 HTTP
/// fallback 与传输层无关，Go `proxy/socks/server.go:38-43` 无条件挂 httpServer）。
pub(crate) fn unix_socks_serve(ctx: UnixInboundCtx<'_>) -> std::io::Result<UnixServe> {
    let UnixInboundCtx { ib, policy, listen, listener, handler, plugin_ctx, xudp_manager, .. } =
        ctx;
    let (config, http_cfg) = parse_socks_http_configs(&ib.entry.data)?;
    let config = Arc::new(config);
    let http_cfg = Arc::new(http_cfg);
    let handshake_timeout = Some(handshake_timeout_for(policy, config.user_level));
    let udp_idle = policy
        .as_ref()
        .map(|pm| pm.policy_for_level(config.user_level).timeout.connection_idle)
        .unwrap_or(xray_features::policy::TimeoutPolicy::default().connection_idle);
    tracing::info!(
        tag = %ib.tag,
        path = %listen,
        "socks5 (uds) inbound listening (http proxy fallback on non-SOCKS first byte)"
    );
    Ok(Box::pin(serve_unix_listener(listener, {
        let handler = Arc::clone(&handler);
        Arc::new(move |conn| {
            let handler = Arc::clone(&handler);
            let config = Arc::clone(&config);
            let http_cfg = Arc::clone(&http_cfg);
            // scope 生命周期锚：连接任务存活期间 arm scope 不 drop
            let task_ctx = Arc::clone(&plugin_ctx);
            let conn_xudp = xudp_manager.clone();
            plugin_ctx
                .spawn_conn(async move {
                    let peer = conn.remote_addr().ok().flatten().unwrap_or(uds_fallback_addr());
                    serve_mixed_conn_with_xudp(
                        PeekAhead::new(conn),
                        peer,
                        config,
                        http_cfg,
                        handshake_timeout,
                        udp_idle,
                        handler,
                        task_ctx,
                        conn_xudp,
                    )
                    .await;
                })
                .at_shutdown("mixed (uds) conn");
        })
    })))
}

/// vless over UDS（裸流；transport 形态见 [`unix_vless_transport`]）。
pub(crate) fn unix_vless_serve(ctx: UnixInboundCtx<'_>) -> std::io::Result<UnixServe> {
    let UnixInboundCtx { ib, listener, handler, plugin_ctx, .. } = ctx;
    let validator: Arc<dyn VlessValidator> = build_vless_validator(&ib.entry.data)?;
    let decryption = build_vless_decryption(&ib.entry.data, plugin_ctx.clone())?;
    let options = VlessInboundOptions { decryption: decryption.clone(), ..Default::default() };
    let fallbacks = build_vless_fallbacks(&ib.entry.data)?;
    tracing::info!(
        tag = %ib.tag,
        users = validator.get_uuid_count(),
        "vless (uds) inbound listening"
    );
    Ok(Box::pin(serve_unix_listener(listener, {
        let handler = Arc::clone(&handler);
        Arc::new(move |conn| {
            let handler = Arc::clone(&handler);
            let validator = Arc::clone(&validator);
            let fallbacks = fallbacks.clone();
            let options = options.clone();
            // scope 生命周期锚：连接任务存活期间 arm scope 不 drop
            let task_ctx = Arc::clone(&plugin_ctx);
            plugin_ctx
                .spawn_conn(async move {
                    let (peer, local) = transport_conn_addrs(conn.as_ref(), uds_fallback_addr());
                    if let Err(e) = xray_proxy_vless::handle_connection_with_fallback(
                        conn,
                        &handler,
                        &validator,
                        fallbacks,
                        peer,
                        local,
                        String::new(),
                        String::new(),
                        Some(options),
                        None,
                        &task_ctx,
                    )
                    .await
                    {
                        tracing::info!(
                            peer = %peer,
                            error = %e,
                            "vless (uds) connection ended with error"
                        );
                    }
                })
                .at_shutdown("vless (uds) conn");
        })
    })))
}

/// vmess over UDS（裸流；transport 形态见 [`unix_vmess_transport`]）。
pub(crate) fn unix_vmess_serve(ctx: UnixInboundCtx<'_>) -> std::io::Result<UnixServe> {
    let UnixInboundCtx { ib, policy, settings, listener, handler, plugin_ctx, .. } = ctx;
    let validator = build_vmess_validator(&ib.entry.data)?;
    let history = Arc::new(xray_proxy_vmess::SessionHistory::new());
    // 长驻清理循环归 component 域（bd 34nb2）；scope 随 UDS 连接闭包存活。
    let cleanup_scope =
        Arc::new(xray_frame::scope::ComponentScope::new(format!("vmess-uds-{}", ib.tag)));
    history.start_cleanup(&cleanup_scope);
    // security 已 gate 为 none → 与裸 TCP 分支同为 drain 语义。
    let is_drain = !settings.is_tls();
    tracing::info!(tag = %ib.tag, "vmess (uds) inbound listening");
    let hs_timeout = handshake_timeout_for(policy, 0);
    Ok(Box::pin(serve_unix_listener(listener, {
        let handler = Arc::clone(&handler);
        Arc::new(move |conn| {
            let _cleanup_keep = &cleanup_scope;
            let handler = Arc::clone(&handler);
            let validator = Arc::clone(&validator);
            let history = Arc::clone(&history);
            // scope 生命周期锚：连接任务存活期间 arm scope 不 drop
            let task_ctx = Arc::clone(&plugin_ctx);
            plugin_ctx
                .spawn_conn(async move {
                    let _ctx = task_ctx;
                    let (peer, _local) = transport_conn_addrs(conn.as_ref(), uds_fallback_addr());
                    if let Err(e) = xray_proxy_vmess::handle_vmess_connection(
                        conn, &handler, &validator, &history, is_drain, hs_timeout,
                    )
                    .await
                    {
                        tracing::info!(
                            peer = %peer,
                            error = %e,
                            "vmess (uds) connection ended with error"
                        );
                    }
                })
                .at_shutdown("vmess (uds) conn");
        })
    })))
}

/// trojan over UDS（裸流；transport 形态见 [`unix_trojan_transport`]）。
pub(crate) fn unix_trojan_serve(ctx: UnixInboundCtx<'_>) -> std::io::Result<UnixServe> {
    let UnixInboundCtx { ib, policy, listener, handler, plugin_ctx, .. } = ctx;
    let users = build_trojan_users(&ib.entry.data)?;
    let fallbacks = build_trojan_fallbacks(&ib.entry.data)?;
    let validator = Arc::new(xray_proxy_trojan::Validator::new());
    for (_, user) in users {
        if let Err(e) = validator.add(user) {
            tracing::warn!(error = %e, "skip duplicate user during trojan uds inbound init");
        }
    }
    tracing::info!(tag = %ib.tag, "trojan (uds) inbound listening");
    let hs_timeout = handshake_timeout_for(policy, 0);
    // GH #582：policy manager 随连接闭包 move（同 trojan_transport_on_conn）。
    let udp_policy = policy.clone();
    Ok(Box::pin(serve_unix_listener(listener, {
        let handler = Arc::clone(&handler);
        Arc::new(move |conn| {
            let handler = Arc::clone(&handler);
            let validator = Arc::clone(&validator);
            let fallbacks = fallbacks.clone();
            let policy = udp_policy.clone();
            // scope 生命周期锚：连接任务存活期间 arm scope 不 drop
            let task_ctx = Arc::clone(&plugin_ctx);
            plugin_ctx
                .spawn_conn(async move {
                    let _ctx = task_ctx;
                    let (peer, local) = transport_conn_addrs(conn.as_ref(), uds_fallback_addr());
                    // 同 trojan_transport_on_conn 传号（bd o2uko）：UDS 裸流无
                    // TLS 层 ⇒ tls_readbuf_size() 返回 0 = 池化 8KiB（预期缺省，
                    // 不强给默认值）；传号语义与 TCP 路径单一。
                    let readbuf = conn.tls_readbuf_size();
                    xray_proxy_trojan::serve_trojan_conn(
                        conn,
                        validator,
                        handler,
                        fallbacks,
                        peer,
                        local,
                        String::new(),
                        String::new(),
                        hs_timeout,
                        policy,
                        readbuf,
                    )
                    .await;
                })
                .at_shutdown("trojan (uds) conn");
        })
    })))
}

/// UDS 裸流协议的 bind 前校验（必须早于 `listen_unix_system`，失败不得留下 socket 文件）。
///
/// 目前仅 dokodemo 有前置条件：UDP-only 配置在 Go 不创建 unix worker（`Network()`
/// 只含 UDP，无 UNIX），必须在 bind 前显式拒绝（GH #586）。
pub(crate) fn preflight_unix_stream(ib: &BuiltInbound) -> std::io::Result<()> {
    if matches!(ib.entry.kind.as_str(), "dokodemo-door" | "dokodemo" | "tunnel") {
        let settings = parse_dokodemo_settings(&ib.entry.data)?;
        if !settings.allow_tcp && !settings.allow_unix {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                format!(
                    "uds inbound '{}': dokodemo network excludes unix/tcp stream (UDP-only config creates no unix listener)",
                    ib.tag
                ),
            ));
        }
    }
    Ok(())
}

/// dokodemo over UDS 裸流：Go `DokodemoDoor.Network()` 在 TCP 放行时附带 UNIX，
/// `Process` 把 `Network_UNIX` 映射为 `Network_TCP`（GH #586）。目标解析 /
/// TLS-SNI / AccessContext / dispatcher 与 TCP 路径共用 [`handle_dokodemo_conn`]。
pub(crate) fn unix_dokodemo_serve(ctx: UnixInboundCtx<'_>) -> std::io::Result<UnixServe> {
    let UnixInboundCtx { ib, listener, handler, plugin_ctx, listen, .. } = ctx;
    preflight_unix_stream(ib)?;
    let settings = parse_dokodemo_settings(&ib.entry.data)?;
    let opts = DokodemoTcpOptions {
        dest: settings.dest.clone(),
        port_map: settings.port_map,
        follow_redirect: settings.follow_redirect,
        tls: build_tls_acceptor(ib.stream_settings_json.as_ref())?,
        user_level: settings.user_level,
    };
    tracing::info!(
        tag = %ib.tag,
        path = %listen,
        dest = ?opts.dest,
        follow_redirect = opts.follow_redirect,
        tls = opts.tls.is_some(),
        "dokodemo TCP (uds) inbound listening"
    );
    let access_base = xray_app_dispatcher::AccessContext {
        inbound_name: "dokodemo-door".to_string(),
        level: opts.user_level,
        ..xray_app_dispatcher::AccessContext::default()
    };
    Ok(Box::pin(serve_unix_listener(listener, {
        let handler = Arc::clone(&handler);
        Arc::new(move |conn| {
            let handler = Arc::clone(&handler);
            let opts = opts.clone();
            let access_base = access_base.clone();
            let task_ctx = Arc::clone(&plugin_ctx);
            plugin_ctx
                .spawn_conn(async move {
                    let _ctx = task_ctx;
                    // Go `UnixConnWrapper.RemoteAddr` = 0.0.0.0:0（UDS 无 TCP 源地址）。
                    let peer = conn.remote_addr().ok().flatten().unwrap_or_else(uds_fallback_addr);
                    let access = xray_app_dispatcher::AccessContext {
                        from: peer.to_string(),
                        ..access_base
                    };
                    // UDS 无 host:port 本地地址（Go SplitHostPort 失败）：不参与
                    // port_map 端口映射与本地端口回填；followRedirect 无原始目标。
                    handle_dokodemo_conn(
                        conn,
                        DokodemoConnMeta { local_ip: None, local_port: None, original_dst: None },
                        opts,
                        access,
                        handler,
                    )
                    .await;
                })
                .at_shutdown("dokodemo (uds) conn");
        })
    })))
}

/// shadowsocks over UDS（裸流；transport 形态见 [`unix_shadowsocks_transport`]）。
///
/// shortcut: 仅 legacy AEAD 模式支持 UDS；ss2022 在 bind 前显式 Unsupported
/// （对齐删除前的臂内拒绝，Go 侧的 UDS 支持面待单独对拍）。
pub(crate) fn unix_shadowsocks_serve(ctx: UnixInboundCtx<'_>) -> std::io::Result<UnixServe> {
    let UnixInboundCtx { ib, policy, listener, handler, plugin_ctx, .. } = ctx;
    let inbound = match parse_ss_inbound_config(&ib.entry.data)? {
        SsInboundMode::Legacy(ss_ib) => ss_ib,
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                format!("uds inbound '{}': ss2022 not supported over unix socket", ib.tag),
            ));
        },
    };
    tracing::info!(tag = %ib.tag, "shadowsocks (uds) inbound listening");
    let hs_timeout = handshake_timeout_for(policy, 0);
    Ok(Box::pin(serve_unix_listener(listener, {
        let handler = Arc::clone(&handler);
        Arc::new(move |conn| {
            let handler = Arc::clone(&handler);
            let inbound = Arc::clone(&inbound);
            // scope 生命周期锚：连接任务存活期间 arm scope 不 drop
            let task_ctx = Arc::clone(&plugin_ctx);
            plugin_ctx
                .spawn_conn(async move {
                    let _ctx = Arc::clone(&task_ctx);
                    ss_legacy_pipeline(inbound, handler, conn, hs_timeout).await;
                })
                .at_shutdown("ss legacy (uds) conn");
        })
    })))
}

// ---- UDS 上的 transport 协议：per-conn 构造（与 TCP 分支同一批 on_conn 构造函数） ----

/// vless + transport 协议 over UDS（ws/grpc/kcp/httpupgrade/splithttp）。
pub(crate) fn unix_vless_transport(
    ctx: UnixTransportCtx<'_>,
) -> std::io::Result<xray_transport::listener_registry::ConnHandler> {
    let validator: Arc<dyn VlessValidator> = build_vless_validator(&ctx.ib.entry.data)?;
    // L2 能力句柄：直接消费 ctx 已构造/已接线的 arm ctx（不再就地造第二份）。
    let decryption = build_vless_decryption(&ctx.ib.entry.data, Arc::clone(&ctx.plugin_ctx))?;
    let mut options = VlessInboundOptions {
        decryption: decryption.clone(),
        handshake_timeout: Some(handshake_timeout_for(ctx.policy, 0)),
        ..Default::default()
    };
    apply_vless_reverse(&mut options, &ctx.ib.entry.data, ctx.ohm)?;
    vless_transport_on_conn(
        ctx.ib,
        ctx.ohm,
        ctx.settings,
        validator,
        options,
        uds_fallback_addr(),
        ctx.ident,
        &ctx.plugin_ctx,
    )
}

/// trojan + transport 协议 over UDS。
pub(crate) fn unix_trojan_transport(
    ctx: UnixTransportCtx<'_>,
) -> std::io::Result<xray_transport::listener_registry::ConnHandler> {
    let users = build_trojan_users(&ctx.ib.entry.data)?;
    let fallbacks = build_trojan_fallbacks(&ctx.ib.entry.data)?;
    // bd hl8q6：validator 由装配层构造并共享（用户热更句柄）。
    let validator = build_trojan_validator_shared(&users).map_err(std::io::Error::other)?;
    trojan_transport_on_conn(
        ctx.ib,
        ctx.ohm,
        ctx.policy,
        ctx.settings,
        validator,
        fallbacks,
        uds_fallback_addr(),
        ctx.ident,
        &ctx.plugin_ctx,
    )
}

/// vmess + transport 协议 over UDS。
pub(crate) fn unix_vmess_transport(
    ctx: UnixTransportCtx<'_>,
) -> std::io::Result<xray_transport::listener_registry::ConnHandler> {
    let validator = build_vmess_validator(&ctx.ib.entry.data)?;
    vmess_transport_on_conn(
        ctx.ib,
        ctx.ohm,
        ctx.policy,
        ctx.settings,
        validator,
        uds_fallback_addr(),
        ctx.ident,
        &ctx.plugin_ctx,
    )
}

/// shadowsocks + transport 协议 over UDS。
pub(crate) fn unix_shadowsocks_transport(
    ctx: UnixTransportCtx<'_>,
) -> std::io::Result<xray_transport::listener_registry::ConnHandler> {
    ss_transport_on_conn(
        ctx.ib,
        ctx.ohm,
        ctx.policy,
        ctx.api,
        ctx.settings,
        ctx.ident,
        &ctx.plugin_ctx,
    )
}

// ---- tun：自管监听面（不消费 TCP 地址，入口见 needs_listen_addr=false 直接分派） ----

/// 臂 serve future 的**保活闸**：start 成功后持有 owner 至停机令牌取消；start 失败
/// 则不放行（owner 随本 future 结束 drop ⇒ 设备清理，不留僵尸网卡）。
///
/// 抽成独立函数以便单测断言契约（bd fy8i0 回归）：owner 的存活/释放时机不依赖
/// 具体 handler 类型，只依赖 `started` 结果与停机令牌。
///
/// 契约来源（bd fy8i0 根因报告）：`start()` 只负责起驱动（长驻驱动住在 owner 自有
/// scope 内）并立即返回；若 serve future 在 start 成功后即结束 ⇒ move 捕获的 owner
/// drop ⇒ owner 持有的设备句柄关闭 ⇒ Windows wintun adapter 被系统删除 ⇒
/// **网卡静默消失**（进程活/零错误日志）。同 anytls/naive/hysteria 形态
/// （见本文件 :729/:864/:913，bd cv1af）。
///
/// 停机**不**用 `pending()`：裸 `pending()` 永不返回 ⇒ 本 arm 返回的 `JoinHandle`
/// 永不 resolve ⇒ CLI 停机序（`run.rs`：先 `Instance::close()`（取消令牌）再
/// `for h in handles { h.await }`）里的 `h.await` 永挂 ⇒ 停机挂死。等停机令牌
/// 既保住设备存活到最后一刻，又让 handle 正常收敛（与其它臂的停机语义一致）。
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "windows"
))]
pub(super) async fn serve_keep_alive_until_shutdown<O, E>(
    owner: O,
    started: Result<(), E>,
    shutdown: CancellationToken,
) -> Result<(), E> {
    match started {
        Ok(()) => {
            // 保活持有 owner（设备/驱动存活）直到停机令牌取消；取消后 owner 随本
            // 函数返回 drop ⇒ 设备下线（与既有 drop 语义一致）。
            let _keep = owner;
            shutdown.cancelled().await;
            Ok(())
        },
        Err(e) => {
            // 失败路径：owner 不被保活 ⇒ 随本 future 结束 drop ⇒ 设备清理
            // （维持既有语义，不得留下僵尸网卡）。
            Err(e)
        },
    }
}

/// tun inbound。Windows 侧设备（tun-rs wintun）、netstack（smoltcp）、路由/DNS
/// （sysroute）、WFP 泄漏阻断均已实现并真机验证（bd cv3w/ijn7），故与 Go
/// `tun_windows.go` 对齐开放。
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "windows"
))]
pub(crate) fn tun_entry<'a>(ctx: InboundCtx<'a>) -> InboundBuildFut<'a> {
    Box::pin(async move {
        let options = crate::inbound::parse_tun_inbound_config(&ctx.ib.entry.data)?;
        let dispatch = ctx.ohm.get_default_handler().ok_or_else(|| {
            std::io::Error::other("tun inbound requires a default outbound handler")
        })?;
        let handler = xray_proxy_tun::TunInboundHandler::new(&ctx.ib.tag, options, dispatch)
            .await
            .map_err(|e| std::io::Error::other(format!("tun inbound: {e}")))?;
        // GH #713：TUN 出站绑定发布到所属 Instance 的策略槽（两 Instance 独立拨号）。
        let handler = match ctx.api {
            Some(api) => handler.with_outbound_iface_policy(api.outbound_iface_policy()),
            None => handler,
        };
        tracing::info!(tag = %ctx.ib.tag, "tun inbound listening");
        // 停机令牌：serve future 在此取消前持有 handler（设备/驱动存活）。
        // 取 clone（`ctx` 带 'a 寿命，进不了 'static 的 spawn future）。
        let shutdown = ctx.shutdown_token.clone();
        // W4 面 6 例外登记（方案 §2 面 6「不可迁残余 1」）：本构造对外**返回
        // JoinHandle**（调用方 InboundRuntime 契约），改为 scope 托管 = 改公开
        // 契约 + 4 平台门控臂（linux/android/freebsd/windows），收益（1 处 spawn
        // 记账）远小于风险 → 保留裸 spawn，逐点理由登记。
        #[allow(
            clippy::disallowed_methods,
            reason = "②豁免（bd kwevg · §3.5.6）：tun inbound serve 对外返回 JoinHandle（公开契约 + 4 平台门控），改 scope 托管 = 改公开契约；方案 §2 面 6 不可迁残余 1 已举证保留；公共契约外返（§3.5.6 ②类第三项限本两站之一）：`JoinHandle` 是 tun inbound 装配的公开返回值，改 scope 托管即改公开契约"
        )]
        let handle = tokio::spawn(async move {
            // `start()` 借用 handler（&self）⇒ 先取结果再 move handler 进保活闸。
            let started = handler.start().await;
            if let Err(e) = serve_keep_alive_until_shutdown(handler, started, shutdown).await {
                tracing::error!(error = ?e, "tun inbound stopped");
            }
        });
        Ok(Some(handle))
    })
}

/// 非 tun 支持平台：拒绝臂（错误变体/文案与删除前 `cfg(not)` 臂逐字一致）。
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "windows"
)))]
pub(crate) fn tun_entry<'a>(_ctx: InboundCtx<'a>) -> InboundBuildFut<'a> {
    Box::pin(async move {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "TUN inbound is only supported on Linux/Android/FreeBSD/Windows",
        ))
    })
}

// ============ T4.2 phase 2：查表入口适配器（表值 → phase 1 同一构造函数） ============
// 适配器只做参数解包转发；两路等价性测试见 arm_builders::tests。

use crate::arm_builders::{
    InboundBuildFut, InboundCtx, UnixInboundCtx, UnixServe, UnixTransportCtx,
};

pub(crate) fn socks_entry<'a>(ctx: InboundCtx<'a>) -> InboundBuildFut<'a> {
    Box::pin(build_socks_inbound(
        ctx.ib,
        ctx.ohm,
        ctx.policy,
        ctx.shutdown_token,
        ctx.addr,
        ctx.settings,
        ctx.plugin_ctx,
        ctx.api.map(crate::inbound::InboundRuntime::xudp_manager),
    ))
}

pub(crate) fn mixed_entry<'a>(ctx: InboundCtx<'a>) -> InboundBuildFut<'a> {
    Box::pin(build_mixed_inbound(
        ctx.ib,
        ctx.ohm,
        ctx.policy,
        ctx.shutdown_token,
        ctx.addr,
        ctx.settings,
        ctx.plugin_ctx,
        ctx.api.map(crate::inbound::InboundRuntime::xudp_manager),
    ))
}

pub(crate) fn vless_entry<'a>(ctx: InboundCtx<'a>) -> InboundBuildFut<'a> {
    Box::pin(build_vless_inbound(
        ctx.ib,
        ctx.ohm,
        ctx.policy,
        ctx.shutdown_token,
        ctx.addr,
        ctx.api,
        ctx.plugin_ctx,
    ))
}

pub(crate) fn trojan_entry<'a>(ctx: InboundCtx<'a>) -> InboundBuildFut<'a> {
    Box::pin(build_trojan_inbound(
        ctx.ib,
        ctx.ohm,
        ctx.policy,
        ctx.shutdown_token,
        ctx.addr,
        ctx.api,
        ctx.plugin_ctx,
    ))
}

pub(crate) fn vmess_entry<'a>(ctx: InboundCtx<'a>) -> InboundBuildFut<'a> {
    Box::pin(build_vmess_inbound(
        ctx.ib,
        ctx.ohm,
        ctx.policy,
        ctx.shutdown_token,
        ctx.addr,
        ctx.api,
        ctx.plugin_ctx,
    ))
}

pub(crate) fn http_entry<'a>(ctx: InboundCtx<'a>) -> InboundBuildFut<'a> {
    Box::pin(build_http_inbound(
        ctx.ib,
        ctx.ohm,
        ctx.policy,
        ctx.shutdown_token,
        ctx.addr,
        ctx.settings,
        ctx.plugin_ctx,
        ctx.api.map(crate::inbound::InboundRuntime::xudp_manager),
    ))
}

pub(crate) fn dokodemo_entry<'a>(ctx: InboundCtx<'a>) -> InboundBuildFut<'a> {
    Box::pin(build_dokodemo_inbound(
        ctx.ib,
        ctx.ohm,
        ctx.shutdown_token,
        ctx.addr,
        ctx.settings,
        ctx.plugin_ctx,
    ))
}

pub(crate) fn shadowsocks_entry<'a>(ctx: InboundCtx<'a>) -> InboundBuildFut<'a> {
    Box::pin(build_shadowsocks_inbound(
        ctx.ib,
        ctx.ohm,
        ctx.policy,
        ctx.shutdown_token,
        ctx.addr,
        ctx.api,
        ctx.plugin_ctx,
    ))
}

pub(crate) fn hysteria_entry<'a>(ctx: InboundCtx<'a>) -> InboundBuildFut<'a> {
    Box::pin(build_hysteria_inbound(
        ctx.ib,
        ctx.ohm,
        ctx.shutdown_token,
        ctx.addr,
        ctx.api,
        ctx.plugin_ctx,
    ))
}

pub(crate) fn anytls_entry<'a>(ctx: InboundCtx<'a>) -> InboundBuildFut<'a> {
    Box::pin(build_anytls_inbound(ctx.ib, ctx.ohm, ctx.shutdown_token, ctx.addr, ctx.plugin_ctx))
}

pub(crate) fn tuic_entry<'a>(ctx: InboundCtx<'a>) -> InboundBuildFut<'a> {
    Box::pin(build_tuic_inbound(ctx.ib, ctx.ohm, ctx.shutdown_token, ctx.addr, ctx.plugin_ctx))
}

pub(crate) fn naive_entry<'a>(ctx: InboundCtx<'a>) -> InboundBuildFut<'a> {
    Box::pin(build_naive_inbound(ctx.ib, ctx.ohm, ctx.shutdown_token, ctx.addr, ctx.plugin_ctx))
}

pub(crate) fn masque_entry<'a>(ctx: InboundCtx<'a>) -> InboundBuildFut<'a> {
    Box::pin(build_masque_inbound(
        ctx.ib,
        ctx.ohm,
        ctx.shutdown_token,
        ctx.addr,
        ctx.api,
        ctx.plugin_ctx,
    ))
}

pub(crate) fn wireguard_entry<'a>(ctx: InboundCtx<'a>) -> InboundBuildFut<'a> {
    Box::pin(build_wireguard_inbound(
        ctx.ib,
        ctx.ohm,
        ctx.shutdown_token,
        ctx.addr,
        ctx.api,
        ctx.plugin_ctx,
    ))
}

pub(crate) fn dns_entry<'a>(ctx: InboundCtx<'a>) -> InboundBuildFut<'a> {
    Box::pin(build_dns_inbound(
        ctx.ib,
        ctx.policy,
        ctx.shutdown_token,
        ctx.addr,
        ctx.settings,
        ctx.plugin_ctx,
    ))
}

pub(crate) fn loopback_entry<'a>(ctx: InboundCtx<'a>) -> InboundBuildFut<'a> {
    Box::pin(build_loopback_inbound(ctx.ib))
}

pub(crate) fn blackhole_entry<'a>(ctx: InboundCtx<'a>) -> InboundBuildFut<'a> {
    Box::pin(build_blackhole_inbound(ctx.ib, ctx.shutdown_token, ctx.addr, ctx.plugin_ctx))
}

pub(crate) fn freedom_entry<'a>(ctx: InboundCtx<'a>) -> InboundBuildFut<'a> {
    Box::pin(build_freedom_inbound(ctx.ib, ctx.ohm, ctx.shutdown_token, ctx.addr, ctx.plugin_ctx))
}

#[cfg(test)]
mod socks_http_fallback_tests {
    //! D-S1 回归：Go `proxy/socks/server.go:38-43` 无条件构造 httpServer +
    //! `:87-90` 首字节 ∉ {0x05,0x04} → 按 HTTP 请求解析 —— Go 的 socks 端口
    //! 同时服务 SOCKS5 与 HTTP 代理。本模块直接打生产构造函数
    //! [`build_socks_inbound`]（构造臂是唯一入口），断言 HTTP CONNECT 能被解析、
    //! 回 `200 Connection established`，并把目标交给 dispatch。
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use xray_app_dispatcher::default::{DispatchHandler, PinFuture};
    use xray_conf::{BuiltEntry, BuiltInbound};

    use super::*;

    /// dispatch 桩：只把 dest 回传（不拨号），经 channel 交回测试体。
    #[derive(Debug)]
    struct DestRecorder(tokio::sync::mpsc::UnboundedSender<String>);

    impl DispatchHandler for DestRecorder {
        fn tag(&self) -> &str {
            "dest-recorder"
        }

        fn dispatch(
            &self,
            dest: &xray_common::net::destination::Destination,
            _link: xray_transport::link::Link,
        ) -> PinFuture<()> {
            let _ = self.0.send(format!("{dest:?}"));
            Box::pin(async {})
        }
    }

    fn socks_inbound(port: u16) -> BuiltInbound {
        BuiltInbound {
            entry: BuiltEntry { kind: "socks".into(), data: b"{}".to_vec() },
            tag: "socks-http-fallback".into(),
            ports: vec![port],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: None,
        }
    }

    #[tokio::test]
    async fn socks_inbound_serves_http_proxy_on_non_socks_first_byte() {
        let ohm = Arc::new(SimpleOhm::new());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        ohm.set_default(Arc::new(DestRecorder(tx)) as Arc<dyn xray_app_dispatcher::DispatchHandler>);

        // 端口先绑 0 取号再释放：bind 由构造函数自己完成。drop(probe) 到重绑之间端口可被同进程
        // 并行用例的 bind(:0) 抢走（xray-core lib 是全仓最大测试二进制）⇒ AddrInUse 换端口有界
        // 重试（bd k3yih R2）；ohm 等被 move 的参数逐轮 clone 重建。
        const MAX_PORT_ATTEMPTS: u32 = 8;
        let mut attempt = 0;
        let (port, serve) = loop {
            let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let probe_port = probe.local_addr().unwrap().port();
            drop(probe);
            attempt += 1;
            match build_socks_inbound(
                &socks_inbound(probe_port),
                Arc::clone(&ohm),
                None,
                CancellationToken::new(),
                &format!("127.0.0.1:{probe_port}"),
                &xray_transport::dialer::StreamSettings::default(),
                Arc::new(xray_frame::PluginContext::for_plugin("socks-http-fallback")),
                None,
            )
            .await
            {
                Ok(serve) => break (probe_port, serve),
                Err(e)
                    if e.kind() == std::io::ErrorKind::AddrInUse && attempt < MAX_PORT_ATTEMPTS =>
                {
                    continue;
                },
                Err(e) => panic!(
                    "socks inbound must build: {e:?}（已尝试 {attempt}/{MAX_PORT_ATTEMPTS} 个端口）"
                ),
            }
        };
        let _serve = serve.expect("socks inbound must spawn");

        // 首字节 'C'(0x43) ∉ {0x05,0x04} → Go 走 HTTP 代理路径
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();
        // CONNECT 回包固定 39 字节（Go `proxy/http/server.go:177`）
        let mut head = [0u8; 39];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut head))
            .await
            .expect("socks 端口的 HTTP fallback 必须回 CONNECT 响应")
            .unwrap();
        assert_eq!(&head, b"HTTP/1.1 200 Connection established\r\n\r\n");

        let dest = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("HTTP CONNECT 的目标必须交给 dispatch")
            .expect("recorder 通道未关");
        assert!(dest.contains("example.com"), "dispatch 目标须是 CONNECT 目标: {dest}");
    }
}

#[cfg(test)]
mod transport_on_conn_shutdown_tests {
    //! §3.5.6 ①类验收（审计 2026-11-08 code-quality / architecture）：四条
    //! transport on_conn 臂的连接任务改经 `PluginContext::spawn` 托管后，
    //! arm scope 已关时的**新连接必须被拒并留日志**——不静默丢、也不复用
    //! 已关 scope 假装成功。bd 9tots 起日志口径 = 预期丢弃 DEBUG 档 + 计数
    //! （泵逃逸才限频 WARN）。
    use std::time::Duration;

    use tokio::io::AsyncReadExt;
    use xray_app_dispatcher::default::SimpleOhm;
    use xray_conf::{BuiltEntry, BuiltInbound};
    use xray_transport::connection::{Connection, DuplexConnection};

    use super::*;

    fn freedom_ohm() -> Arc<SimpleOhm> {
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(Arc::new(xray_app_dispatcher::default::DialBridge::new(
            "freedom",
            xray_proxy_freedom::make_freedom_dial_fn(),
        )) as Arc<dyn xray_app_dispatcher::DispatchHandler>);
        ohm
    }

    fn trojan_ib() -> BuiltInbound {
        BuiltInbound {
            entry: BuiltEntry {
                kind: "trojan".into(),
                data: br#"{"clients":[{"password":"shutdownpw"}]}"#.to_vec(),
            },
            tag: "trojan-shutdown".into(),
            ports: vec![12829],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: None,
        }
    }

    /// tracing 事件捕获（同 `inbound.rs` `WarnCapture` 口径：无 tracing-subscriber 依赖）。
    /// bd 9tots 起预期拒发落 DEBUG → 捕获阈值同步降到 DEBUG，行首带级别标记
    /// 供「不得刷 WARN」断言。
    #[derive(Clone, Default)]
    struct WarnCapture(Arc<parking_lot::Mutex<Vec<String>>>);
    impl tracing::Subscriber for WarnCapture {
        fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
            meta.level() <= &tracing::Level::DEBUG
        }

        fn new_span(&self, _attrs: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            struct Fmt(String);
            impl tracing::field::Visit for Fmt {
                fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                    self.0.push_str(&format!("{}={value} ", field.name()));
                }

                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    self.0.push_str(&format!("{}={value:?} ", field.name()));
                }
            }
            let mut v = Fmt(String::new());
            event.record(&mut v);
            self.0.lock().push(format!("[{}] {}", event.metadata().level(), v.0));
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    #[tokio::test]
    async fn closed_arm_scope_rejects_connection_logs_debug_and_counts() {
        let ohm = freedom_ohm();
        let ib = trojan_ib();
        let arm = Arc::new(xray_frame::PluginContext::for_plugin("trojan"));
        let on_conn = trojan_transport_on_conn(
            &ib,
            &ohm,
            &None,
            &xray_transport::dialer::StreamSettings::default(),
            Arc::new(xray_proxy_trojan::Validator::new()),
            None,
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:12829",
            &arm,
        )
        .expect("on_conn 构造");

        // 停机：arm scope 关闸（同 `Instance::close` 的 arm 级联形态）。
        arm.arm_scope().cancel();
        assert!(arm.arm_scope().is_closed(), "关闸后 accepting 闸必须为关");

        let capture = WarnCapture::default();
        let (mut peer, server) = tokio::io::duplex(64);
        tracing::subscriber::with_default(capture.clone(), || {
            on_conn(Box::new(DuplexConnection::new(server)) as Box<dyn Connection>);
        });

        let lines = capture.0.lock().join("\n");
        // R3：预期停机口径 = 持有件 DEBUG（文案 = 预期停机，禁容量语义、禁 WARN）。
        assert!(
            lines.contains("gate closed; expected shutdown"),
            "必须留诊断日志（持有件分流）: {lines:?}"
        );
        assert!(lines.contains("[DEBUG]"), "预期拒发必须落 DEBUG 档: {lines:?}");
        assert!(!lines.contains("[WARN]"), "停机预期拒发不得刷 WARN: {lines:?}");
        assert_eq!(
            arm.arm_scope().rejected_spawns(),
            1,
            "闸关拒发必须计数（ArmScope 分账）: {lines:?}"
        );
        assert_eq!(arm.arm_scope().fx().in_flight(), 0, "关闸后不得再入 scope");

        // 被拒连接必须 drop（不是静默挂住）：对端读到 EOF。
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(2), peer.read(&mut buf))
            .await
            .expect("被拒连接必须立即关闭（peer 读不得超时）")
            .expect("read");
        assert_eq!(n, 0, "被拒连接必须 drop（peer 读 EOF）");
    }
}

#[cfg(test)]
mod readbuf_wiring_tests {
    //! bd lqvkk：vless transport 入站读批窗口透传——transport hub 已终结的
    //! TLS/上传流（httpupgrade/splithttp）报告 `tls_readbuf_size`，闭包必须写进
    //! 本连接 `options` 供下游按报告容量建读器。
    //! 负向对照：删掉闭包里 `options.tls_readbuf_size = conn.tls_readbuf_size()`
    //! 第一条断言必红（8192 ≠ 16384）。
    //! bd o2uko trojan 同族：`serve_trojan_conn` 的 `readbuf` 形参必须接收
    //! `conn.tls_readbuf_size()`；删掉闭包传号行后 trojan 断言必红。
    use std::time::Duration;

    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use xray_app_dispatcher::default::{DispatchHandler, PinFuture};
    use xray_common::net::{address::Address, destination::Destination};
    use xray_conf::{BuiltEntry, BuiltInbound};
    use xray_transport::{connection::Connection, link::Link};

    use super::*;

    /// 单次 `poll_read` 至多 16KiB 的假连接（对应 transport TLS 读批语义）。
    struct RecordSource {
        data: Vec<u8>,
        pos: usize,
        readbuf: usize,
    }

    impl AsyncRead for RecordSource {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let n = (self.data.len() - self.pos).min(16 * 1024).min(buf.remaining());
            buf.put_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for RecordSource {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl Connection for RecordSource {
        fn remote_addr(&self) -> std::io::Result<Option<std::net::SocketAddr>> {
            Ok(None)
        }

        fn local_addr(&self) -> std::io::Result<Option<std::net::SocketAddr>> {
            Ok(None)
        }

        fn tls_readbuf_size(&self) -> usize {
            self.readbuf
        }
    }

    /// 记录下发给 outbound 的首批字节数（一批 = 一次 poll_read 的产物）。
    #[derive(Debug)]
    struct FirstBatch(tokio::sync::mpsc::UnboundedSender<usize>);

    impl DispatchHandler for FirstBatch {
        fn tag(&self) -> &str {
            "first-batch"
        }

        fn dispatch(&self, _dest: &Destination, mut link: Link) -> PinFuture<()> {
            let tx = self.0.clone();
            Box::pin(async move {
                let mb = link.reader.read_multi_buffer().await.expect("read first batch");
                let _ = tx.send(mb.len());
            })
        }
    }

    async fn first_batch(readbuf: usize) -> usize {
        let uuid = "d342d11e-d424-4583-b36e-524ab1f0afa4";
        let ib = BuiltInbound {
            entry: BuiltEntry {
                kind: "vless".into(),
                data: format!(r#"{{"clients":[{{"id":"{uuid}"}}],"decryption":"none"}}"#)
                    .into_bytes(),
            },
            tag: "vless-readwin".into(),
            ports: vec![0],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: None,
        };
        let ohm = Arc::new(SimpleOhm::new());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        ohm.set_default(Arc::new(FirstBatch(tx)) as Arc<dyn DispatchHandler>);
        let validator = build_vless_validator(&ib.entry.data).expect("validator");
        let plugin_ctx = Arc::new(xray_frame::PluginContext::for_plugin("vless-readwin"));
        let on_conn = vless_transport_on_conn(
            &ib,
            &ohm,
            &xray_transport::dialer::StreamSettings::default(),
            validator,
            VlessInboundOptions::default(),
            "127.0.0.1:443".parse().expect("fallback addr"),
            "127.0.0.1:8443",
            &plugin_ctx,
        )
        .expect("vless transport on_conn");

        let mut wire = Vec::new();
        let uuid = xray_common::uuid::UUID::parse(uuid).expect("uuid");
        xray_proxy_vless::encoding::client::encode_request_header(
            &mut wire,
            xray_proxy_vless::encoding::VERSION,
            &uuid,
            xray_proxy_vless::encoding::VlessCommand::Tcp,
            Some(&Address::from_ipv4_bytes([127, 0, 0, 1])),
            Some(443),
            &xray_proxy_vless::encoding::empty_addons(),
        )
        .await
        .expect("encode request header");
        wire.extend(std::iter::repeat_n(0x5Au8, 16 * 1024 + 512));

        on_conn(Box::new(RecordSource { data: wire, pos: 0, readbuf }) as Box<dyn Connection>);
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("spawned conn task must dispatch")
            .expect("handler must report first batch")
    }

    #[tokio::test]
    async fn vless_transport_conn_readbuf_wires_into_first_batch() {
        assert_eq!(
            first_batch(64 * 1024).await,
            16 * 1024,
            "transport 报告的 64KiB 读窗必须经 options 到达读器（缺接线则 8192）"
        );
        assert_eq!(first_batch(0).await, 8 * 1024, "无读窗信号必须保持池化 8KiB 批粒度");
    }

    /// trojan 同族（bd o2uko）：trojan 握手 wire（key+CRLF+cmd+addr+port+CRLF）
    /// + 16KiB+512 payload，经 trojan_transport_on_conn 装配后下发首批字节数。
    async fn trojan_first_batch(readbuf: usize) -> usize {
        let password = "password";
        let ib = BuiltInbound {
            entry: BuiltEntry {
                kind: "trojan".into(),
                data: format!(r#"{{"clients":[{{"password":"{password}"}}]}}"#).into_bytes(),
            },
            tag: "trojan-readwin".into(),
            ports: vec![0],
            listen: Some("127.0.0.1".into()),
            stream_settings_json: None,
            sniffing_json: None,
        };
        let ohm = Arc::new(SimpleOhm::new());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        ohm.set_default(Arc::new(FirstBatch(tx)) as Arc<dyn DispatchHandler>);
        let validator = Arc::new(xray_proxy_trojan::Validator::new());
        validator
            .add(xray_proxy_trojan::MemoryUser::new(
                "user@example.com",
                0,
                xray_proxy_trojan::MemoryAccount::new(password.to_string()),
            ))
            .expect("validator add");
        let plugin_ctx = Arc::new(xray_frame::PluginContext::for_plugin("trojan-readwin"));
        let on_conn = trojan_transport_on_conn(
            &ib,
            &ohm,
            &None,
            &xray_transport::dialer::StreamSettings::default(),
            validator,
            None,
            "127.0.0.1:443".parse().expect("fallback addr"),
            "127.0.0.1:8443",
            &plugin_ctx,
        )
        .expect("trojan transport on_conn");

        let mut wire = Vec::new();
        wire.extend_from_slice(&xray_proxy_trojan::hex_sha224(password));
        wire.extend_from_slice(&xray_proxy_trojan::CRLF);
        wire.push(xray_proxy_trojan::COMMAND_TCP);
        wire.push(xray_proxy_trojan::addr_type::IPV4);
        wire.extend_from_slice(&[127, 0, 0, 1]);
        wire.extend_from_slice(&443u16.to_be_bytes());
        wire.extend_from_slice(&xray_proxy_trojan::CRLF);
        wire.extend(std::iter::repeat_n(0x5Au8, 16 * 1024 + 512));

        on_conn(Box::new(RecordSource { data: wire, pos: 0, readbuf }) as Box<dyn Connection>);
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("spawned conn task must dispatch")
            .expect("handler must report first batch")
    }

    #[tokio::test]
    async fn trojan_transport_conn_readbuf_wires_into_first_batch() {
        assert_eq!(
            trojan_first_batch(64 * 1024).await,
            16 * 1024,
            "transport 报告的 64KiB 读窗必须经 serve_trojan_conn readbuf 到达读器（缺接线则 8192）"
        );
        assert_eq!(trojan_first_batch(0).await, 8 * 1024, "无读窗信号必须保持池化 8KiB 批粒度");
    }
}
