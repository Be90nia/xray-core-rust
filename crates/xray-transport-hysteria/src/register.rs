//! Hysteria transport dialer + listener 注册。
//!
//! dialer: 完整拨号流程——解析配置 → TLS → QuinnHysteriaTransport → HysteriaClient → HysteriaConn。
//! listener: TLS ServerConfig → QuinnListenerFactory → accept loop → HysteriaConn。

use std::{io, net::SocketAddr, sync::Arc};

use xray_transport::{
    connection::Connection,
    dialer::{StreamSettings, TransportDialFn, register_transport_dialer},
    ignore_already_exists,
    listener_registry::{
        ConnHandler, TransportListenFn, TransportListener, register_transport_listener,
    },
};

use crate::{
    PROTOCOL_NAME,
    conn::{HysteriaConn, InterStreamConn},
    dialer::{DialDestination, HysteriaClient},
    hub::{HysteriaListenerFactory, HysteriaQuicListener, MasqType},
    hysteria_transport::QuinnHysteriaTransport,
    proto_config::Config,
    quinn_adapter::QuinnListenerFactory,
};

/// 注册 Hysteria transport dialer。
///
/// 完整拨号流程：
/// 1. 解析 `hysteriaSettings` JSON → hysteria `Config`
/// 2. 从 `security`/`security_json` 构建 TLS `ClientConfig`
/// 3. 创建 `QuinnHysteriaTransport`（quinn + h3 auth）
/// 4. 创建 `HysteriaClient` → `client.tcp()` → `HysteriaConn`
///
/// 幂等：重复注册的 `AlreadyExists` 被忽略。
pub fn register_dialer() -> io::Result<()> {
    let dial_fn: TransportDialFn = Arc::new(move |dest, sockopt, settings| {
        let dest = dest.clone();
        let sockopt = sockopt.clone();
        let settings = settings.clone();
        Box::pin(async move { dial_hysteria(&dest, &settings, &sockopt).await })
    });
    // 幂等放行 `AlreadyExists`，其余失败上抛（bd k2tq1：禁 `let _ =`）。
    ignore_already_exists(register_transport_dialer(PROTOCOL_NAME, dial_fn.clone()))?;
    ignore_already_exists(register_transport_dialer("hysteria2", dial_fn))?;
    Ok(())
}

/// 注册 Hysteria transport listener。
///
/// 监听流程：
/// 1. 从 `streamSettings.security` 构建 TLS `ServerConfig`
/// 2. 创建 `QuinnListenerFactory` → `factory.listen()` 得到 `HysteriaQuicListener`
/// 3. factory.listen 内部 gated accept 泵完成 h3 auth 后，认证流经 `on_new_conn` 桥成
///    `HysteriaConn` 投递 handler（bd nc6qe：唯一 accept 消费方）
///
/// 幂等：重复注册的 `AlreadyExists` 被忽略。
pub fn register_listener() -> io::Result<()> {
    let listen_fn: TransportListenFn = Arc::new(move |addr, settings, sockopt, handler| {
        let sockopt = sockopt.clone();
        Box::pin(async move { listen_hysteria(addr, settings, sockopt, handler).await })
    });
    ignore_already_exists(register_transport_listener(PROTOCOL_NAME, listen_fn.clone()))?;
    ignore_already_exists(register_transport_listener("hysteria2", listen_fn))?;
    Ok(())
}

/// 监听 + spawn accept 循环。
///
/// 同 gRPC 模式：返回的 `TransportListener` 仅记录 `local_addr`，
/// 实际 QUIC endpoint 由 spawned accept task 持有；task 退出（accept 失败）时 endpoint drop
/// 即关闭。
async fn listen_hysteria(
    addr: SocketAddr,
    settings: StreamSettings,
    sockopt: xray_transport::sockopt::SocketOptions,
    handler: ConnHandler,
) -> io::Result<Box<dyn TransportListener>> {
    // 1. TLS server config（hysteria 强制 TLS）
    let tls_cfg = xray_tls::server_config::build_server_config(
        &settings.security,
        settings.security_json.as_ref(),
    )?
    .ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "hysteria listener requires TLS (streamSettings.security must be \"tls\" or \"reality\")",
        )
    })?;

    // UDP 掩码链（Go hysteria/hub.go:301-306：`UdpmaskManager.
    // WrapPacketConnServer` 包装 pktConn 后再交给 quic.Transport.Listen；
    // Rust 经 quinn AsyncUdpSocket 注入，`finalmask_json.udp[]` 整条链——
    // 单条目 salamander 走专用快路径（`packetSize` 切 Gecko 分片），其余
    // （udphop / 多条目 / 其它类型）走通用链，GH #251）。
    let factory = QuinnListenerFactory::new(tls_cfg)
        .with_sockopt(sockopt)
        .with_obfs(crate::salamander_socket::parse_udp_obfs(settings.finalmask_json.as_ref())?);
    let config = Arc::new(parse_hysteria_config(settings.transport_json.as_ref())?);
    let quic_params = Arc::new(
        crate::quic_params::parse_quic_params(settings.finalmask_json.as_ref())?
            .unwrap_or_else(crate::quic_params::default_hysteria_quic_params),
    );
    // masq 从 proto Config 解析（masquerade JSON 已由 parse_hysteria_config 展开；
    // 对应 Go hub.go:210-254 listen 时 switch masqType）
    let masq = MasqType::from_config(&config)
        .map_err(|e| io::Error::other(format!("hysteria masq config: {e}")))?;
    // bd nc6qe：认证后的 TCP stream 在此桥接到 dispatcher（认证/闸门/UDP 面全在
    // factory.listen 的 gated accept 泵内）。此前这里是 no-op + 本文件另起一路
    // 裸 ep.accept() 泵 = 双泵竞态：裸泵赢的连接绕过 h3 auth（认证旁路），
    // gated 泵赢的连接流向 no-op（流死端）。
    // ponytail: 此链（transport registry）无 validator 注入点，静态 auth 由
    // factory.listen 内部用 config.auth 兜底（Go hub.go:63-64 config.Auth 对比）
    let on_new_conn: Arc<dyn Fn(Arc<InterStreamConn>) + Send + Sync> = {
        let handler = Arc::clone(&handler);
        Arc::new(move |inter| handler(Box::new(HysteriaConn::new(inter))))
    };
    let listener = factory
        .listen(addr, config, quic_params, masq, None, on_new_conn, None)
        .await
        .map_err(|e| io::Error::other(format!("hysteria listen bind failed: {e}")))?;

    let local = listener.local_addr();

    // bd nc6qe：唯一 accept 消费方 = factory.listen 内的 gated accept 泵
    // （quinn_adapter::spawn_gated_hysteria_accept：握手闸 + 已建连接闸 + h3 auth +
    // CC 协商 + UDP 会话面）。本文件原另起一路裸 `listener.accept()` 泵与之竞争
    // 同一 endpoint accept 队列 = 双泵竞态（裸泵赢 = 绕过 auth 的认证旁路；
    // gated 泵赢 = 流进 no-op 死端），已随 handler 桥接进 on_new_conn 删除。
    // 停机语义不变：`HysteriaQuicListener::close()` 的 `ep.close()` 强杀 QUIC 栈，
    // gated 泵 accept None + closing 标志退出（bd gqpck），端口确定释放。
    Ok(Box::new(HysteriaTransportListener { local, listener }))
}

/// Hysteria transport listener 句柄。
///
/// 持 QUIC endpoint（`HysteriaQuicListener` Arc clone）；`close()` 关 QUIC 栈，
/// 确定性释放端口（gated 泵随 accept None 退出，账本在 quinn_adapter 侧）。
struct HysteriaTransportListener {
    local: SocketAddr,
    listener: Arc<dyn HysteriaQuicListener>,
}

impl TransportListener for HysteriaTransportListener {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn close(&self) -> io::Result<()> {
        crate::LOG.info(format!("hysteria listener close addr={}", self.local));
        // 停机动作本身（不是可托管任务，bd k5cr4）：`HysteriaQuicListener::close` 是 async
        // 只为直译 Go `Close()`，唯一生产实现 `QuinnQuicListener::close` 的 future body 全
        // 同步（`ep.close` + Ok）⇒ 首轮 poll 即完成，就地驱动。原 spawn 后立即丢句柄 ⇒ 进程
        // 先退时优雅 QUIC close 静默丢失（端口不释放）；托管口语义是「取消在途」而非「保证
        // 完成」，接不住这一步，故不入 ComponentScope。
        let mut close_fut = self.listener.close();
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        // shortcut: 首轮 poll 必完成（当前唯一生产实现 body 无 await）；将来若引入真实
        // await，须改走停机编排窗——此处打 ERROR 留痕，不做静默丢失。
        match close_fut.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(Ok(())) => {},
            std::task::Poll::Ready(Err(e)) => {
                crate::LOG
                    .error(format!("hysteria listener close failed addr={}: {e}", self.local));
            },
            std::task::Poll::Pending => {
                crate::LOG.error(format!(
                    "hysteria listener close pending after first poll addr={}: QUIC endpoint 未关闭（需停机编排窗）",
                    self.local
                ));
            },
        }
        Ok(())
    }
}

/// 实际拨号：解析配置 → TLS → QuinnHysteriaTransport → HysteriaClient → HysteriaConn。
async fn dial_hysteria(
    dest: &xray_common::net::destination::Destination,
    settings: &StreamSettings,
    sockopt: &xray_transport::sockopt::SocketOptions,
) -> io::Result<Box<dyn Connection>> {
    // 1. 解析 hysteriaSettings JSON
    let config = parse_hysteria_config(settings.transport_json.as_ref())?;

    // 2. TLS 配置
    let default_sni = dest.address().to_string();
    let tls_config = xray_tls::client_config::build_client_config(
        &settings.security,
        settings.security_json.as_ref(),
        &default_sni,
    )?;

    let tls_client_config = match tls_config {
        Some(c) => rustls::ClientConfig::clone(&c),
        None => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "hysteria requires TLS (streamSettings.security must be \"tls\" or \"reality\")",
            ));
        },
    };

    // 3. 构造 dest（hysteria 用 UDP，需从 TCP dest 转换）
    let dest_addr = resolve_dest_to_socket_addr(dest)?;
    let dial_dest = DialDestination { udp_addr: dest_addr, host: default_sni.clone() };
    // 4. 创建 transport + client
    let bind_addr: SocketAddr = "0.0.0.0:0".parse().map_err(|e: std::net::AddrParseError| {
        io::Error::other(format!("invalid bind addr: {e}"))
    })?;
    // UDP 掩码链（Go hysteria/dialer.go:170-175：`UdpmaskManager.
    // WrapPacketConnClient` 包装 pktConn 后再交给 quic.Transport.DialEarly；
    // 单条目 salamander/Gecko 走专用快路径，其余走通用链，GH #251）。
    let transport = QuinnHysteriaTransport::new(tls_client_config, bind_addr)?
        .with_sockopt(sockopt.clone())
        .with_obfs(crate::salamander_socket::parse_udp_obfs(settings.finalmask_json.as_ref())?);
    let quic_params = Arc::new(
        crate::quic_params::parse_quic_params(settings.finalmask_json.as_ref())?
            .unwrap_or_else(crate::quic_params::default_hysteria_quic_params),
    );
    let client = HysteriaClient::new(dial_dest, Arc::new(config), quic_params, Arc::new(transport));
    let target_addr = match dest.address() {
        xray_common::net::address::Address::Domain(host) => {
            xray_common::net::address::Address::new_domain(host)
        },
        xray_common::net::address::Address::IPv4(ip) => {
            xray_common::net::address::Address::IPv4(*ip)
        },
        xray_common::net::address::Address::IPv6(ip) => {
            xray_common::net::address::Address::IPv6(*ip)
        },
    };
    let conn = client
        .tcp(&target_addr, dest.port())
        .await
        .map_err(|e| io::Error::other(format!("hysteria dial failed: {e}")))?;

    Ok(Box::new(HysteriaConn::new(conn)))
}

/// 从 `hysteriaSettings` JSON 解析为 prost [`Config`]。
///
/// 接受的 JSON 字段：
/// - `auth`：鉴权 token
/// - `masqType`：伪装类型（proto3 JSON camelCase 兼容）
/// - `masquerade`：伪装配置嵌套对象（Go 用户配置形态，infra/conf transport_internet.go:498-510
///   `Masquerade` struct → :542-549 展开为 proto 扁平字段）
/// - `udpIdleTimeout`：UDP 空闲超时（秒）
///
/// `version` 不在接受面内：Go `transport/internet/hysteria/config.proto:10` 是
/// `reserved 1`，JSON 层校验归 `xray-conf` lint（Go `infra/conf` 语义）。
///
/// `None` 返回默认配置。
fn parse_hysteria_config(json: Option<&serde_json::Value>) -> io::Result<Config> {
    let Some(v) = json else {
        return Ok(crate::proto_config::default_config());
    };
    let Some(obj) = v.as_object() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "hysteriaSettings must be a JSON object",
        ));
    };

    let auth = obj.get("auth").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let masq_type = obj.get("masqType").and_then(|x| x.as_str()).unwrap_or("").to_string();
    // Go infra/conf HysteriaConfig.Build（transport_method.go:768-782）：0 或缺省
    // 一律落 60；非 0 时强制 [2,600]，越界硬错。此前 Rust 只做 `unwrap_or(60)`
    // ——显式 `0` 保留 0 秒、`1`/`700` 静默接受，两处都与 Go 相反（bd x0f0r）。
    let udp_idle_timeout = match obj.get("udpIdleTimeout") {
        None | Some(serde_json::Value::Null) => 60,
        Some(v) => {
            let n = v.as_i64().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "hysteriaSettings.udpIdleTimeout: expected an integer (seconds)",
                )
            })?;
            if n == 0 {
                60
            } else if !(2..=600).contains(&n) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("UdpIdleTimeout must be between 2 and 600, got {n}"),
                ));
            } else {
                n
            }
        },
    };
    let mut config = Config { auth, masq_type, udp_idle_timeout, ..Config::default() };
    if let Some(m) = obj.get("masquerade") {
        crate::proto_config::apply_masquerade_json(&mut config, m)?;
    }
    Ok(config)
}

/// 把 `Destination` 解析为 `SocketAddr`（hysteria 强制 UDP，需 IP:port）。
///
/// 域名地址返回 `InvalidInput` 错误（QUIC 要求 IP 地址）。
fn resolve_dest_to_socket_addr(
    dest: &xray_common::net::destination::Destination,
) -> io::Result<SocketAddr> {
    use xray_common::net::address::Address;
    let ip = match dest.address() {
        Address::IPv4(ip) => std::net::IpAddr::V4(*ip),
        Address::IPv6(ip) => std::net::IpAddr::V6(*ip),
        Address::Domain(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "hysteria requires IP address destination (domain not supported yet, needs DNS resolution)",
            ));
        },
    };
    Ok(SocketAddr::new(ip, dest.port().value()))
}

#[cfg(test)]
mod tests {
    use super::*;
    // QuicConn 仅测试消费（stub listener 的 impl 签名面）。
    use crate::conn::QuicConn;

    #[test]
    fn register_dialer_is_idempotent() {
        register_dialer().expect("first register ok");
        register_dialer().expect("second register ok (idempotent)");
    }

    /// bd upe1: "hysteria2" transport name (Go v2 streamSettings.network) must
    /// resolve to the same dialer/listener as "hysteria" so that
    /// `streamSettings.network="hysteria2"` doesn't hit `NotFound` at the
    /// transport registry.
    #[test]
    fn hysteria2_alias_registers_alongside_hysteria() {
        register_dialer().expect("dialer register");
        register_listener().expect("listener register");
        assert!(
            xray_transport::dialer::get_transport_dialer("hysteria").is_some(),
            "hysteria dialer must be registered"
        );
        assert!(
            xray_transport::dialer::get_transport_dialer("hysteria2").is_some(),
            "hysteria2 dialer alias must be registered"
        );
        assert!(
            xray_transport::listener_registry::get_transport_listener("hysteria").is_some(),
            "hysteria listener must be registered"
        );
        assert!(
            xray_transport::listener_registry::get_transport_listener("hysteria2").is_some(),
            "hysteria2 listener alias must be registered"
        );
    }

    #[test]
    fn parse_hysteria_config_none_returns_default() {
        let cfg = parse_hysteria_config(None).unwrap();
        assert_eq!(cfg.auth, "");
        assert_eq!(cfg.udp_idle_timeout, 60);
    }

    /// bd x0f0r：`udpIdleTimeout` 对齐 Go `HysteriaConfig.Build`
    /// （transport_method.go:768-777）——显式 0 落 60，非 0 强制 [2,600]。
    #[test]
    fn parse_hysteria_config_udp_idle_timeout_matches_go_bounds() {
        let parse = |json: &str| {
            let v: serde_json::Value = serde_json::from_str(json).unwrap();
            parse_hysteria_config(Some(&v))
        };
        assert_eq!(parse(r#"{"udpIdleTimeout":0}"#).unwrap().udp_idle_timeout, 60);
        assert_eq!(parse(r#"{"udpIdleTimeout":2}"#).unwrap().udp_idle_timeout, 2);
        assert_eq!(parse(r#"{"udpIdleTimeout":600}"#).unwrap().udp_idle_timeout, 600);
        for bad in
            [r#"{"udpIdleTimeout":1}"#, r#"{"udpIdleTimeout":601}"#, r#"{"udpIdleTimeout":-5}"#]
        {
            assert!(parse(bad).is_err(), "{bad} must be rejected (Go: between 2 and 600)");
        }
        assert!(parse(r#"{"udpIdleTimeout":"60"}"#).is_err(), "非整数必须硬错，不得静默回落");
    }

    #[test]
    fn parse_hysteria_config_basic_fields() {
        let v: serde_json::Value =
            serde_json::from_str(r#"{"auth":"my-token","udpIdleTimeout":120,"version":2}"#)
                .unwrap();
        let cfg = parse_hysteria_config(Some(&v)).unwrap();
        assert_eq!(cfg.auth, "my-token");
        assert_eq!(cfg.udp_idle_timeout, 120);
        // Go `hysteria/config.proto:10` 是 `reserved 1`：JSON `version` 不进 proto。
        // 仅 version 不同的两份配置必须产出同一个 proto（tag 1 永不写）。
        let v1: serde_json::Value =
            serde_json::from_str(r#"{"auth":"my-token","udpIdleTimeout":120,"version":1}"#)
                .unwrap();
        assert_eq!(cfg, parse_hysteria_config(Some(&v1)).unwrap());
    }

    #[test]
    fn parse_hysteria_config_non_object_returns_err() {
        let v: serde_json::Value = serde_json::from_str(r#""not-an-object""#).unwrap();
        let r = parse_hysteria_config(Some(&v));
        assert!(r.is_err());
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    /// masquerade 嵌套对象 → proto 扁平字段（Go infra/conf transport_internet.go:498-510
    /// + 542-549 展开）。四类形态各验一遍 + `MasqType::from_config` 回读等价。
    #[test]
    fn parse_hysteria_config_masquerade_object() {
        let v: serde_json::Value =
            serde_json::from_str(r#"{"auth":"t","masquerade":{"type":"file","dir":"/var/www"}}"#)
                .unwrap();
        let cfg = parse_hysteria_config(Some(&v)).unwrap();
        assert_eq!(cfg.masq_type, "file");
        assert_eq!(cfg.masq_file, "/var/www");
        assert_eq!(MasqType::from_config(&cfg).unwrap(), MasqType::File("/var/www".into()));

        let v: serde_json::Value = serde_json::from_str(
            r#"{"masquerade":{"type":"proxy","url":"https://e.com","rewriteHost":true,"insecure":true}}"#,
        )
        .unwrap();
        let cfg = parse_hysteria_config(Some(&v)).unwrap();
        assert!(cfg.masq_url_rewrite_host);
        assert!(cfg.masq_url_insecure);
        assert!(matches!(
            MasqType::from_config(&cfg).unwrap(),
            MasqType::Proxy { url, rewrite_host: true, insecure: true, .. } if url == "https://e.com"
        ));

        let v: serde_json::Value = serde_json::from_str(
            r#"{"masquerade":{"type":"string","content":"hi","headers":{"X-A":"1"},"statusCode":418}}"#,
        )
        .unwrap();
        let cfg = parse_hysteria_config(Some(&v)).unwrap();
        assert_eq!(cfg.masq_string, "hi");
        assert_eq!(cfg.masq_string_headers.get("X-A").unwrap(), "1");
        assert_eq!(cfg.masq_string_status_code, 418);
        assert!(matches!(
            MasqType::from_config(&cfg).unwrap(),
            MasqType::String { body, status_code: 418, .. } if body == "hi"
        ));
    }

    /// bd ba5nm：非法 statusCode 在 masq 构造期即拒——`listen_hysteria` 里
    /// `MasqType::from_config` 先于 `factory.listen`（bind）；proto 层只做 Go
    /// `int32` 解码校验（Go `Build` 同样不验 HTTP 范围）。
    #[test]
    fn invalid_masq_status_code_rejected_before_listen_bind() {
        let v: serde_json::Value = serde_json::from_str(
            r#"{"masquerade":{"type":"string","content":"hi","statusCode":1000}}"#,
        )
        .unwrap();
        let cfg = parse_hysteria_config(Some(&v)).unwrap();
        match MasqType::from_config(&cfg) {
            Err(e) => assert!(e.to_string().contains("status code 1000"), "got: {e}"),
            Ok(m) => panic!("statusCode 1000 必须在 bind 前拒，got: {m:?}"),
        }
    }

    /// 无 masquerade 键 → 字段保持默认（零行为变化）。
    #[test]
    fn parse_hysteria_config_no_masquerade_untouched() {
        let v: serde_json::Value = serde_json::from_str(r#"{"auth":"t"}"#).unwrap();
        let cfg = parse_hysteria_config(Some(&v)).unwrap();
        assert_eq!(cfg.masq_type, "");
        assert_eq!(MasqType::from_config(&cfg).unwrap(), MasqType::NotFound);
    }
    /// close() abort accept task → endpoint drop，新 QUIC 握手失败
    /// （票 4kjs 回归锚：修复前 close() 仅日志，endpoint 永远存活，connect 一直成功）。
    #[tokio::test]
    async fn close_rejects_new_connections() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });

        let settings = StreamSettings {
            protocol: "hysteria".into(),
            security: "tls".into(),
            ..Default::default()
        };
        let handler: ConnHandler = Arc::new(|_| {});
        let listener = listen_hysteria(
            "127.0.0.1:0".parse().unwrap(),
            settings,
            xray_transport::sockopt::SocketOptions::default(),
            handler,
        )
        .await
        .expect("listen_hysteria");
        let addr = listener.local_addr().unwrap();

        listener.close().unwrap();

        // quinn 客户端（h3 ALPN + allowInsecure + 1s idle）连接必须失败。
        let client_tls = xray_tls::client_config::build_client_config(
            "tls",
            Some(&serde_json::json!({"allowInsecure": true, "alpn": ["h3"]})),
            "127.0.0.1",
        )
        .unwrap()
        .expect("client tls config");
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(quinn::IdleTimeout::from(quinn::VarInt::from_u32(1_000))));
        let mut quic_cfg = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap(),
        ));
        quic_cfg.transport_config(Arc::new(transport));
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quic_cfg);

        let result = endpoint.connect(addr, "127.0.0.1").unwrap().await;
        assert!(result.is_err(), "post-close connect must fail");
        endpoint.close(0u32.into(), b"test done");
    }

    /// bd k5cr4：停机动作必须**就地跑完**——`close()` 返回时 QUIC endpoint close future
    /// 的 body 已执行（原实现 spawn 后立即丢句柄 ⇒ 进程先退时优雅 close 静默丢失）。
    #[tokio::test]
    async fn close_drives_quic_close_inline() {
        use std::{
            future::Future,
            pin::Pin,
            sync::atomic::{AtomicBool, Ordering},
        };

        struct FlagListener(Arc<AtomicBool>);

        impl HysteriaQuicListener for FlagListener {
            fn accept(
                &self,
            ) -> Pin<Box<dyn Future<Output = io::Result<Arc<dyn QuicConn>>> + Send>> {
                Box::pin(std::future::pending())
            }

            fn local_addr(&self) -> SocketAddr {
                "127.0.0.1:0".parse().expect("addr")
            }

            fn close(&self) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send>> {
                let flag = Arc::clone(&self.0);
                Box::pin(async move {
                    flag.store(true, Ordering::SeqCst);
                    Ok(())
                })
            }
        }

        let closed = Arc::new(AtomicBool::new(false));
        let listener = HysteriaTransportListener {
            local: "127.0.0.1:0".parse().expect("addr"),
            listener: Arc::new(FlagListener(Arc::clone(&closed))),
        };

        TransportListener::close(&listener).expect("close");
        // 不 await 任何 yield 点：close 返回时 body 必须已跑完（spawn 形态此处必红）。
        assert!(closed.load(Ordering::SeqCst), "close 返回时 QUIC close future 必须已执行完");
    }

    /// bd nc6qe 回归锚：`listen_hysteria` 单泵全链路——真实 h3 auth 客户端 dial +
    /// 认证后开 TCP request stream，认证流必须经 `on_new_conn` 桥到 `ConnHandler`
    /// （修前 server 侧回调是 no-op 死端、另有一路裸泵与 gated 泵竞态）。
    #[tokio::test]
    async fn listen_hysteria_authenticated_stream_reaches_handler() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        use crate::{
            dialer::{DialDestination, HysteriaTransport, QuicConfig},
            hysteria_transport::QuinnHysteriaTransport,
        };

        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });

        // 服务端显式自签证书（QUIC 握手必须有证书链——缺省配置即
        // "no server certificate chain resolved"，见 xray-tls no_certificates_fail_handshake）。
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let settings = StreamSettings {
            protocol: "hysteria".into(),
            security: "tls".into(),
            security_json: Some(serde_json::json!({
                "cert": cert.cert.pem(),
                "key": cert.key_pair.serialize_pem()
            })),
            transport_json: Some(serde_json::json!({"auth": "test-secret"})),
            ..Default::default()
        };
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Box<dyn Connection>>();
        let handler: ConnHandler = Arc::new(move |c| {
            let _ = tx.send(c);
        });
        let listener = listen_hysteria(
            "127.0.0.1:0".parse().unwrap(),
            settings,
            xray_transport::sockopt::SocketOptions::default(),
            handler,
        )
        .await
        .expect("listen_hysteria");
        let addr = listener.local_addr().unwrap();

        // client：allowInsecure 对默认自签证书；h3 auth 密码与服务端 config.auth 一致。
        let client_tls = xray_tls::client_config::build_client_config(
            "tls",
            Some(&serde_json::json!({"allowInsecure": true, "alpn": ["h3"]})),
            "127.0.0.1",
        )
        .unwrap()
        .expect("client tls config");
        let transport = Arc::new(
            QuinnHysteriaTransport::new(
                rustls::ClientConfig::clone(&client_tls),
                "0.0.0.0:0".parse().unwrap(),
            )
            .expect("transport"),
        );
        let dest = DialDestination { udp_addr: addr, host: "127.0.0.1".into() };
        let qc = QuicConfig::default_for_hysteria();
        let conn = transport
            .dial_and_authenticate(&dest, &qc, "test-secret", 0)
            .await
            .expect("dial + auth");

        let stream = transport.open_stream(&conn).await.expect("open_stream");
        // client=true：首写自动带 varint(FrameTypeTCPRequest) 前缀（生产 ClientInstance::tcp
        // 同款）。
        let isc =
            Arc::new(InterStreamConn::new(stream, conn.local_addr(), conn.remote_addr(), true));
        let payload = b"hello nc6qe!";
        isc.write(payload).await.expect("client write");

        let mut server_conn = tokio::time::timeout(std::time::Duration::from_secs(10), rx.recv())
            .await
            .expect("gated 泵认证后的流必须桥到 handler")
            .expect("channel open");
        let mut buf = vec![0u8; payload.len()];
        server_conn.read_exact(&mut buf).await.expect("server read");
        assert_eq!(&buf, payload, "server received client payload");
        server_conn.write_all(&buf).await.expect("server echo");
        let mut got = vec![0u8; payload.len()];
        isc.read(&mut got).await.expect("client read echo");
        assert_eq!(&got, payload, "echo roundtrip through listen_hysteria single-pump path");
        let _ = listener.close();
    }
}
