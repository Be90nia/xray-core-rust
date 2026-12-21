//! MASQUE 客户端拨号（Go `transport/internet/masque/dialer.go dialHTTP2` 直译）。
//!
//! 层序（规划 §5 B2.6，Go `dialHTTP2:182-191` 同款）：TCP → **finalmask（TCP 后、
//! TLS 前）** → TLS（指纹走 btls / 否则 rustls，同 splithttp/grpc 调用序）→
//! ALPN=h2 硬校验 → [`crate::h2::connect_h2`] → `crate::connect::establish`。
//!
//! 硬约束 `MASQUE-TLS-REQUIRED`：`security=tls` 必选。ALPN 载具选择按 Go
//! `usesHTTP2`：含 `h2` 且不含 `h3` → h2 路径；否则 → h3（QUIC）路径。
//!
//! `dial` 由聚合口 `xray_core::register::register_all_transports()` 包装成
//! [`xray_transport::dialer::TransportDialFn`] 注册（已接：`masque dialer` 键）。

use std::time::Duration;

use xray_common::net::destination::Destination;
use xray_transport::{
    connection::Connection,
    dialer::StreamSettings,
    finalmask::{shared_tcpmask_manager_from_json, wrap_conn_client_into_connection},
    sockopt::SocketOptions,
    system_dialer::dial_system,
};

use crate::{
    config::Config,
    connect::{ConnectIpSession, establish},
    error::{MasqueError, Result},
    h2::connect_h2,
};

/// TCP 拨号外层超时（对齐 grpc/system_dialer DEFAULT_DIAL_TIMEOUT 16s）。
const TCP_DIAL_TIMEOUT: Duration = Duration::from_secs(16);

/// 客户端拨号：建立 CONNECT-IP 隧道并完成地址协商（Go `Dial` h2 分支）。
///
/// `sockopt` 经共享 socket 工厂 [`dial_system`] 消费（Go `proxy/masque/client.go:258`
/// `dialer.Dial` = `internet.Dialer` → `DialSystem`）：绑定源地址/接口/mark/
/// sendThrough/缓冲策略在 connect 前后按其它出站同一条路径生效，MASQUE 不自建
/// socket 策略、也不静默丢弃配置。
pub async fn dial(
    dest: &Destination,
    sockopt: &SocketOptions,
    settings: &StreamSettings,
    config: &Config,
) -> Result<ConnectIpSession> {
    // MASQUE-TLS-REQUIRED：无 TLS 即硬错（Go dialHTTP2 前置 tlsConfig nil 检查）。
    if settings.security != "tls" {
        return Err(MasqueError::Protocol(format!(
            "masque: security must be \"tls\", got {:?}",
            settings.security
        )));
    }
    let security_json = settings.security_json.as_ref();

    let uses_h2 = uses_h2_alpn(security_json);

    let sni_owned = security_json
        .and_then(|v| v.get("serverName"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| dest.address().to_string());
    let base_tls = xray_tls::client_config::build_client_config("tls", security_json, &sni_owned)?
        .ok_or_else(|| MasqueError::Protocol("masque: TLS client config missing".into()))?;

    // 指纹解析（Go dialHTTP2:206 `tls.GetFingerprint`）。
    let fp_name = security_json
        .and_then(|v| v.as_object())
        .and_then(|m| m.get("fingerprint"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let fingerprint = if fp_name.is_empty() {
        None
    } else {
        Some(xray_tls::fingerprint::get_fingerprint(fp_name).map_err(|e| {
            MasqueError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("masque: invalid fingerprint: {e}"),
            ))
        })?)
    };

    // WARP 变体（Go dialer.go `useWarp`）：客户端证书恒挂；pin 由 WARP 自己的
    // SPKI 验证器执行（除非用户的 pcs/vcn/allowInsecure 已接管）。btls（指纹）路径
    // 拿不到 peer 证书 ⇒ 该组合 fail-visible 拒绝，不静默丢 pin。
    let warp = config.warp.as_ref();
    if warp.is_some() && fingerprint.is_some() {
        return Err(MasqueError::Protocol(
            "masque: \"warp\" can't be combined with \"fingerprint\": \
             the WARP endpoint key pin is verified by the rustls backend"
                .into(),
        ));
    }
    let tls_cfg = match warp {
        Some(w) => w.client_config(&base_tls, crate::warp::pin_required(security_json))?,
        None => base_tls,
    };
    let authority = resolve_authority(config, &sni_owned, dest.port().value());
    let authority =
        if warp.is_some() { crate::warp::cloudflare_authority(&authority) } else { authority };

    if !uses_h2 {
        // H3 载具（QUIC）：Go dialer h3 分支用 rustls 直连（不走 uTLS 指纹模板）。
        if fingerprint.is_some() {
            crate::LOG.warn("masque h3: tlsSettings.fingerprint ignored on QUIC stack");
        }
        let tls_h3 = (*tls_cfg).clone();
        let session =
            crate::h3::connect_h3(dest, sockopt, settings, config, tls_h3, &sni_owned, &authority)
                .await?;
        return establish(session, warp).await;
    }

    // finalmask 配置解析前移到网络拨号之前（R12 fail-visible：配置含 finalmask 而
    // 不合法 → 装配期即报，不烧一次 TCP 拨号才发现；空 manager = 恒等）。
    let tcpmask = shared_tcpmask_manager_from_json(settings.finalmask_json.as_ref())?;

    // TCP（16s 上限；域名前置/CDN 后端下 IP 直连极快，DNS hang 不得拖死拨号）。
    // 不经 transport 层的裸 `dial_client_tcp`：那条路无 sockopt 输入，会把出站
    // 配置的 socket 策略全部丢掉（GH #727）。
    let tcp = tokio::time::timeout(TCP_DIAL_TIMEOUT, dial_system(dest, sockopt)).await.map_err(
        |_| {
            MasqueError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "masque dial timeout",
            ))
        },
    )??;

    // finalmask 包装（TCP 后、TLS 前——首字节 = mask 头而非 TLS record）。
    let conn: Box<dyn Connection> = wrap_conn_client_into_connection(&tcpmask, tcp)?;

    // TLS（指纹走 btls 真实浏览器 ClientHello，否则 rustls——Go UClient/Client 同判）。
    // ALPN 硬校验在 Box 之前做：ConnInterface 实现挂在具体包装类型上
    // （Go dialHTTP2:226-230：协商非 h2 即断链）。
    let (negotiated, tls_stream): (String, Box<dyn Connection>) = match fingerprint {
        Some(fp) => {
            let c = xray_tls::utls::u_client(conn, &sni_owned, tls_cfg, fp, None, security_json)
                .await?;
            let n = xray_tls::ConnInterface::negotiated_protocol(&c).await;
            (n, Box::new(c))
        },
        None => {
            let c = xray_tls::utls::client(conn, &sni_owned, tls_cfg).await?;
            let n = xray_tls::ConnInterface::negotiated_protocol(&c).await;
            (n, Box::new(c))
        },
    };
    // Go dialHTTP2:191：WARP 下服务端可以协商空 ALPN（Cloudflare 不回 ALPN）。
    if negotiated != "h2" && !(warp.is_some() && negotiated.is_empty()) {
        return Err(MasqueError::Protocol(format!(
            "masque: the server negotiated \"{negotiated}\" instead of h2"
        )));
    }

    let session = connect_h2(tls_stream, config, &authority).await?;
    establish(session, warp).await
}

/// Go `usesHTTP2`：ALPN 含 h2 且不含 h3 → h2 载具；否则（h3 / mixed / 无 h2）→ h3
/// 载具。缺省 ALPN 与 tls config 构造器一致落 ["h2","http/1.1"]（h2 路径）。
pub(crate) fn uses_h2_alpn(security_json: Option<&serde_json::Value>) -> bool {
    let alpn: Vec<String> = security_json
        .and_then(|v| v.get("alpn"))
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
        .unwrap_or_else(|| vec!["h2".to_string(), "http/1.1".to_string()]);
    alpn.iter().any(|v| v == "h2") && !alpn.iter().any(|v| v == "h3")
}

/// 请求 `:authority`（Go `dialer.go authority`）：config.host 优先；否则 SNI
/// （剥括号）+ 非 443 端口带端口，IPv6 字面量补括号。
fn resolve_authority(config: &Config, server_name: &str, port: u16) -> String {
    if !config.host.is_empty() {
        return config.host.clone();
    }
    let host = server_name.trim_start_matches('[').trim_end_matches(']');
    if host.contains(':') {
        if port == 443 {
            return format!("[{host}]");
        }
        return format!("[{host}]:{port}");
    }
    if port == 443 { host.to_string() } else { format!("{host}:{port}") }
}

#[cfg(test)]
mod tests {
    use std::{future::Future, net::IpAddr, pin::Pin, sync::Arc, time::Duration};

    use bytes::Bytes;
    use http::{Request, Response};
    use http_body_util::Full;
    use hyper::{body::Incoming, ext::Protocol, service::service_fn};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use xray_common::net::{address::Address, destination::Destination, port::Port};
    use xray_transport::sockopt::SocketOptions;

    use super::*;
    use crate::connect::test_support::{echo_loop, test_config, udp_v4_packet};

    /// rcgen 自签证书（SAN localhost）→ (PEM 证书, PEM 私钥, DER)。
    fn make_cert() -> (String, String, Vec<u8>) {
        let params =
            rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("cert params");
        let key_pair = rcgen::KeyPair::generate().expect("keypair");
        let cert = params.self_signed(&key_pair).expect("self signed");
        (cert.pem(), key_pair.serialize_pem(), cert.der().to_vec())
    }

    /// h2 CONNECT-IP 回环服务端（自签 TLS → h2 → connect-ip 升级回声）。
    ///
    /// 返回值第二项 = 首个 TCP 连接的对端 IP：服务端侧观测点，用来定「socket 策略
    /// 是否落到实际 server socket」。
    async fn spawn_h2_loopback_server(
        cert_pem: &str,
        key_pem: &str,
    ) -> (std::net::SocketAddr, Arc<std::sync::Mutex<Option<IpAddr>>>) {
        let server_json = serde_json::json!({
            "certificates": [{ "certificate": cert_pem, "key": key_pem }],
            "alpn": ["h2"],
        });
        let server_cfg = xray_tls::server_config::build_server_config("tls", Some(&server_json))
            .expect("server config builds")
            .expect("server config present");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let peer_ip: Arc<std::sync::Mutex<Option<IpAddr>>> = Arc::default();
        let recorder = Arc::clone(&peer_ip);
        #[allow(
            clippy::disallowed_methods,
            reason = "测试基建 server accept 循环（spawn 三分类②），随用随弃"
        )]
        tokio::spawn(async move {
            loop {
                let Ok((tcp, peer)) = listener.accept().await else { break };
                let mut slot = peer_ip.lock().expect("peer lock");
                slot.get_or_insert(peer.ip());
                drop(slot);
                let sc = Arc::clone(&server_cfg);
                #[allow(
                    clippy::disallowed_methods,
                    reason = "测试基建 per-conn server 任务（spawn 三分类②）"
                )]
                tokio::spawn(async move {
                    let tls = xray_tls::utls::server(
                        xray_transport::connection::TcpConnection::new(tcp),
                        sc,
                    )
                    .await
                    .expect("server tls accept");
                    let mut builder =
                        hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                    let _ = builder
                        .http2()
                        .enable_connect_protocol()
                        .serve_connection_with_upgrades(
                            TokioIo::new(tls),
                            service_fn(|req: Request<Incoming>| async move {
                                let proto = req
                                    .extensions()
                                    .get::<Protocol>()
                                    .map_or_else(String::new, |p| p.as_str().to_string());
                                assert_eq!(proto, "connect-ip");
                                let upgrade = hyper::upgrade::on(req);
                                #[allow(
                                    clippy::disallowed_methods,
                                    reason = "测试基建 upgrade 回声任务（spawn 三分类②）"
                                )]
                                tokio::spawn(async move {
                                    if let Ok(io) = upgrade.await {
                                        echo_loop(
                                            io,
                                            crate::connect::test_support::ServerBehavior::Echo,
                                        )
                                        .await;
                                    }
                                });
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(200)
                                        .body(Full::new(Bytes::new()))
                                        .expect("static response"),
                                )
                            }),
                        )
                        .await;
                });
            }
        });
        (addr, recorder)
    }

    /// 探针拨号器：记录收到的 [`SocketOptions`]；`sockopt.mark == stop_mark` 的拨号
    /// 记录后直接返回哨兵错误（不让特权选项落到内核），其余委托默认实现
    /// （xray-proxy-ss `ProbeDialer` 同款；并发测试的拨号行为不变）。
    struct RecordingSystemDialer {
        seen: Arc<std::sync::Mutex<Vec<SocketOptions>>>,
        stop_mark: u32,
        inner: xray_transport::system_dialer::DefaultSystemDialer,
    }

    /// 探针短路哨兵：`dial` 的错误文案里必须能认出它，证明 Err 来自探针短路而非更早
    /// 的配置校验。
    const STOP_AFTER_RECORD: &str = "masque test: stop after record";

    impl xray_transport::system_dialer::SystemDialer for RecordingSystemDialer {
        fn dial<'a>(
            &'a self,
            src: Option<std::net::SocketAddr>,
            destination: &'a Destination,
            sockopt: &'a SocketOptions,
        ) -> Pin<Box<dyn Future<Output = std::io::Result<Box<dyn Connection>>> + Send + 'a>>
        {
            self.seen.lock().expect("seen lock").push(sockopt.clone());
            if sockopt.mark == self.stop_mark {
                return Box::pin(async move { Err(std::io::Error::other(STOP_AFTER_RECORD)) });
            }
            xray_transport::system_dialer::SystemDialer::dial(
                &self.inner,
                src,
                destination,
                sockopt,
            )
        }
    }

    /// GH #727 取证①：`streamSettings.sockopt` 必须原样交给共享 socket 工厂（Go
    /// `client.go:258` `dialer.Dial`），不是解析后丢弃。
    ///
    /// 不建真实 socket：SO_MARK 在无 CAP_NET_ADMIN 的 CI runner 上会 EPERM，所以探针在
    /// 记录后短路——断言的是工厂入参，特权选项不落内核，全平台可跑。
    #[tokio::test]
    async fn dial_hands_socket_options_to_shared_dialer() {
        use xray_transport::system_dialer::{DefaultSystemDialer, use_alternative_system_dialer};

        let settings = StreamSettings {
            protocol: "masque".into(),
            security: "tls".into(),
            security_json: Some(serde_json::json!({
                "serverName": "localhost",
                "alpn": ["h2"],
            })),
            ..StreamSettings::tcp()
        };
        // 目标无需可达（探针在 connect 前短路）；取一个刚释放的环回端口，保证
        // 走到真实 connect 的路径（修前形态）快速被拒而不是挂到拨号超时。
        let closed_port = {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind probe");
            probe.local_addr().expect("probe addr").port()
        };
        let dest =
            Destination::tcp(Address::ipv4(std::net::Ipv4Addr::LOCALHOST), Port::new(closed_port));

        let seen: Arc<std::sync::Mutex<Vec<SocketOptions>>> = Arc::default();
        use_alternative_system_dialer(Some(Box::new(RecordingSystemDialer {
            seen: Arc::clone(&seen),
            stop_mark: 0x2a,
            inner: DefaultSystemDialer::new(),
        })));
        let opts = SocketOptions {
            receive_buffer_size: 1 << 20,
            tcp_nodelay: false,
            mark: 0x2a,
            ..SocketOptions::default()
        };
        let err = dial(&dest, &opts, &settings, &test_config())
            .await
            .expect_err("探针在记录后必须短路返回 Err");
        use_alternative_system_dialer(None);

        let seen = seen.lock().expect("seen lock");
        assert!(
            seen.iter()
                .any(|o| o.receive_buffer_size == 1 << 20 && !o.tcp_nodelay && o.mark == 0x2a),
            "出站 sockopt 必须原样交给共享 socket 工厂，实收 {seen:?}"
        );
        drop(seen);
        assert!(err.to_string().contains(STOP_AFTER_RECORD), "Err 必须来自探针短路，实得 {err}");
    }

    /// GH #727 取证②：sendThrough 源地址必须真的落到 server socket——服务端 accept 时
    /// 观测对端 IP（127.0.0.2 ≠ OS 缺省源 127.0.0.1，有区分度）。
    ///
    /// 真实拨号只带非特权选项（`receiveBufferSize` / `tcpNoDelay` 不需要能力位）；
    /// SO_MARK 之类特权选项的取证见上一个用例。
    #[tokio::test]
    async fn dial_binds_send_through_source_on_server_socket() {
        use xray_transport::system_dialer::DIAL_SRC;

        let (cert_pem, key_pem, cert_der) = make_cert();
        let (addr, peer_ip) = spawn_h2_loopback_server(&cert_pem, &key_pem).await;
        let pin = xray_tls::pin::generate_cert_hash_hex(&cert_der);
        let settings = StreamSettings {
            protocol: "masque".into(),
            security: "tls".into(),
            security_json: Some(serde_json::json!({
                "serverName": "localhost",
                "alpn": ["h2"],
                "pinnedPeerCertSha256": pin,
            })),
            ..StreamSettings::tcp()
        };
        let dest =
            Destination::tcp(Address::ipv4(std::net::Ipv4Addr::LOCALHOST), Port::new(addr.port()));
        let opts = SocketOptions {
            receive_buffer_size: 1 << 20,
            tcp_nodelay: false,
            ..SocketOptions::default()
        };
        // 127.0.0.2 属 loopback /8；macOS/FreeBSD 的 lo0 只配 127.0.0.1（bind
        // AddrNotAvailable）→ 退化 127.0.0.1，与 `dial_system_binds_dial_src_as_source_ip`
        // 同修法。
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        let src: IpAddr = "127.0.0.1".parse().expect("src");
        #[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
        let src: IpAddr = "127.0.0.2".parse().expect("src");

        let mut session = DIAL_SRC
            .scope(Some(src), dial(&dest, &opts, &settings, &test_config()))
            .await
            .expect("dial over real TLS with sendThrough source");
        assert_eq!(
            *peer_ip.lock().expect("peer lock"),
            Some(src),
            "server socket 源地址必须 = sendThrough 配置（未生效即 OS 缺省 127.0.0.1）"
        );
        session.close();
    }

    /// 真 TCP + TLS(rustls, pin) + h2 + 胶囊全链路 e2e：finalmask(None)=恒等接线 +
    /// ALPN 硬校验 + establish 地址协商 + IP 包往返。
    #[tokio::test]
    async fn dial_tls_loopback_e2e() {
        let (cert_pem, key_pem, cert_der) = make_cert();
        let (addr, _peer) = spawn_h2_loopback_server(&cert_pem, &key_pem).await;

        let pin = xray_tls::pin::generate_cert_hash_hex(&cert_der);
        let settings = StreamSettings {
            protocol: "masque".into(),
            security: "tls".into(),
            security_json: Some(serde_json::json!({
                "serverName": "localhost",
                "alpn": ["h2"],
                "pinnedPeerCertSha256": pin,
            })),
            ..StreamSettings::tcp()
        };
        let dest =
            Destination::tcp(Address::ipv4(std::net::Ipv4Addr::LOCALHOST), Port::new(addr.port()));
        let mut session = dial(&dest, &SocketOptions::default(), &settings, &test_config())
            .await
            .expect("dial over real TLS");

        // establish：本端地址已协商（每族一个，非 0.0.0.0）。
        assert!(
            session.local_addrs().iter().any(|a| matches!(a, IpAddr::V4(v) if !v.is_unspecified())),
            "establish must surface a real v4 local addr, got {:?}",
            session.local_addrs()
        );

        // IP 包往返一例。
        let local4 = session
            .local_addrs()
            .iter()
            .find_map(|a| if let IpAddr::V4(v) = a { Some(v) } else { None })
            .expect("v4 local addr");
        let packet = udp_v4_packet(*local4, *local4, 64, b"e2e");
        let r = session.send_packet(&packet).await.expect("send");
        assert!(r.is_none(), "normal packet must not yield ICMP");
        let got = tokio::time::timeout(Duration::from_secs(5), session.recv_packet())
            .await
            .expect("recv within 5s")
            .expect("packet");
        assert_eq!(&got[20 + 8..], b"e2e");
        session.close();
    }

    /// MASQUE-TLS-REQUIRED：security ≠ tls 即硬错（不网络拨号）。
    #[tokio::test]
    async fn dial_rejects_non_tls_security() {
        let dest = Destination::tcp(Address::ipv4(std::net::Ipv4Addr::LOCALHOST), Port::new(1));
        let settings = StreamSettings {
            protocol: "masque".into(),
            security: "none".into(),
            ..StreamSettings::tcp()
        };
        let err = dial(&dest, &SocketOptions::default(), &settings, &test_config())
            .await
            .expect_err("non-tls must fail");
        assert!(err.to_string().contains("security must be"), "{err}");
    }

    /// Go `usesHTTP2` ALPN 载具选择矩阵：缺省/h2-only → h2；h3-only/mixed/缺 h2 → h3。
    #[test]
    fn alpn_selection_matches_go_uses_http2() {
        let cases: [(Option<serde_json::Value>, bool); 7] = [
            (None, true),
            (Some(serde_json::json!({"serverName": "localhost"})), true),
            (Some(serde_json::json!({"alpn": ["h2"]})), true),
            (Some(serde_json::json!({"alpn": ["h2", "http/1.1"]})), true),
            (Some(serde_json::json!({"alpn": ["h3"]})), false),
            (Some(serde_json::json!({"alpn": ["h2", "h3"]})), false),
            (Some(serde_json::json!({"alpn": ["http/1.1"]})), false),
        ];
        for (json, want) in cases {
            assert_eq!(uses_h2_alpn(json.as_ref()), want, "json={json:?}");
        }
    }

    /// finalmask 配置非法 → fail-visible（R12：不静默）。
    #[tokio::test]
    async fn dial_fail_visible_on_bad_finalmask() {
        let dest = Destination::tcp(Address::ipv4(std::net::Ipv4Addr::LOCALHOST), Port::new(1));
        let settings = StreamSettings {
            protocol: "masque".into(),
            security: "tls".into(),
            security_json: Some(serde_json::json!({
                "serverName": "localhost",
                "alpn": ["h2"],
            })),
            finalmask_json: Some(serde_json::json!({"tcp": [{"type": "noise"}]})),
            ..StreamSettings::tcp()
        };
        let err = dial(&dest, &SocketOptions::default(), &settings, &test_config())
            .await
            .expect_err("unknown tcp mask type must fail loudly");
        assert!(
            err.to_string().contains("unsupported tcp mask type"),
            "expected finalmask error, got {err}"
        );
    }

    /// WARP 形态 h2 环回服务端的句柄：要求客户端证书、断言 Cloudflare 头、以 bare
    /// DATAGRAM 回声。
    ///
    /// `frames` 记录 `(胶囊类型字节, 首载荷字节)`：首帧类型必须 0（DATAGRAM，无
    /// ADDRESS_REQUEST），首载荷字节必须 0x45（裸 IPv4，无 contextID 前缀）。
    struct WarpServer {
        port: u16,
        /// 服务端证书 SPKI（= 客户端 `warp.publicKey` 的 pin 目标）。
        server_spki: Vec<u8>,
        /// 服务端收到的客户端证书 SPKI。
        client_spki: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        /// 服务端收到的帧记录。
        frames: Arc<std::sync::Mutex<Vec<(u8, u8)>>>,
    }

    /// 起一个 WARP 形态的 h2 环回服务端（客户端证书校验 + bare DATAGRAM 回声）。
    async fn spawn_warp_server() -> WarpServer {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::rustls::{
            self, DistinguishedName,
            pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime},
            server::danger::{ClientCertVerified, ClientCertVerifier},
        };

        /// 记录客户端证书 SPKI 并恒通过（Go `tls.RequireAnyClientCert` 同款）。
        #[derive(Debug)]
        struct RecordingClientVerifier {
            provider: Arc<rustls::crypto::CryptoProvider>,
            seen: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        }
        impl ClientCertVerifier for RecordingClientVerifier {
            fn root_hint_subjects(&self) -> &[DistinguishedName] {
                &[]
            }

            fn verify_client_cert(
                &self,
                end_entity: &CertificateDer<'_>,
                _intermediates: &[CertificateDer<'_>],
                _now: UnixTime,
            ) -> std::result::Result<ClientCertVerified, rustls::Error> {
                let spki = crate::warp::subject_public_key_info(end_entity.as_ref())
                    .ok_or_else(|| rustls::Error::General("client cert without SPKI".into()))?;
                self.seen.lock().expect("lock").push(spki.to_vec());
                Ok(ClientCertVerified::assertion())
            }

            fn verify_tls12_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &rustls::DigitallySignedStruct,
            ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                rustls::crypto::verify_tls12_signature(
                    message,
                    cert,
                    dss,
                    &self.provider.signature_verification_algorithms,
                )
            }

            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &rustls::DigitallySignedStruct,
            ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                rustls::crypto::verify_tls13_signature(
                    message,
                    cert,
                    dss,
                    &self.provider.signature_verification_algorithms,
                )
            }

            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                self.provider.signature_verification_algorithms.supported_schemes()
            }
        }

        let server_key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("server key");
        let server_params =
            rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("params");
        let server_cert = server_params.self_signed(&server_key).expect("self signed");
        let server_spki = server_key.public_key_der();

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let seen: Arc<std::sync::Mutex<Vec<Vec<u8>>>> = Arc::default();
        let mut server_cfg = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_client_cert_verifier(Arc::new(RecordingClientVerifier {
                provider,
                seen: Arc::clone(&seen),
            }))
            .with_single_cert(
                vec![CertificateDer::from(server_cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
            )
            .expect("server config");
        server_cfg.alpn_protocols = vec![b"h2".to_vec()];
        // 服务端公钥（WARP pin 的对端）= 客户端 `warp.publicKey` 配置值。
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
        let frames: Arc<std::sync::Mutex<Vec<(u8, u8)>>> = Arc::default();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let frames_srv = Arc::clone(&frames);
        #[allow(
            clippy::disallowed_methods,
            reason = "测试基建 server accept 循环（spawn 三分类②），随用随弃"
        )]
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else { break };
                let acceptor = acceptor.clone();
                let frames = Arc::clone(&frames_srv);
                #[allow(
                    clippy::disallowed_methods,
                    reason = "测试基建 per-conn server 任务（spawn 三分类②）"
                )]
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else { return };
                    let mut builder =
                        hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                    let _ = builder
                        .http2()
                        .enable_connect_protocol()
                        .serve_connection_with_upgrades(
                            TokioIo::new(tls),
                            service_fn(move |req: Request<Incoming>| {
                                let frames = Arc::clone(&frames);
                                async move {
                                    // WARP 形态断言（Go warp_test.go:302-306 同项）。
                                    assert_eq!(req.method(), http::Method::CONNECT);
                                    assert_eq!(
                                        req.uri().authority().map(http::uri::Authority::as_str),
                                        Some("cloudflareaccess.com:443")
                                    );
                                    // 普通 CONNECT 不带 `:path`/`:scheme`（RFC 9113 §8.5）——
                                    // Go 的 http2 客户端同判（TestDialWarpHTTP2 不查 path）。
                                    assert!(
                                        req.uri().path().is_empty(),
                                        "plain CONNECT must not carry :path, got {:?}",
                                        req.uri().path()
                                    );
                                    assert_eq!(
                                        req.headers()
                                            .get("cf-connect-proto")
                                            .and_then(|v| v.to_str().ok()),
                                        Some("cf-connect-ip")
                                    );
                                    assert_eq!(
                                        req.headers()
                                            .get("pq-enabled")
                                            .and_then(|v| v.to_str().ok()),
                                        Some("false")
                                    );
                                    assert!(
                                        req.headers().get("capsule-protocol").is_none(),
                                        "WARP 形态不得带 Capsule-Protocol"
                                    );
                                    assert!(
                                        req.extensions().get::<Protocol>().is_none(),
                                        "WARP 形态不得带 :protocol"
                                    );
                                    let upgrade = hyper::upgrade::on(req);
                                    #[allow(
                                        clippy::disallowed_methods,
                                        reason = "测试基建 upgrade 回声任务（spawn 三分类②）"
                                    )]
                                    tokio::spawn(async move {
                                        let Ok(io) = upgrade.await else { return };
                                        let mut io = TokioIo::new(io);
                                        let mut hdr = [0u8; 2];
                                        loop {
                                            if io.read_exact(&mut hdr).await.is_err() {
                                                return;
                                            }
                                            let mut payload = vec![0u8; usize::from(hdr[1])];
                                            if io.read_exact(&mut payload).await.is_err() {
                                                return;
                                            }
                                            frames.lock().expect("lock").push((hdr[0], payload[0]));
                                            if io.write_all(&hdr).await.is_err()
                                                || io.write_all(&payload).await.is_err()
                                                || io.flush().await.is_err()
                                            {
                                                return;
                                            }
                                        }
                                    });
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(200)
                                            .body(Full::new(Bytes::new()))
                                            .expect("static response"),
                                    )
                                }
                            }),
                        )
                        .await;
                });
            }
        });
        WarpServer { port, server_spki, client_spki: seen, frames }
    }

    /// WARP 变体全链路：`masqueSettings.warp` 解析 → 客户端证书 + 端点公钥 pin +
    /// Cloudflare 头 + 静态地址（无 ADDRESS_REQUEST）+ bare DATAGRAM 收发。
    #[tokio::test]
    async fn dial_warp_loopback_e2e() {
        use base64::Engine as _;
        let server = spawn_warp_server().await;
        let client_key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("client key");

        let masque_cfg = Config::from_json(Some(&serde_json::json!({
            "warp": {
                "privateKey": base64::engine::general_purpose::STANDARD
                    .encode(client_key.serialize_der()),
                "publicKey": base64::engine::general_purpose::STANDARD
                    .encode(&server.server_spki),
                "address": ["172.16.0.2", "fd01::1"],
            }
        })))
        .expect("warp settings must parse");
        assert!(masque_cfg.warp.is_some());
        assert_eq!(masque_cfg.host, crate::warp::WARP_HOST);
        assert_eq!(masque_cfg.path, crate::warp::WARP_PATH);

        let settings = StreamSettings {
            protocol: "masque".into(),
            security: "tls".into(),
            security_json: Some(serde_json::json!({
                "serverName": "localhost",
                "alpn": ["h2"],
            })),
            ..StreamSettings::tcp()
        };
        let dest =
            Destination::tcp(Address::ipv4(std::net::Ipv4Addr::LOCALHOST), Port::new(server.port));
        let mut session = dial(&dest, &SocketOptions::default(), &settings, &masque_cfg)
            .await
            .expect("warp dial over real TLS");

        // 静态地址（Go establish 的 WARP 分支；无 ADDRESS_REQUEST）。
        let local: Vec<IpAddr> = session.local_addrs().to_vec();
        assert_eq!(
            local,
            vec![
                "172.16.0.2".parse::<IpAddr>().expect("v4"),
                "fd01::1".parse::<IpAddr>().expect("v6"),
            ]
        );

        // 客户端证书确实是 WARP 私钥那张（服务端 SPKI 记录核对）。
        let seen = server.client_spki.lock().expect("lock").clone();
        assert_eq!(seen.len(), 1, "server must receive exactly one client cert");
        assert_eq!(seen[0], client_key.public_key_der());

        // bare DATAGRAM 往返。
        let local4 = std::net::Ipv4Addr::new(172, 16, 0, 2);
        let packet = udp_v4_packet(local4, local4, 64, b"warp");
        assert!(session.send_packet(&packet).await.expect("send").is_none());
        let got = tokio::time::timeout(Duration::from_secs(5), session.recv_packet())
            .await
            .expect("recv within 5s")
            .expect("packet");
        assert_eq!(&got[20 + 8..], b"warp");

        // 帧记录：首帧 = DATAGRAM(0) + 裸 IPv4(0x45)；无 ADDRESS_REQUEST。
        let frames = server.frames.lock().expect("lock").clone();
        assert_eq!(frames, vec![(0u8, 0x45u8)], "no ADDRESS_REQUEST, bare IPv4 payload");
        session.close();
    }

    /// 端点公钥不匹配 ⇒ 握手期 Err（Go `TestDialWarpRejectedKey`）。
    #[tokio::test]
    async fn dial_warp_rejects_mismatched_public_key() {
        use base64::Engine as _;
        let server = spawn_warp_server().await;
        let client_key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("client key");
        let other_key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("other key");
        let masque_cfg = Config::from_json(Some(&serde_json::json!({
            "warp": {
                "privateKey": base64::engine::general_purpose::STANDARD
                    .encode(client_key.serialize_der()),
                "publicKey": base64::engine::general_purpose::STANDARD
                    .encode(other_key.public_key_der()),
                "address": ["172.16.0.2"],
            }
        })))
        .expect("warp settings must parse");
        let settings = StreamSettings {
            protocol: "masque".into(),
            security: "tls".into(),
            security_json: Some(serde_json::json!({
                "serverName": "localhost",
                "alpn": ["h2"],
            })),
            ..StreamSettings::tcp()
        };
        let dest =
            Destination::tcp(Address::ipv4(std::net::Ipv4Addr::LOCALHOST), Port::new(server.port));
        let err = dial(&dest, &SocketOptions::default(), &settings, &masque_cfg)
            .await
            .expect_err("mismatched warp publicKey must be rejected");
        assert!(
            err.to_string().contains("doesn't match \"publicKey\""),
            "expected WARP pin error, got {err}"
        );
    }
}
