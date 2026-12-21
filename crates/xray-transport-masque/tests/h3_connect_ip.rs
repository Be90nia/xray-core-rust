//! H3（QUIC）CONNECT-IP 端到端：h3-only / mixed ALPN / auth / route / close。
#![allow(clippy::disallowed_methods)]

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use xray_common::net::{address::Address, destination::Destination, port::Port};
use xray_transport::{
    dialer::StreamSettings, listener_registry::TransportListener, sockopt::SocketOptions,
};
use xray_transport_masque::{
    capsule::{AssignedAddress, IpPrefix, IpRoute},
    config::Config,
    connect::{ConnectIpSession, MIN_PACKET_SIZE},
    hub::{self, GateDeny, GateGrant, RequestMeta, ServerConn, TunnelAcceptor, TunnelGate},
};

struct EchoServer {
    _tmp: std::path::PathBuf,
    listener: Box<dyn TransportListener>,
    pin: String,
    port: u16,
}

impl Drop for EchoServer {
    fn drop(&mut self) {
        let _ = self.listener.close();
        let _ = std::fs::remove_dir_all(&self._tmp);
    }
}

fn make_cert_files(tag: &str) -> (std::path::PathBuf, String, String, String) {
    let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("params");
    let key = rcgen::KeyPair::generate().expect("key");
    let cert = params.self_signed(&key).expect("cert");
    let pin = xray_tls::pin::generate_cert_hash_hex(cert.der());
    let tmp = std::env::temp_dir().join(format!("masque-h3-test-{}-{}", std::process::id(), tag));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let cert_path = tmp.join("cert.pem");
    let key_path = tmp.join("key.pem");
    std::fs::write(&cert_path, cert.pem()).expect("write cert");
    std::fs::write(&key_path, key.serialize_pem()).expect("write key");
    (tmp, pin, cert_path.display().to_string(), key_path.display().to_string())
}

fn server_settings(alpn: &[&str], cert: &str, key: &str) -> StreamSettings {
    StreamSettings {
        protocol: "masque".into(),
        security: "tls".into(),
        security_json: Some(serde_json::json!({
            "alpn": alpn,
            "certificates": [{ "certificateFile": cert, "keyFile": key }],
        })),
        ..StreamSettings::tcp()
    }
}

fn client_settings(alpn: &[&str], pin: &str) -> StreamSettings {
    StreamSettings {
        protocol: "masque".into(),
        security: "tls".into(),
        security_json: Some(serde_json::json!({
            "serverName": "localhost",
            "alpn": alpn,
            "pinnedPeerCertSha256": pin,
        })),
        ..StreamSettings::tcp()
    }
}

fn basic_gate() -> TunnelGate {
    Arc::new(|meta: &RequestMeta| {
        if meta.auth_user.as_deref() == Some("busy@example.com") {
            return Err(GateDeny::Unavailable);
        }
        let ok = meta.auth_user.as_deref() == Some("user@example.com")
            && meta.auth_pass.as_deref() == Some("pw");
        if ok {
            Ok(GateGrant {
                email: "user@example.com".into(),
                level: 0,
                extra: Some(Arc::new((vec![
                    IpAddr::V4(Ipv4Addr::new(198, 18, 0, 10)),
                    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                ],)) as Arc<dyn std::any::Any + Send + Sync>),
            })
        } else {
            Err(GateDeny::Auth)
        }
    })
}

fn config_for(auth: bool) -> Config {
    config_for_user(if auth { Some("user@example.com") } else { None })
}

fn config_for_user(user: Option<&str>) -> Config {
    let mut v = serde_json::Map::new();
    if let Some(user) = user {
        v.insert("user".into(), serde_json::json!(user));
        v.insert("pass".into(), serde_json::json!("pw"));
    }
    Config::from_json(Some(&serde_json::Value::Object(v))).expect("config")
}

fn udp_v4_packet(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 20 + 8 + payload.len()];
    p[0] = 0x45;
    let total = p.len() as u16;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    p[20..22].copy_from_slice(&12345u16.to_be_bytes());
    p[22..24].copy_from_slice(&53u16.to_be_bytes());
    p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p[28..].copy_from_slice(payload);
    p
}

fn echo_reply(pkt: &[u8]) -> Vec<u8> {
    let mut r = pkt.to_vec();
    if r.len() >= 20 && r[0] >> 4 == 4 {
        let src: [u8; 4] = r[12..16].try_into().expect("src");
        let dst: [u8; 4] = r[16..20].try_into().expect("dst");
        if r.len() >= 28 && &r[28..] == b"via-route" {
            r[16..20].copy_from_slice(&[10, 9, 8, 7]);
            r[12..16].copy_from_slice(&[10, 0, 0, 1]);
            r[8] = 64;
        } else {
            r[12..16].copy_from_slice(&dst);
            r[16..20].copy_from_slice(&src);
            r[8] = 64;
        }
    }
    r
}

struct EchoAcceptor {
    assigned: Vec<IpAddr>,
}

impl TunnelAcceptor for EchoAcceptor {
    fn add_tunnel(&self, conn: ServerConn) {
        let addrs = self.assigned.clone();
        tokio::spawn(async move {
            let stream = match conn.accept().await {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("[echo-h3] accept failed: {e}");
                    return;
                },
            };
            let mut session = stream.into_session();
            let mut writer = match session.writer() {
                Ok(w) => w,
                Err(e) => {
                    eprintln!("[echo-h3] writer failed: {e}");
                    return;
                },
            };
            let prefixes: Vec<IpPrefix> = addrs
                .iter()
                .map(|a| IpPrefix { addr: *a, prefix_len: if a.is_ipv4() { 32 } else { 128 } })
                .collect();
            if let Err(e) = writer.assign_addresses(&prefixes) {
                eprintln!("[echo-h3] assign failed: {e}");
                return;
            }
            let routes = [
                IpRoute {
                    start_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    end_ip: IpAddr::V4(Ipv4Addr::BROADCAST),
                    ip_protocol: 0,
                },
                IpRoute {
                    start_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    end_ip: IpAddr::V6(Ipv6Addr::new(
                        0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
                    )),
                    ip_protocol: 0,
                },
            ];
            let _ = writer.advertise_route(&routes);
            let mut request_rx = session.take_request_rx();
            loop {
                tokio::select! {
                    pkt = session.recv_packet() => match pkt {
                        Ok(p) => {
                            let reply = echo_reply(&p);
                            if writer.send_packet(&reply).await.is_err() { break; }
                        }
                        Err(_) => break,
                    },
                    req = async {
                        match request_rx.as_mut() {
                            Some(rx) => rx.recv().await,
                            None => std::future::pending().await,
                        }
                    } => match req {
                        Some(entries) => {
                            let assigned: Vec<AssignedAddress> = entries
                                .iter()
                                .map(|e| {
                                    let addr = if e.prefix.addr.is_ipv4() {
                                        addrs.iter().find(|a| a.is_ipv4()).copied()
                                    } else {
                                        addrs.iter().find(|a| a.is_ipv6()).copied()
                                    };
                                    AssignedAddress {
                                        request_id: e.request_id,
                                        prefix: match addr {
                                            Some(a) => IpPrefix {
                                                addr: a,
                                                prefix_len: if a.is_ipv4() { 32 } else { 128 },
                                            },
                                            None => e.prefix.clone(),
                                        },
                                    }
                                })
                                .collect();
                            if writer.respond_assignments(assigned).is_err() { break; }
                        }
                        None => break,
                    },
                }
            }
        });
    }
}

async fn spawn_server(alpn: &[&str], gate: TunnelGate, tag: &str) -> EchoServer {
    spawn_server_cfg(alpn, gate, tag, None).await
}

async fn spawn_server_cfg(
    alpn: &[&str],
    gate: TunnelGate,
    tag: &str,
    finalmask: Option<serde_json::Value>,
) -> EchoServer {
    let (tmp, pin, cert, key) = make_cert_files(tag);
    let mut settings = server_settings(alpn, &cert, &key);
    if let Some(fm) = finalmask {
        settings.finalmask_json = Some(fm);
    }
    let assigned = vec![
        IpAddr::V4(Ipv4Addr::new(198, 18, 0, 10)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
    ];
    let acceptor: Arc<dyn TunnelAcceptor> = Arc::new(EchoAcceptor { assigned: assigned.clone() });
    // mixed ALPN 需要 TCP/UDP 同端口：先取一个空端口（短窗口竞态可忽略）。
    let addr = if alpn.contains(&"h2") && alpn.contains(&"h3") {
        let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("probe");
        let port = probe.local_addr().expect("probe addr").port();
        drop(probe);
        SocketAddr::from(([127, 0, 0, 1], port))
    } else {
        SocketAddr::from(([127, 0, 0, 1], 0))
    };
    let listener = hub::listen_masque(addr, &settings, &SocketOptions::default(), gate, acceptor)
        .await
        .expect("listen masque");
    let port = listener.local_addr().expect("local addr").port();
    EchoServer { _tmp: tmp, listener, pin, port }
}

async fn dial_client(
    server: &EchoServer,
    alpn: &[&str],
    config: Config,
) -> xray_transport_masque::error::Result<ConnectIpSession> {
    let dest = Destination::new(
        Address::ipv4(Ipv4Addr::LOCALHOST),
        Port::new(server.port),
        xray_common::net::network::Network::UDP,
    );
    xray_transport_masque::dialer::dial(
        &dest,
        &SocketOptions::default(),
        &client_settings(alpn, &server.pin),
        &config,
    )
    .await
}

async fn assert_roundtrip(session: &mut ConnectIpSession) {
    let local4 = session
        .local_addrs()
        .iter()
        .find_map(|a| match a {
            IpAddr::V4(v) => Some(*v),
            _ => None,
        })
        .expect("assigned v4");
    assert_eq!(local4, Ipv4Addr::new(198, 18, 0, 10));
    let packet = udp_v4_packet(local4, local4, b"echo-h3");
    assert!(session.send_packet(&packet).await.expect("send").is_none());
    let got = tokio::time::timeout(Duration::from_secs(5), session.recv_packet())
        .await
        .expect("recv timeout")
        .expect("recv packet");
    assert_eq!(&got[28..], b"echo-h3");
    assert_eq!(got[12..16], packet[16..20], "echo swaps src/dst");
    assert_eq!(got[16..20], packet[12..16]);
}

#[tokio::test]
async fn h3_only_connect_ip_assign_echo_route_and_mtu() {
    let server = spawn_server(&["h3"], basic_gate(), "h3only").await;
    let mut session = dial_client(&server, &["h3"], config_for(true)).await.expect("h3 dial");
    assert!(
        session.max_packet_size() >= MIN_PACKET_SIZE,
        "H3 datagram budget {} must satisfy MinPacketSize",
        session.max_packet_size()
    );
    assert_roundtrip(&mut session).await;

    // route advertisement：服务端回包 dst 在通告路由 10/8 内（非本端分配）→ 客户端放行。
    let local4 = Ipv4Addr::new(198, 18, 0, 10);
    let packet = udp_v4_packet(local4, local4, b"via-route");
    assert!(session.send_packet(&packet).await.expect("send route").is_none());
    let got = tokio::time::timeout(Duration::from_secs(5), session.recv_packet())
        .await
        .expect("recv route timeout")
        .expect("route packet");
    assert_eq!(&got[16..20], &[10, 9, 8, 7], "route dst packet accepted");
    assert_eq!(&got[28..], b"via-route");

    // 超 MTU：send_packet 产出 ICMPv4 packet-too-big 回灌。
    let big = udp_v4_packet(local4, local4, &vec![0xABu8; 2000]);
    let icmp = session.send_packet(&big).await.expect("send big").expect("icmp ptb");
    assert_eq!(icmp[9], 1, "ICMPv4 outer proto");
    assert_eq!(icmp[20], 3, "DestUnreachable");
    assert_eq!(icmp[21], 4, "fragmentation needed");
    session.close();
}

#[tokio::test]
async fn h3_udp_finalmask_and_quic_params_roundtrip() {
    let fm = serde_json::json!({
        "udp": [{ "type": "salamander", "settings": { "password": "h3-unit-pass" } }],
        "quicParams": {
            "congestion": "bbr",
            "bbrProfile": "standard",
            "maxIdleTimeout": 30,
            "keepAlivePeriod": 10,
            "maxIncomingStreams": 8,
        },
    });
    let server = spawn_server_cfg(&["h3"], basic_gate(), "h3-udp-mask", Some(fm.clone())).await;
    let dest = Destination::new(
        Address::ipv4(Ipv4Addr::LOCALHOST),
        Port::new(server.port),
        xray_common::net::network::Network::UDP,
    );
    let mut settings = client_settings(&["h3"], &server.pin);
    settings.finalmask_json = Some(fm);
    let opts = SocketOptions { receive_buffer_size: 1 << 20, ..SocketOptions::default() };
    let mut session =
        xray_transport_masque::dialer::dial(&dest, &opts, &settings, &config_for(true))
            .await
            .expect("h3 dial through UDP finalmask + quicParams");
    assert_roundtrip(&mut session).await;
    session.close();
}

#[tokio::test]
async fn mixed_alpn_serves_both_h2_and_h3_clients() {
    let server = spawn_server(&["h2", "h3"], basic_gate(), "mixed").await;
    let mut h3 = dial_client(&server, &["h3"], config_for(true)).await.expect("h3 dial on mixed");
    assert_roundtrip(&mut h3).await;
    let mut h2 = dial_client(&server, &["h2"], config_for(true)).await.expect("h2 dial on mixed");
    assert_roundtrip(&mut h2).await;
    h3.close();
    h2.close();
}

#[tokio::test]
async fn h3_auth_and_path_rejections() {
    let server = spawn_server(&["h3"], basic_gate(), "errors").await;
    let err =
        dial_client(&server, &["h3"], config_for(false)).await.expect_err("missing auth must fail");
    assert!(err.to_string().contains("401"), "expected 401 rejection, got {err}");

    let err = dial_client(&server, &["h3"], config_for_user(Some("busy@example.com")))
        .await
        .expect_err("gate unavailable must fail");
    assert!(err.to_string().contains("503"), "expected 503 rejection, got {err}");

    let mut cfg = config_for(true);
    cfg.path = "/wrong-path".into();
    let err = dial_client(&server, &["h3"], cfg).await.expect_err("bad path must fail");
    assert!(err.to_string().contains("404"), "expected 404 rejection, got {err}");
}

#[tokio::test]
async fn h3_invalid_alpn_selection_fails_fast() {
    // h2-only 服务端：h3-only 客户端不应误走 h2；h3 客户端尝试连接（UDP 未监听）→ Err。
    let server = spawn_server(&["h2"], basic_gate(), "invalid-h2only").await;
    let r = tokio::time::timeout(
        Duration::from_secs(5),
        dial_client(&server, &["h3"], config_for(true)),
    )
    .await;
    match r {
        Ok(Err(_)) | Err(_) => {},
        Ok(Ok(_)) => panic!("h3 client must not connect to h2-only server"),
    }

    // h3-only 服务端：h2-only 客户端 TCP 连接同样必须失败。
    let server3 = spawn_server(&["h3"], basic_gate(), "invalid-h3only").await;
    let r = tokio::time::timeout(
        Duration::from_secs(5),
        dial_client(&server3, &["h2"], config_for(true)),
    )
    .await;
    match r {
        Ok(Err(_)) | Err(_) => {},
        Ok(Ok(_)) => panic!("h2 client must not connect to h3-only server"),
    }

    // 真 TLS ALPN 失配：服务端只报 h3，h2-only 客户端必须在握手期失败。
    let (tmp, pin, cert, key) = make_cert_files("alpn-mismatch");
    let tls_server = xray_tls::server_config::build_server_config(
        "tls",
        Some(&serde_json::json!({
            "alpn": ["h3"],
            "certificates": [{ "certificateFile": cert, "keyFile": key }],
        })),
    )
    .expect("server config")
    .expect("tls config");
    let acceptor = tokio_rustls::TlsAcceptor::from(tls_server);
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = tcp.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((sock, _)) = tcp.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let _ = acceptor.accept(sock).await;
            });
        }
    });
    let dest = Destination::new(
        Address::ipv4(Ipv4Addr::LOCALHOST),
        Port::new(port),
        xray_common::net::network::Network::TCP,
    );
    let err = xray_transport_masque::dialer::dial(
        &dest,
        &SocketOptions::default(),
        &client_settings(&["h2"], &pin),
        &config_for(true),
    )
    .await
    .expect_err("ALPN h2-only client must fail against h3-only TLS server");
    let text = err.to_string().to_lowercase();
    assert!(
        text.contains("alpn") || text.contains("protocol") || text.contains("handshake"),
        "expected ALPN/TLS handshake failure, got {err}"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn h3_close_one_tunnel_leaves_other_active_and_listener_shutdown_closes() {
    let server = spawn_server(&["h3"], basic_gate(), "close").await;
    let mut s1 = dial_client(&server, &["h3"], config_for(true)).await.expect("s1");
    let mut s2 = dial_client(&server, &["h3"], config_for(true)).await.expect("s2");
    assert_roundtrip(&mut s1).await;
    assert_roundtrip(&mut s2).await;
    s1.close();
    // s2 仍可用（独立流/独立连接，stream-local 关闭不毒化）。
    assert_roundtrip(&mut s2).await;
    // listener.close 关闭 H3 endpoint → 活跃隧道的会话读侧应终止（不挂死）。
    server.listener.close().expect("listener close");
    let res = tokio::time::timeout(Duration::from_secs(5), s2.recv_packet()).await;
    match res {
        Err(_) => panic!("listener close must terminate active h3 tunnel, not hang"),
        Ok(Err(_)) => {},
        Ok(Ok(_)) => {
            // 缓冲中可能有回声包；排空后再等一次必须是 Err。
            let res2 = tokio::time::timeout(Duration::from_secs(5), s2.recv_packet()).await;
            match res2 {
                Err(_) => panic!("active h3 tunnel must terminate after listener close"),
                Ok(Ok(_)) => panic!("unexpected packet after listener close"),
                Ok(Err(_)) => {},
            }
        },
    }
    s2.close();
}
