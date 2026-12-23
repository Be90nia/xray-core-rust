//! GH #396 / bd inv04 剩余类型测试：每个新增 proxy config 与 finalmask / transport
//! 网络名走共享解码入口（`built_inbound_from_proto` / `built_outbound_from_proto` /
//! `stream_config_to_json`）的 roundtrip 与失败语义。

use serde_json::{Value, json};
use xray_proto::xray::{
    app::proxyman::ReceiverConfig,
    common::{
        geodata::{
            Cidr, CidrRule, Domain, DomainRule, domain::Type as DomainType,
            domain_rule::Value as DomainRuleValue, ip_rule::Value as IpRuleValue,
        },
        net::{IpOrDomain, Network, PortList, PortRange, ip_or_domain::Address},
        protocol::{ServerEndpoint, User},
        serial::TypedMessage,
    },
    core::{InboundHandlerConfig, OutboundHandlerConfig},
    proxy::{dns, hysteria, masque, shadowsocks, shadowsocks_2022, tun, wireguard},
    transport::internet::{QuicParams, StreamConfig, TransportConfig, finalmask, tls},
};

use super::*;

fn tm(type_url: &str, message: &impl prost::Message) -> TypedMessage {
    TypedMessage { r#type: type_url.to_string(), value: message.encode_to_vec() }
}

fn domain_address(domain: &str) -> IpOrDomain {
    IpOrDomain { address: Some(Address::Domain(domain.to_string())) }
}

fn ip4_address(octets: [u8; 4]) -> IpOrDomain {
    IpOrDomain { address: Some(Address::Ip(octets.to_vec())) }
}

fn receiver_with_port(port: u16) -> TypedMessage {
    tm(
        RECEIVER_CONFIG_TYPE_URL,
        &ReceiverConfig {
            port_list: Some(PortList {
                range: vec![PortRange { from: u32::from(port), to: u32::from(port) }],
            }),
            listen: Some(domain_address("127.0.0.1")),
            ..Default::default()
        },
    )
}

fn inbound(proxy: TypedMessage, receiver: Option<TypedMessage>) -> InboundHandlerConfig {
    InboundHandlerConfig {
        tag: "in-1".into(),
        receiver_settings: receiver,
        proxy_settings: Some(proxy),
    }
}

fn outbound(proxy: TypedMessage, sender: Option<TypedMessage>) -> OutboundHandlerConfig {
    OutboundHandlerConfig {
        tag: "out-1".into(),
        sender_settings: sender,
        proxy_settings: Some(proxy),
        expire: 0,
        comment: String::new(),
    }
}

fn settings_json(ib: &xray_conf::BuiltInbound) -> Value {
    serde_json::from_slice(&ib.entry.data).expect("settings JSON")
}

fn outbound_json(ob: &xray_conf::BuiltOutbound) -> Value {
    serde_json::from_slice(&ob.entry.data).expect("settings JSON")
}

// ---------- Shadowsocks / SS-2022 / Hysteria ----------

#[test]
fn shadowsocks_legacy_inbound_and_outbound_roundtrip() {
    let user = User {
        level: 2,
        email: "alice@example.com".into(),
        account: Some(tm(
            "xray.proxy.shadowsocks.Account",
            &shadowsocks::Account {
                password: "secret".into(),
                cipher_type: shadowsocks::CipherType::Aes256Gcm as i32,
                iv_check: false,
            },
        )),
    };
    let cfg = shadowsocks::ServerConfig {
        users: vec![user],
        network: vec![Network::Tcp as i32, Network::Udp as i32],
    };
    let ib = built_inbound_from_proto(&inbound(
        tm("xray.proxy.shadowsocks.ServerConfig", &cfg),
        Some(receiver_with_port(8388)),
    ))
    .expect("ss server config");
    assert_eq!(ib.entry.kind, "shadowsocks");
    let v = settings_json(&ib);
    assert_eq!(v["users"][0]["password"], "secret");
    assert_eq!(v["users"][0]["method"], "aes-256-gcm");
    assert_eq!(v["users"][0]["email"], "alice@example.com");
    assert_eq!(v["users"][0]["level"], 2);
    assert_eq!(v["network"], json!(["tcp", "udp"]));
    // 真实下游解析器接受该 JSON。
    let _ = crate::inbound::parse_ss_inbound_config(&ib.entry.data).expect("ss inbound parses");

    let endpoint = ServerEndpoint {
        address: Some(domain_address("ss.example.com")),
        port: 8388,
        user: Some(user2(
            "xray.proxy.shadowsocks.Account",
            &shadowsocks::Account {
                password: "secret".into(),
                cipher_type: shadowsocks::CipherType::Chacha20Poly1305 as i32,
                iv_check: false,
            },
            1,
            "bob@example.com",
        )),
    };
    let ib_out = built_outbound_from_proto(&outbound(
        tm(
            "xray.proxy.shadowsocks.ClientConfig",
            &shadowsocks::ClientConfig { server: Some(endpoint) },
        ),
        None,
    ))
    .expect("ss client config");
    assert_eq!(ib_out.entry.kind, "shadowsocks");
    let v = outbound_json(&ib_out);
    assert_eq!(v["address"], "ss.example.com");
    assert_eq!(v["port"], 8388);
    assert_eq!(v["method"], "chacha20-poly1305");
    assert_eq!(v["password"], "secret");
    assert_eq!(v["level"], 1);
    let parsed = xray_proxy_ss::parse_ss_config(&ib_out.entry.data).expect("ss outbound parses");
    assert_eq!(parsed.server_port, 8388);
}

fn user2<T: prost::Message>(account_type: &str, account: &T, level: u32, email: &str) -> User {
    User { level, email: email.into(), account: Some(tm(account_type, account)) }
}

#[test]
fn shadowsocks_iv_check_and_unknown_cipher_rejected() {
    let user = user2(
        "xray.proxy.shadowsocks.Account",
        &shadowsocks::Account {
            password: "secret".into(),
            cipher_type: shadowsocks::CipherType::Aes128Gcm as i32,
            iv_check: true,
        },
        0,
        "a",
    );
    let err = built_inbound_from_proto(&inbound(
        tm(
            "xray.proxy.shadowsocks.ServerConfig",
            &shadowsocks::ServerConfig { users: vec![user], network: vec![] },
        ),
        None,
    ))
    .expect_err("iv_check must be rejected");
    assert!(err.to_string().contains("iv_check"), "got: {err}");

    let user = user2(
        "xray.proxy.shadowsocks.Account",
        &shadowsocks::Account {
            password: "secret".into(),
            cipher_type: shadowsocks::CipherType::Unknown as i32,
            iv_check: false,
        },
        0,
        "a",
    );
    let err = built_inbound_from_proto(&inbound(
        tm(
            "xray.proxy.shadowsocks.ServerConfig",
            &shadowsocks::ServerConfig { users: vec![user], network: vec![] },
        ),
        None,
    ))
    .expect_err("unknown cipher must be rejected");
    assert!(err.to_string().contains("cipher_type"), "got: {err}");
}

#[test]
fn shadowsocks_2022_variants_roundtrip() {
    // single-user server
    let single = shadowsocks_2022::ServerConfig {
        method: "2022-blake3-aes-128-gcm".into(),
        key: "MTIzNDU2Nzg5MDEyMzQ1Ng==".into(),
        email: "single@example.com".into(),
        level: 1,
        network: vec![Network::Tcp as i32],
    };
    let ib = built_inbound_from_proto(&inbound(
        tm("xray.proxy.shadowsocks_2022.ServerConfig", &single),
        Some(receiver_with_port(8388)),
    ))
    .expect("ss2022 single");
    let v = settings_json(&ib);
    assert_eq!(v["method"], "2022-blake3-aes-128-gcm");
    assert_eq!(v["password"], "MTIzNDU2Nzg5MDEyMzQ1Ng==");
    assert_eq!(v["email"], "single@example.com");
    assert_eq!(v["level"], 1);
    assert_eq!(v["network"], json!(["tcp"]));
    let _ = crate::inbound::parse_ss_inbound_config(&ib.entry.data).expect("ss2022 single parses");

    // multi-user server
    let psk16 = "MTIzNDU2Nzg5MDEyMzQ1Ng==";
    let multi = shadowsocks_2022::MultiUserServerConfig {
        method: "2022-blake3-aes-128-gcm".into(),
        key: psk16.into(),
        users: vec![User {
            level: 1,
            email: "u@example.com".into(),
            account: Some(tm(
                "xray.proxy.shadowsocks_2022.Account",
                &shadowsocks_2022::Account { key: psk16.into() },
            )),
        }],
        network: vec![Network::Tcp as i32, Network::Udp as i32],
    };
    let ib = built_inbound_from_proto(&inbound(
        tm("xray.proxy.shadowsocks_2022.MultiUserServerConfig", &multi),
        None,
    ))
    .expect("ss2022 multi");
    let v = settings_json(&ib);
    assert_eq!(v["users"][0]["password"], psk16);
    assert_eq!(v["users"][0]["email"], "u@example.com");
    assert_eq!(v["users"][0]["level"], 1);
    let _ = crate::inbound::parse_ss_inbound_config(&ib.entry.data).expect("ss2022 multi parses");

    // relay server
    let relay = shadowsocks_2022::RelayServerConfig {
        method: "2022-blake3-aes-128-gcm".into(),
        key: psk16.into(),
        destinations: vec![shadowsocks_2022::RelayDestination {
            key: psk16.into(),
            address: Some(domain_address("relay.example.com")),
            port: 9000,
            email: "r@example.com".into(),
            level: 3,
        }],
        network: vec![Network::Tcp as i32],
    };
    let ib = built_inbound_from_proto(&inbound(
        tm("xray.proxy.shadowsocks_2022.RelayServerConfig", &relay),
        None,
    ))
    .expect("ss2022 relay");
    let v = settings_json(&ib);
    assert_eq!(v["users"][0]["address"], "relay.example.com");
    assert_eq!(v["users"][0]["port"], 9000);
    assert_eq!(v["users"][0]["password"], psk16);
    let _ = crate::inbound::parse_ss_inbound_config(&ib.entry.data).expect("ss2022 relay parses");

    // client
    let client = shadowsocks_2022::ClientConfig {
        address: Some(domain_address("ss.example.com")),
        port: 8388,
        method: "2022-blake3-aes-256-gcm".into(),
        key: "clientkey".into(),
    };
    let ob = built_outbound_from_proto(&outbound(
        tm("xray.proxy.shadowsocks_2022.ClientConfig", &client),
        None,
    ))
    .expect("ss2022 client");
    let v = outbound_json(&ob);
    assert_eq!(v["address"], "ss.example.com");
    assert_eq!(v["port"], 8388);
    assert_eq!(v["method"], "2022-blake3-aes-256-gcm");
    assert_eq!(v["password"], "clientkey");
    let parsed = xray_proxy_ss::parse_ss_config(&ob.entry.data).expect("ss2022 outbound parses");
    assert_eq!(parsed.server_port, 8388);
}

#[test]
fn hysteria_inbound_and_outbound_roundtrip() {
    let server = hysteria::ServerConfig {
        users: vec![User {
            level: 2,
            email: "u@example.com".into(),
            account: Some(tm(
                "xray.proxy.hysteria.account.Account",
                &hysteria::account::Account { auth: "token".into() },
            )),
        }],
    };
    let ib = built_inbound_from_proto(&inbound(
        tm("xray.proxy.hysteria.ServerConfig", &server),
        Some(receiver_with_port(443)),
    ))
    .expect("hysteria server config");
    assert_eq!(ib.entry.kind, "hysteria");
    let v = settings_json(&ib);
    assert_eq!(v["users"][0]["auth"], "token");
    assert_eq!(v["users"][0]["email"], "u@example.com");
    assert_eq!(v["users"][0]["level"], 2);

    let client = hysteria::ClientConfig {
        server: Some(ServerEndpoint {
            address: Some(domain_address("hy.example.com")),
            port: 443,
            user: Some(User {
                level: 0,
                email: String::new(),
                account: Some(tm(
                    "xray.proxy.hysteria.account.Account",
                    &hysteria::account::Account { auth: "token".into() },
                )),
            }),
        }),
    };
    let ob =
        built_outbound_from_proto(&outbound(tm("xray.proxy.hysteria.ClientConfig", &client), None))
            .expect("hysteria client config");
    assert_eq!(ob.entry.kind, "hysteria");
    let v = outbound_json(&ob);
    assert_eq!(v["address"], "hy.example.com");
    assert_eq!(v["port"], 443);
    assert_eq!(v["auth"], "token");
    let (addr, auth, sni) = crate::outbound::parse_hysteria_config(&ob.entry.data).expect("parses");
    assert_eq!(
        (addr.as_str(), auth.as_str(), sni.as_str()),
        ("hy.example.com:443", "token", "hy.example.com")
    );
}

// ---------- DNS ----------

#[test]
fn dns_config_roundtrip_and_downstream_parse() {
    let domain_rule = |ty: DomainType, value: &str| DomainRule {
        value: Some(DomainRuleValue::Custom(Domain {
            r#type: ty as i32,
            value: value.into(),
            attribute: vec![],
        })),
    };
    let cfg = dns::Config {
        user_level: 3,
        rule: vec![
            dns::DnsRuleConfig {
                action: dns::RuleAction::Hijack as i32,
                q_type: vec![1, 28],
                domain: vec![domain_rule(DomainType::Full, "example.com")],
                r_code: 0,
            },
            dns::DnsRuleConfig {
                action: dns::RuleAction::Return as i32,
                q_type: vec![],
                domain: vec![domain_rule(DomainType::Substr, "ads")],
                r_code: 5,
            },
        ],
        rewrite_server: Some(xray_proto::xray::common::net::Endpoint {
            network: Network::Tcp as i32,
            address: Some(ip4_address([1, 2, 3, 4])),
            port: 5353,
        }),
    };
    let ob = built_outbound_from_proto(&outbound(tm("xray.proxy.dns.Config", &cfg), None))
        .expect("dns config");
    assert_eq!(ob.entry.kind, "dns");
    let v = outbound_json(&ob);
    assert_eq!(v["userLevel"], 3);
    assert_eq!(v["rules"][0]["action"], "hijack");
    assert_eq!(v["rules"][0]["qType"], json!([1, 28]));
    assert_eq!(v["rules"][0]["domain"], json!(["full:example.com"]));
    assert_eq!(v["rules"][1]["action"], "return");
    assert_eq!(v["rules"][1]["domain"], json!(["keyword:ads"]));
    assert_eq!(v["rules"][1]["rCode"], 5);
    assert_eq!(v["rewriteNetwork"], "tcp");
    assert_eq!(v["rewriteAddress"], "1.2.3.4");
    assert_eq!(v["rewritePort"], 5353);

    let parsed =
        crate::outbound::build_dns_outbound_config(&ob.entry.data).expect("dns outbound parses");
    assert_eq!(parsed.user_level, 3);
    assert_eq!(parsed.rule.len(), 2);
    assert_eq!(parsed.rule[0].action, xray_proxy_dns::RuleAction::Hijack);
    assert_eq!(parsed.rule[0].q_type, vec![1, 28]);
    assert_eq!(parsed.rewrite_server.as_ref().map(|e| e.port), Some(5353));

    let bad = dns::Config {
        rule: vec![dns::DnsRuleConfig { action: 99, ..Default::default() }],
        ..Default::default()
    };
    let err = built_outbound_from_proto(&outbound(tm("xray.proxy.dns.Config", &bad), None))
        .expect_err("unknown action must be rejected");
    assert!(err.to_string().contains("action"), "got: {err}");
}

// ---------- WireGuard ----------

fn wg_peer(public_key: &str, endpoint: &str) -> wireguard::PeerConfig {
    wireguard::PeerConfig {
        public_key: public_key.into(),
        pre_shared_key: String::new(),
        endpoint: endpoint.into(),
        keep_alive: "25".into(),
        allowed_ips: vec!["0.0.0.0/0".into()],
    }
}

#[test]
fn wireguard_inbound_uses_users_and_receiver_port() {
    let user = User {
        level: 4,
        email: "wg@example.com".into(),
        account: Some(tm(
            "xray.proxy.wireguard.PeerConfig",
            &wg_peer("ab".repeat(32).as_str(), "203.0.113.5:51820"),
        )),
    };
    let cfg = wireguard::DeviceConfig {
        secret_key: "cd".repeat(32),
        endpoint: vec!["10.0.0.1/24".into()],
        peers: vec![],
        users: vec![user],
        mtu: 1420,
        reserved: vec![1, 2, 3],
        is_client: false,
        no_kernel_tun: true,
        dns: vec!["1.1.1.1".into()],
        num_workers: 0,
    };
    let ib = built_inbound_from_proto(&inbound(
        tm("xray.proxy.wireguard.DeviceConfig", &cfg),
        Some(receiver_with_port(51234)),
    ))
    .expect("wireguard inbound config");
    assert_eq!(ib.entry.kind, "wireguard");
    let v = settings_json(&ib);
    assert_eq!(v["port"], 51234, "receiver port injected for Rust wireguard parser");
    assert_eq!(v["peers"][0]["publicKey"], "ab".repeat(32));
    assert_eq!(v["peers"][0]["keepAlive"], 25);
    assert_eq!(v["peers"][0]["email"], "wg@example.com");
    assert_eq!(v["peers"][0]["level"], 4);
    assert_eq!(v["secretKey"], "cd".repeat(32));
    assert_eq!(v["noKernelTun"], true);
    assert_eq!(v["remoteDNS"], json!(["1.1.1.1"]));

    let (device, port) =
        crate::inbound::parse_wireguard_inbound_config(&ib.entry.data).expect("wg inbound parses");
    assert_eq!(port, 51234);
    assert_eq!(device.secret_key, "cd".repeat(32));
    assert_eq!(device.peers.len(), 1);
    assert_eq!(device.peers[0].keep_alive, "25");
    assert_eq!(device.peers[0].allowed_ips, vec!["0.0.0.0/0"]);
}

#[test]
fn wireguard_outbound_roundtrip_and_direction_guards() {
    let cfg = wireguard::DeviceConfig {
        secret_key: "cd".repeat(32),
        endpoint: vec!["10.0.0.2/24".into()],
        peers: vec![wg_peer("ab".repeat(32).as_str(), "203.0.113.5:51820")],
        users: vec![],
        mtu: 0,
        reserved: vec![],
        is_client: true,
        no_kernel_tun: false,
        dns: vec![],
        num_workers: 0,
    };
    let ob =
        built_outbound_from_proto(&outbound(tm("xray.proxy.wireguard.DeviceConfig", &cfg), None))
            .expect("wireguard outbound config");
    assert_eq!(ob.entry.kind, "wireguard");
    let v = outbound_json(&ob);
    assert_eq!(v["peers"][0]["publicKey"], "ab".repeat(32));
    assert_eq!(v["peers"][0]["allowedIPs"], json!(["0.0.0.0/0"]));
    let parsed =
        crate::outbound::parse_wireguard_config(&ob.entry.data).expect("wg outbound parses");
    assert_eq!(parsed.peers.len(), 1);
    assert_eq!(parsed.peers[0].endpoint, "203.0.113.5:51820");

    // 方向不匹配：is_client=true 不能做入站，is_client=false 不能做出站。
    let mut wrong = cfg.clone();
    wrong.is_client = true;
    let err = built_inbound_from_proto(&inbound(
        tm("xray.proxy.wireguard.DeviceConfig", &wrong),
        Some(receiver_with_port(51820)),
    ))
    .expect_err("is_client=true inbound must be rejected");
    assert!(err.to_string().contains("is_client"), "got: {err}");

    let mut wrong = cfg.clone();
    wrong.is_client = false;
    let err =
        built_outbound_from_proto(&outbound(tm("xray.proxy.wireguard.DeviceConfig", &wrong), None))
            .expect_err("is_client=false outbound must be rejected");
    assert!(err.to_string().contains("is_client"), "got: {err}");

    let mut workers = cfg.clone();
    workers.num_workers = 2;
    let err = built_outbound_from_proto(&outbound(
        tm("xray.proxy.wireguard.DeviceConfig", &workers),
        None,
    ))
    .expect_err("num_workers must be rejected");
    assert!(err.to_string().contains("num_workers"), "got: {err}");
}

#[test]
fn wireguard_bad_peer_account_type_rejected() {
    let user = User {
        level: 0,
        email: "u".into(),
        account: Some(tm("xray.proxy.shadowsocks.Account", &shadowsocks::Account::default())),
    };
    let cfg = wireguard::DeviceConfig { is_client: false, users: vec![user], ..Default::default() };
    let err =
        built_inbound_from_proto(&inbound(tm("xray.proxy.wireguard.DeviceConfig", &cfg), None))
            .expect_err("wrong nested account type must be rejected");
    assert!(err.to_string().contains("expected TypedMessage type"), "got: {err}");
}

// ---------- TUN ----------

#[test]
fn tun_config_roundtrip_matches_go_json() {
    let cfg = tun::Config {
        name: "tun9".into(),
        mtu: 1400,
        gateway: vec!["10.0.0.1/24".into()],
        dns: vec!["1.1.1.1".into()],
        user_level: 2,
        auto_system_routing_table: vec!["0.0.0.0/0".into()],
        auto_outbounds_interface: "auto".into(),
        desc: "prod-tun".into(),
        auto_system_dns_to_gateway: true,
        auto_system_wfp_block_leak: vec!["53".into(), "windnsclient".into()],
    };
    let ib = built_inbound_from_proto(&inbound(tm("xray.proxy.tun.Config", &cfg), None))
        .expect("tun config");
    assert_eq!(ib.entry.kind, "tun");
    let v = settings_json(&ib);
    assert_eq!(v["name"], "tun9");
    assert_eq!(v["desc"], "prod-tun");
    assert_eq!(v["mtu"], 1400);
    assert_eq!(v["gateway"], json!(["10.0.0.1/24"]));
    assert_eq!(v["dns"], json!(["1.1.1.1"]));
    assert_eq!(v["userLevel"], 2);
    assert_eq!(v["autoSystemRoutingTable"], json!(["0.0.0.0/0"]));
    assert_eq!(v["autoOutboundsInterface"], "auto");
    assert_eq!(v["autoSystemDnsToGateway"], true);
    assert_eq!(v["autoSystemWfpBlockLeak"], json!(["53", "windnsclient"]));

    // 解析面验证（WFP 是 Windows 专有：非 Windows 上装配期显式拒绝，故解析用例不带 WFP）。
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "windows"
    ))]
    {
        let plain = tun::Config {
            name: "tun9".into(),
            mtu: 1400,
            gateway: vec!["10.0.0.1/24".into()],
            dns: vec!["1.1.1.1".into()],
            user_level: 2,
            auto_system_routing_table: vec!["0.0.0.0/0".into()],
            auto_outbounds_interface: "auto".into(),
            desc: "prod-tun".into(),
            auto_system_dns_to_gateway: false,
            auto_system_wfp_block_leak: vec![],
        };
        let ib = built_inbound_from_proto(&inbound(tm("xray.proxy.tun.Config", &plain), None))
            .expect("tun config");
        let opts = crate::inbound::parse_tun_inbound_config(&ib.entry.data).expect("tun parses");
        assert_eq!(opts.name, "tun9");
        assert_eq!(opts.mtu, 1400);
        assert_eq!(opts.gateway, vec!["10.0.0.1/24"]);
        assert_eq!(opts.user_level, 2);
    }
}

// ---------- MASQUE ----------

#[test]
fn masque_configs_roundtrip_and_parse() {
    let server = masque::ServerConfig {
        users: vec![User {
            level: 1,
            email: "m@example.com".into(),
            account: Some(tm(
                "xray.proxy.masque.Account",
                &masque::Account { password: "pass".into() },
            )),
        }],
        address: vec!["10.0.0.1/24".into()],
        mtu: 1280,
    };
    let ib = built_inbound_from_proto(&inbound(
        tm("xray.proxy.masque.ServerConfig", &server),
        Some(receiver_with_port(443)),
    ))
    .expect("masque server config");
    assert_eq!(ib.entry.kind, "masque");
    let v = settings_json(&ib);
    assert_eq!(v["users"][0]["pass"], "pass");
    assert_eq!(v["users"][0]["email"], "m@example.com");
    assert_eq!(v["address"], json!(["10.0.0.1/24"]));
    assert_eq!(v["mtu"], 1280);
    let parsed =
        xray_proxy_masque::server::parse_server_settings(&v).expect("masque server parses");
    assert_eq!(parsed.users.len(), 1);
    assert_eq!(parsed.users[0].password, "pass");
    assert_eq!(parsed.mtu, 1280);

    let client = masque::ClientConfig {
        server: Some(ServerEndpoint {
            address: Some(domain_address("masque.example.com")),
            port: 443,
            user: None,
        }),
        remote_dns: vec!["1.1.1.1".into()],
    };
    let ob =
        built_outbound_from_proto(&outbound(tm("xray.proxy.masque.ClientConfig", &client), None))
            .expect("masque client config");
    assert_eq!(ob.entry.kind, "masque");
    let v = outbound_json(&ob);
    assert_eq!(v["address"], "masque.example.com");
    assert_eq!(v["port"], 443);
    assert_eq!(v["remoteDNS"], json!(["1.1.1.1"]));
    let parsed =
        xray_proxy_masque::client::parse_client_settings(&v).expect("masque client parses");
    assert_eq!(parsed.port, 443);
    assert_eq!(parsed.remote_dns.len(), 1);
}

// ---------- 方向不匹配 / 非法 wire / 未支持类型 ----------

#[test]
fn new_types_reject_wrong_direction_and_bad_wire() {
    let err = built_inbound_from_proto(&inbound(
        tm("xray.proxy.shadowsocks.ClientConfig", &shadowsocks::ClientConfig::default()),
        None,
    ))
    .expect_err("ss client as inbound");
    assert!(err.to_string().contains("outbound proxy config"), "got: {err}");

    let err = built_outbound_from_proto(&outbound(
        tm("xray.proxy.masque.ServerConfig", &masque::ServerConfig::default()),
        None,
    ))
    .expect_err("masque server as outbound");
    assert!(err.to_string().contains("inbound proxy config"), "got: {err}");

    let err = built_inbound_from_proto(&inbound(
        tm("xray.proxy.dns.Config", &dns::Config::default()),
        None,
    ))
    .expect_err("dns as inbound");
    assert!(err.to_string().contains("outbound proxy config"), "got: {err}");

    let err = built_outbound_from_proto(&outbound(
        tm("xray.proxy.tun.Config", &tun::Config::default()),
        None,
    ))
    .expect_err("tun as outbound");
    assert!(err.to_string().contains("inbound proxy config"), "got: {err}");

    let err = built_inbound_from_proto(&inbound(
        tm("xray.proxy.hysteria.ClientConfig", &hysteria::ClientConfig::default()),
        None,
    ))
    .expect_err("hysteria client as inbound");
    assert!(err.to_string().contains("outbound proxy config"), "got: {err}");

    // 非法 protobuf wire 字节。
    let bad = TypedMessage {
        r#type: "xray.proxy.shadowsocks.ServerConfig".into(),
        value: vec![0xff, 0xff, 0xff],
    };
    let err = built_inbound_from_proto(&inbound(bad, None)).expect_err("invalid wire");
    assert!(err.to_string().contains("protobuf"), "got: {err}");

    // 未支持 proxy 类型保持显式 unsupported。
    let err = built_inbound_from_proto(&inbound(
        tm("xray.proxy.anytls.ServerConfig", &shadowsocks::ServerConfig::default()),
        None,
    ))
    .expect_err("unsupported type");
    assert!(err.to_string().contains("unsupported TypedMessage type"), "got: {err}");
}

/// Go wire fixture（手写 protobuf 字节，不依赖 prost 编码）：`tun.Config` 的
/// name/mtu/user_level/autoSystemDnsToGateway/WFP 列表（tag 1/2/5/9/10）。
#[test]
fn go_wire_fixture_tun_config_decodes() {
    let mut wire: Vec<u8> = vec![
        0x0a, 0x04, b't', b'u', b'n', b'0', // name = "tun0"
        0x10, 0xf8, 0x0a, // mtu = 1400
        0x28, 0x03, // user_level = 3
        0x48, 0x01, // auto_system_dns_to_gateway = true
        0x52, 0x02, b'5', b'3', // auto_system_wfp_block_leak = ["53"]
    ];
    wire.extend_from_slice(&[0x52, 0x03, b'a', b'l', b'l']);
    let ib = built_inbound_from_proto(&inbound(
        TypedMessage { r#type: "xray.proxy.tun.Config".into(), value: wire },
        None,
    ))
    .expect("Go wire tun.Config fixture");
    assert_eq!(ib.entry.kind, "tun");
    let v = settings_json(&ib);
    assert_eq!(v["name"], "tun0");
    assert_eq!(v["mtu"], 1400);
    assert_eq!(v["userLevel"], 3);
    assert_eq!(v["autoSystemDnsToGateway"], true);
    assert_eq!(v["autoSystemWfpBlockLeak"], json!(["53", "all"]));
}

// ---------- finalmask 掩码与 transport 网络名 ----------

fn mask_tm(type_url: &str, message: &impl prost::Message) -> TypedMessage {
    tm(type_url, message)
}

fn filter_config() -> finalmask::filter::Config {
    finalmask::filter::Config {
        blocked_source_ips: vec![xray_proto::xray::common::geodata::IpRule {
            value: Some(IpRuleValue::Custom(CidrRule {
                cidr: Some(Cidr { ip: vec![10, 0, 0, 0], prefix: 8 }),
                reverse_match: false,
            })),
        }],
        allowed_source_ips: vec![],
    }
}

fn tcp_custom_config() -> finalmask::header::custom::TcpConfig {
    let expr = finalmask::header::custom::Expr {
        op: "add".into(),
        args: vec![
            finalmask::header::custom::ExprArg {
                value: Some(finalmask::header::custom::expr_arg::Value::U64(1)),
            },
            finalmask::header::custom::ExprArg {
                value: Some(finalmask::header::custom::expr_arg::Value::Bytes(vec![0xab, 0xcd])),
            },
        ],
    };
    let item_packet = finalmask::header::custom::TcpItem {
        delay_min: 0,
        delay_max: 5,
        rand: 0,
        rand_min: 0,
        rand_max: 255,
        packet: vec![0xde, 0xad],
        save: String::new(),
        var: String::new(),
        expr: None,
    };
    let item_transform = finalmask::header::custom::TcpItem {
        delay_min: 1,
        delay_max: 2,
        rand: 0,
        rand_min: 0,
        rand_max: 255,
        packet: vec![],
        save: String::new(),
        var: String::new(),
        expr: Some(expr),
    };
    finalmask::header::custom::TcpConfig {
        clients: vec![finalmask::header::custom::TcpSequence {
            sequence: vec![item_packet, item_transform],
        }],
        servers: vec![],
        errors: vec![],
    }
}

fn udp_custom_config() -> finalmask::header::custom::UdpConfig {
    finalmask::header::custom::UdpConfig {
        client: vec![finalmask::header::custom::UdpItem {
            rand: 0,
            rand_min: 0,
            rand_max: 255,
            packet: vec![1, 2, 3],
            save: String::new(),
            var: String::new(),
            expr: None,
        }],
        server: vec![],
    }
}

fn udp_custom_standalone() -> finalmask::header::custom::UdpStandaloneConfig {
    finalmask::header::custom::UdpStandaloneConfig {
        client: vec![],
        server: vec![finalmask::header::custom::UdpItem {
            rand: 4,
            rand_min: 0,
            rand_max: 255,
            packet: vec![],
            save: String::new(),
            var: String::new(),
            expr: None,
        }],
    }
}

fn noise_config() -> finalmask::noise::Config {
    finalmask::noise::Config {
        reset_min: 0,
        reset_max: 0,
        items: vec![
            finalmask::noise::Item {
                rand_min: 0,
                rand_max: 0,
                rand_range_min: 0,
                rand_range_max: 255,
                packet: vec![0x41, 0x42],
                delay_min: 0,
                delay_max: 1,
                segments: vec![],
            },
            finalmask::noise::Item {
                rand_min: 0,
                rand_max: 0,
                rand_range_min: 0,
                rand_range_max: 255,
                packet: vec![],
                delay_min: 0,
                delay_max: 0,
                segments: vec![
                    finalmask::noise::Segment {
                        kind: finalmask::noise::segment::Kind::Bytes as i32,
                        bytes: vec![0x41, 0x42],
                        min_size: 0,
                        max_size: 0,
                    },
                    finalmask::noise::Segment {
                        kind: finalmask::noise::segment::Kind::Random as i32,
                        bytes: vec![],
                        min_size: 4,
                        max_size: 8,
                    },
                    finalmask::noise::Segment {
                        kind: finalmask::noise::segment::Kind::Timestamp as i32,
                        bytes: vec![],
                        min_size: 0,
                        max_size: 0,
                    },
                ],
            },
        ],
        script: String::new(),
    }
}

fn xdns_config() -> finalmask::xdns::Config {
    finalmask::xdns::Config {
        domains: vec![finalmask::xdns::DomainProto {
            name: "a.example.com".into(),
            len_limit: 255,
            label_limit: 63,
            types: vec![16],
            edns0: 1232,
        }],
        resolvers: vec![
            finalmask::xdns::ResolverProto {
                r#type: "udp".into(),
                addr: "8.8.8.8:53".into(),
                worker: 8,
                tls_config: None,
                quic_config: None,
            },
            finalmask::xdns::ResolverProto {
                r#type: "https".into(),
                addr: "https://dns.google/dns-query".into(),
                worker: 4,
                tls_config: Some(tls::Config {
                    server_name: "dns.google".into(),
                    next_protocol: vec!["h2".into()],
                    ..Default::default()
                }),
                quic_config: None,
            },
        ],
        extra_poll: 1,
    }
}

fn realm_config() -> finalmask::realm::Config {
    finalmask::realm::Config {
        scheme: "https".into(),
        host: "example.com".into(),
        port: "443".into(),
        token: "tok@en".into(),
        id: "id/1".into(),
        stun_servers: vec!["1.2.3.4:3478".into()],
        tls_config: None,
        ip_mode: String::new(),
        port_mapping: Some(finalmask::realm::PortMapping {
            enabled: true,
            timeout: 30,
            lifetime: 60,
        }),
    }
}

fn xmc_config() -> finalmask::xmc::Config {
    finalmask::xmc::Config {
        password: "xmc-password".into(),
        rsa_private_key: vec![],
        rsa_public_key: vec![],
        hostname: "mc.example.com".into(),
        profiles: vec![finalmask::xmc::Profile {
            username: "Steve".into(),
            uuid: vec![
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff,
            ],
            textures_value: "textures".into(),
            textures_signature: "signature".into(),
        }],
    }
}

fn all_tcpmasks() -> Vec<TypedMessage> {
    vec![
        mask_tm("xray.transport.internet.finalmask.filter.Config", &filter_config()),
        mask_tm(
            "xray.transport.internet.finalmask.fragment.Config",
            &finalmask::fragment::Config {
                packets_from: 1,
                packets_to: 2,
                max_split_min: 1,
                max_split_max: 3,
                lengths_min: vec![100],
                lengths_max: vec![200],
                delays_min: vec![5],
                delays_max: vec![10],
            },
        ),
        mask_tm("xray.transport.internet.finalmask.header.custom.TCPConfig", &tcp_custom_config()),
        mask_tm(
            "xray.transport.internet.finalmask.sudoku.Config",
            &finalmask::sudoku::Config {
                password: "pw".into(),
                ascii: "abc".into(),
                custom_table: "tbl".into(),
                padding_min: 1,
                padding_max: 2,
                custom_tables: vec!["t1".into()],
            },
        ),
        mask_tm("xray.transport.internet.finalmask.xmc.Config", &xmc_config()),
        // Go 7daa8e4b：proxyprotocol.Config{version:2}（tag1 varint 2）；本地 prost
        // 解码（protos/ 镜像红线未同步该命名空间，wire 与 Go 一致）。
        TypedMessage {
            r#type: "xray.transport.internet.finalmask.proxyprotocol.Config".into(),
            value: vec![0x08, 0x02],
        },
    ]
}

fn all_udpmasks() -> Vec<TypedMessage> {
    vec![
        mask_tm("xray.transport.internet.finalmask.filter.Config", &filter_config()),
        mask_tm("xray.transport.internet.finalmask.header.custom.UDPConfig", &udp_custom_config()),
        mask_tm(
            "xray.transport.internet.finalmask.header.custom.UDPStandaloneConfig",
            &udp_custom_standalone(),
        ),
        mask_tm(
            "xray.transport.internet.finalmask.mkcp.original.Config",
            &finalmask::mkcp::original::Config {},
        ),
        mask_tm(
            "xray.transport.internet.finalmask.mkcp.aes128gcm.Config",
            &finalmask::mkcp::aes128gcm::Config { password: "aes-pw".into() },
        ),
        mask_tm(
            "xray.transport.internet.finalmask.mkcp.header.Config",
            &finalmask::mkcp::header::Config { id: 0, domain: "d.example.com".into() },
        ),
        mask_tm("xray.transport.internet.finalmask.noise.Config", &noise_config()),
        mask_tm(
            "xray.transport.internet.finalmask.salamander.Config",
            &finalmask::salamander::Config { password: "sp".into() },
        ),
        mask_tm(
            "xray.transport.internet.finalmask.sudoku.Config",
            &finalmask::sudoku::Config {
                password: "pw".into(),
                ascii: String::new(),
                custom_table: String::new(),
                padding_min: 0,
                padding_max: 0,
                custom_tables: vec![],
            },
        ),
        mask_tm("xray.transport.internet.finalmask.xdns.Config", &xdns_config()),
        mask_tm(
            "xray.transport.internet.finalmask.xicmp.Config",
            &finalmask::xicmp::Config { dgram: true, i_ps: vec!["1.1.1.1".into()] },
        ),
        mask_tm("xray.transport.internet.finalmask.realm.Config", &realm_config()),
        mask_tm(
            "xray.transport.internet.finalmask.udphop.Config",
            &finalmask::udphop::Config {
                local: true,
                remote: false,
                remote_once: false,
                interval_min: 30,
                interval_max: 30,
                remote_i_ps: vec!["1.2.3.4/32".into()],
                remote_ports: vec![443],
            },
        ),
    ]
}

#[test]
fn stream_finalmask_tcpmasks_and_udpmasks_roundtrip() {
    let stream = StreamConfig {
        protocol_name: "tcp".into(),
        tcpmasks: all_tcpmasks(),
        udpmasks: all_udpmasks(),
        ..Default::default()
    };
    let v = super::stream::stream_config_to_json(&stream).expect("stream config with masks");
    let fm = v.get("finalmask").expect("finalmask section");
    let tcp = fm["tcp"].as_array().expect("tcp masks");
    assert_eq!(tcp.len(), 6);
    assert_eq!(tcp[0]["type"], "filter");
    assert_eq!(tcp[0]["settings"]["blockedSourceIPs"], json!(["10.0.0.0/8"]));
    assert_eq!(tcp[1]["type"], "fragment");
    assert_eq!(tcp[1]["settings"]["packets"], "1-2");
    assert_eq!(tcp[1]["settings"]["lengths"], json!([{ "from": 100, "to": 200 }]));
    assert_eq!(tcp[1]["settings"]["delays"], json!([{ "from": 5, "to": 10 }]));
    assert_eq!(tcp[1]["settings"]["maxSplit"], json!({ "from": 1, "to": 3 }));
    assert_eq!(tcp[2]["type"], "header-custom");
    assert_eq!(tcp[2]["settings"]["clients"][0][0]["packet"], "3q0=");
    assert_eq!(tcp[2]["settings"]["clients"][0][1]["transform"]["op"], "add");
    assert_eq!(tcp[3]["type"], "sudoku");
    assert_eq!(tcp[3]["settings"]["customTables"], json!(["t1"]));
    assert_eq!(tcp[4]["type"], "xmc");
    assert_eq!(tcp[4]["settings"]["profiles"][0]["uuid"], "00112233-4455-6677-8899-aabbccddeeff");
    assert_eq!(tcp[5]["type"], "proxy-protocol");
    assert_eq!(tcp[5]["settings"]["version"], 2);

    let udp = fm["udp"].as_array().expect("udp masks");
    assert_eq!(udp.len(), 13);
    assert_eq!(udp[1]["settings"]["mode"], "prefix");
    assert_eq!(udp[2]["settings"]["mode"], "standalone");
    assert_eq!(udp[3]["settings"], json!({}));
    assert_eq!(udp[4]["settings"]["value"], "aes-pw");
    assert_eq!(udp[5]["settings"]["header"], "dns");
    assert_eq!(udp[5]["settings"]["value"], "d.example.com");
    assert_eq!(udp[6]["settings"]["noise"][1]["packet"], "<b 0x4142><r 4-8><t>");
    assert_eq!(udp[7]["settings"]["password"], "sp");
    assert_eq!(udp[9]["settings"]["domains"][0]["names"], json!(["a.example.com"]));
    assert_eq!(udp[9]["settings"]["resolvers"][0]["addrs"], json!(["udp://8.8.8.8:53"]));
    assert_eq!(udp[9]["settings"]["resolvers"][1]["tlsConfig"]["serverName"], "dns.google");
    assert_eq!(udp[10]["settings"]["ips"], json!(["1.1.1.1"]));
    assert_eq!(udp[11]["settings"]["url"], "realm://tok%40en@example.com:443/id%2F1");
    assert_eq!(udp[11]["settings"]["portMapping"]["enabled"], true);
    assert_eq!(udp[12]["settings"]["mode"], "intervallocal");
    assert_eq!(udp[12]["settings"]["interval"], json!({ "from": 30, "to": 30 }));

    // 真实 finalmask 解析器接受该 JSON 契约（xmc 之外的全部掩码）。
    let mut parseable = fm.clone();
    if let Some(tcp) = parseable["tcp"].as_array_mut() {
        tcp.retain(|entry| entry["type"] != "xmc");
    }
    let tcp_mgr = xray_transport::finalmask::build_tcpmask_manager_from_json(Some(&parseable))
        .expect("tcp masks build from JSON");
    assert!(!tcp_mgr.tcpmasks.is_empty());
    let udp_mgr = xray_transport::finalmask::build_udpmask_manager_from_json(Some(&parseable))
        .expect("udp masks build from JSON");
    assert!(!udp_mgr.udpmasks.is_empty());
}

#[test]
fn stream_finalmask_rejects_wrong_direction_gecko_and_bad_wire() {
    // fragment 只属于 TCP。
    let stream = StreamConfig {
        protocol_name: "tcp".into(),
        udpmasks: vec![mask_tm(
            "xray.transport.internet.finalmask.fragment.Config",
            &finalmask::fragment::Config {
                packets_from: 0,
                packets_to: 1,
                max_split_min: 0,
                max_split_max: 0,
                lengths_min: vec![100],
                lengths_max: vec![100],
                delays_min: vec![0],
                delays_max: vec![0],
            },
        )],
        ..Default::default()
    };
    let err = super::stream::stream_config_to_json(&stream).expect_err("fragment in udpmasks");
    assert!(err.to_string().contains("unsupported TypedMessage type"), "got: {err}");

    // noise 只属于 UDP。
    let stream = StreamConfig {
        protocol_name: "tcp".into(),
        tcpmasks: vec![mask_tm("xray.transport.internet.finalmask.noise.Config", &noise_config())],
        ..Default::default()
    };
    let err = super::stream::stream_config_to_json(&stream).expect_err("noise in tcpmasks");
    assert!(err.to_string().contains("unsupported TypedMessage type"), "got: {err}");

    // 未知类型 URL。
    let stream = StreamConfig {
        protocol_name: "tcp".into(),
        tcpmasks: vec![TypedMessage {
            r#type: "xray.transport.internet.finalmask.unknown.Config".into(),
            value: vec![],
        }],
        ..Default::default()
    };
    let err = super::stream::stream_config_to_json(&stream).expect_err("unknown mask type");
    assert!(err.to_string().contains("unsupported TypedMessage type"), "got: {err}");

    // 非法 wire。
    let stream = StreamConfig {
        protocol_name: "tcp".into(),
        tcpmasks: vec![TypedMessage {
            r#type: "xray.transport.internet.finalmask.filter.Config".into(),
            value: vec![0xff, 0xff],
        }],
        ..Default::default()
    };
    let err = super::stream::stream_config_to_json(&stream).expect_err("invalid wire");
    assert!(err.to_string().contains("protobuf"), "got: {err}");

    // salamander GeckoConfig 信息保留为 packetSize，由内部解析器显式拒绝（不静默退普通模式）。
    let stream = StreamConfig {
        protocol_name: "tcp".into(),
        udpmasks: vec![mask_tm(
            "xray.transport.internet.finalmask.salamander.GeckoConfig",
            &finalmask::salamander::GeckoConfig {
                password: "pw".into(),
                min_packet_size: 64,
                max_packet_size: 1200,
            },
        )],
        ..Default::default()
    };
    let v = super::stream::stream_config_to_json(&stream).expect("gecko settings converted");
    match xray_transport::finalmask::build_udpmask_manager_from_json(Some(&v["finalmask"])) {
        Ok(_) => panic!("gecko must fail explicitly"),
        Err(err) => assert!(err.to_string().contains("gecko"), "got: {err}"),
    }
}

#[test]
fn stream_transport_network_names_quic_domainsocket_reality() {
    // quic / domainsocket（transport settings 缺省 → 空 JSON 对象）。
    for (network, key) in [("quic", "quicSettings"), ("domainsocket", "dsSettings")] {
        let stream = StreamConfig {
            protocol_name: network.into(),
            transport_settings: vec![TransportConfig {
                protocol_name: network.into(),
                settings: None,
            }],
            ..Default::default()
        };
        let v = super::stream::stream_config_to_json(&stream).expect("network name");
        assert_eq!(v["network"], network);
        assert_eq!(v[key], json!({}));

        let stream_with_msg = StreamConfig {
            protocol_name: network.into(),
            transport_settings: vec![TransportConfig {
                protocol_name: network.into(),
                settings: Some(TypedMessage {
                    r#type: "xray.transport.internet.quic.Config".into(),
                    value: vec![],
                }),
            }],
            ..Default::default()
        };
        let err = super::stream::stream_config_to_json(&stream_with_msg)
            .expect_err("no proto settings type exists for quic/domainsocket");
        assert!(err.to_string().contains("unsupported TypedMessage type"), "got: {err}");
    }

    // reality：配置走 security_settings，transport_settings 不得带消息。
    let stream = StreamConfig {
        protocol_name: "reality".into(),
        security_type: "xray.transport.internet.reality.Config".into(),
        security_settings: vec![tm(
            "xray.transport.internet.reality.Config",
            &xray_proto::xray::transport::internet::reality::Config::default(),
        )],
        transport_settings: vec![TransportConfig {
            protocol_name: "reality".into(),
            settings: None,
        }],
        ..Default::default()
    };
    let v = super::stream::stream_config_to_json(&stream).expect("reality network");
    assert_eq!(v["network"], "reality");
    assert_eq!(v["security"], "reality");
    assert!(v.get("realitySettings").is_some());

    let bad = StreamConfig {
        protocol_name: "reality".into(),
        transport_settings: vec![TransportConfig {
            protocol_name: "reality".into(),
            settings: Some(TypedMessage {
                r#type: "xray.transport.internet.reality.Config".into(),
                value: vec![],
            }),
        }],
        ..Default::default()
    };
    let err = super::stream::stream_config_to_json(&bad).expect_err("reality transport settings");
    assert!(err.to_string().contains("unsupported TypedMessage type"), "got: {err}");

    // quicParams 与 masks 同处 finalmask 对象。
    let stream = StreamConfig {
        protocol_name: "quic".into(),
        quic_params: Some(QuicParams { congestion: "bbr".into(), ..Default::default() }),
        tcpmasks: vec![mask_tm(
            "xray.transport.internet.finalmask.filter.Config",
            &filter_config(),
        )],
        ..Default::default()
    };
    let v = super::stream::stream_config_to_json(&stream).expect("quicParams + masks");
    assert_eq!(v["finalmask"]["quicParams"]["congestion"], "bbr");
    assert_eq!(v["finalmask"]["tcp"][0]["type"], "filter");
}
