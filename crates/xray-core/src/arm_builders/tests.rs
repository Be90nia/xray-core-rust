//! T4.2 phase 4：构造表是唯一构造路径的测试。
//!
//! - outbound：17 个协议逐个经生产入口 `build_protocol_handler`（表分派）构建成功， 断言 handler
//!   tag 回显 / proxy_chain 回显 / mux 注册副作用。
//! - inbound：17 协议（含 hysteria2 双键别名）断言表映射到对应适配器（fn 指针等同）； loopback（无
//!   bind 副作用）追加 e2e 对照。
//! - 表未命中：显式可见失败（outbound `Unsupported` / inbound warn+skip），不静默构造。
//!
//! **无法对照项（显式清单）**：
//! 1. inbound 16 个需真实 bind/spawn 的协议——e2e 对照需各占真实端口，不纳入；其 等价性由「fn
//!    指针等同 + 入口与表值消费同一 InboundCtx 前置换算 + phase 1 构造 函数唯一」结构保证。
//! 2. outbound dial_fn 闭包内的拨号目标/网络——`Arc<dyn DispatchHandler>` 表面无 Any
//!    下转口，不可观测；以上述可观测代理属性替代。
//! 3. outbound `tun`（linux/android/freebsd 门控）——Windows 测试主机只能覆盖拒绝臂，
//!    不纳入可构造协议集。
//! 4. dispatch 期行为——非构造侧范畴。

use std::{collections::HashMap, sync::Arc};

use serde_json::json;
use tokio_util::sync::CancellationToken;
use xray_app_dispatcher::default::SimpleOhm;
use xray_conf::{BuiltEntry, BuiltInbound, BuiltOutbound};

use super::InboundCtx;
use crate::{
    arm_registry::{lookup_inbound_builder, lookup_outbound_builder},
    inbound::spawn_one_inbound,
    outbound::{
        BuildError, build_protocol_handler, register_outbounds, with_dialer_proxy_hook_lock,
    },
};

/// 17 个出站协议 + 2 个 Go 老式别名（`direct`/`block`）的最小可构造 settings
/// （与 tests_config_parity 同源形态）。
/// 元组第三项 = streamSettings（hysteria 构造期硬错要求 security=tls，
/// 其余协议 None 即可）。
fn outbound_cases() -> Vec<(&'static str, serde_json::Value, Option<serde_json::Value>)> {
    let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
    vec![
        ("freedom", json!({}), None),
        (
            "vless",
            json!({"vnext":[{"address":"1.2.3.4","port":443,"users":[{"id":uuid,"encryption":"none"}]}]}),
            None,
        ),
        ("trojan", json!({"servers":[{"address":"1.2.3.4","port":443,"password":"pw"}]}), None),
        ("blackhole", json!({}), None),
        ("socks", json!({"servers":[{"address":"1.2.3.4","port":1080}]}), None),
        ("mux", json!({"concurrency": 8}), None),
        ("vmess", json!({"vnext":[{"address":"1.2.3.4","port":443,"users":[{"id":uuid}]}]}), None),
        (
            "shadowsocks",
            json!({"servers":[{"address":"1.2.3.4","port":8388,"method":"aes-128-gcm","password":"pw"}]}),
            None,
        ),
        (
            "hysteria",
            json!({"address":"1.2.3.4","port":443,"auth":"pw"}),
            Some(json!({"security": "tls"})),
        ),
        ("anytls", json!({"server":"1.2.3.4","server_port":443,"password":"pw"}), None),
        (
            "tuic",
            json!({"servers":[{"address":"1.2.3.4","port":443,"uuid":uuid,"password":"pw"}]}),
            None,
        ),
        ("wireguard", json!({"secretKey": "aa".repeat(32), "peers": []}), None),
        ("dns", json!({"servers":["8.8.8.8:53"]}), None),
        ("loopback", json!({"inboundTag": "in-main"}), None),
        ("http", json!({"servers":[{"address":"1.2.3.4","port":8080}]}), None),
        ("naive", json!({"server":"1.2.3.4","port":443,"username":"u","password":"p"}), None),
        ("dokodemo", json!({"address":"1.2.3.4","port":443}), None),
        // Go 老式别名（infra/conf/xray.go:42-46：`direct`→FreedomConfig、
        // `block`→BlackholeConfig）——生产注册表 + 构造表两级都要命中（bd pjg6n）。
        ("direct", json!({}), None),
        ("block", json!({}), None),
    ]
}

fn ob_of(
    protocol: &str,
    settings: &serde_json::Value,
    stream: Option<&serde_json::Value>,
) -> BuiltOutbound {
    BuiltOutbound {
        entry: BuiltEntry {
            kind: protocol.to_string(),
            data: serde_json::to_vec(settings).expect("settings serialize"),
        },
        tag: "t-arm-lookup".to_string(),
        send_through: None,
        stream_settings_json: stream.cloned(),
        proxy_settings_json: None,
        mux_json: None,
        target_strategy: None,
    }
}

/// 表是唯一构造路径（旧 match 已删）：17 协议逐个经生产入口
/// `build_protocol_handler` 构建成功，断言 handler tag 回显出站 tag / 无 proxy_chain
/// 配置时回显 None / mux 注册副作用恰好一次。
/// `#[tokio::test]`：anytls 构造期需 tokio runtime 上下文（anytls 0.3.5
/// client.rs:49 reactor 要求）。
#[tokio::test]
async fn arm_lookup_outbound_entry_builds_every_protocol() {
    let empty_rules: HashMap<String, xray_proxy_freedom::DefaultRuleType> = HashMap::new();
    let default_dns: Arc<dyn xray_features::dns::DnsClient> =
        Arc::new(xray_features::dns::DefaultDnsFeature);
    for (protocol, settings, stream) in outbound_cases() {
        let ob = ob_of(protocol, &settings, stream.as_ref());
        let mut bridges = Vec::new();
        let (handler, _bridge_ref, proxy_chain) = build_protocol_handler(
            &ob,
            None,
            &mut bridges,
            None,
            Some(&default_dns),
            &empty_rules,
            None,
        )
        .unwrap_or_else(|e| panic!("{protocol}: table build failed: {e:?}"));
        assert_eq!(
            handler.tag(),
            ob.tag.as_str(),
            "{protocol}: handler tag must echo outbound tag"
        );
        assert!(
            proxy_chain.is_none(),
            "{protocol}: proxy_chain must stay None without proxySettings"
        );
        assert_eq!(
            bridges.len(),
            usize::from(protocol == "mux"),
            "{protocol}: mux registration side effect"
        );
    }
}

/// GH #728：naive 出站的 `streamSettings.sockopt` 必须落到 server TCP 拨号
/// （Go 每个出站 handler 的 server dial 都经带 SocketSettings 的 dialer：
/// `app/proxyman/outbound/handler.go::Dial` → `internet.Dial(ctx, dest, h.streamSettings)`）。
///
/// 判别力（GH #727 masque 取证同法）：注入记录型 `SystemDialer`。探针只截获
/// 专属域名 `naive-sockopt-probe.invalid` 的拨号、记录入参后即时短路；其余目标
/// 委托默认实现，避免干扰同进程并发测试。修复前 builder 不解析 sockopt ⇒
/// 拨号收默认值，断言必红。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn naive_outbound_forwards_socket_options_to_server_dial() {
    use std::{future::Future, net::SocketAddr, pin::Pin};

    use xray_transport::{
        connection::Connection,
        link::Link,
        sockopt::SocketOptions,
        system_dialer::{DefaultSystemDialer, SystemDialer, use_alternative_system_dialer},
    };

    struct ProbeDialer {
        seen: Arc<std::sync::Mutex<Vec<SocketOptions>>>,
        inner: DefaultSystemDialer,
    }

    impl SystemDialer for ProbeDialer {
        fn dial<'a>(
            &'a self,
            src: Option<SocketAddr>,
            destination: &'a xray_common::net::destination::Destination,
            sockopt: &'a SocketOptions,
        ) -> Pin<Box<dyn Future<Output = std::io::Result<Box<dyn Connection>>> + Send + 'a>>
        {
            if destination.address().as_domain() != Some("naive-sockopt-probe.invalid") {
                return self.inner.dial(src, destination, sockopt);
            }
            self.seen.lock().expect("seen lock").push(sockopt.clone());
            Box::pin(async move { Err(std::io::Error::other("probe: options recorded")) })
        }
    }

    // 只覆盖非特权字段（mark 无 CAP_NET_ADMIN 也不落内核——探针在 connect 前短路）。
    let stream = json!({
        "network": "tcp",
        "sockopt": {
            "mark": 424242,
            "tcpKeepAliveIdle": 42,
            "receiveBufferSize": 1_048_576,
        },
    });
    let settings = json!({
        "server": "naive-sockopt-probe.invalid",
        "port": 443,
        "username": "u",
        "password": "p",
    });
    let ob = ob_of("naive", &settings, Some(&stream));
    let empty_rules = HashMap::new();
    let mut bridges = Vec::new();
    let (handler, _bridge_ref, _chain) =
        build_protocol_handler(&ob, None, &mut bridges, None, None, &empty_rules, None)
            .expect("naive outbound must build");

    let seen: Arc<std::sync::Mutex<Vec<SocketOptions>>> = Arc::default();
    use_alternative_system_dialer(Some(Box::new(ProbeDialer {
        seen: Arc::clone(&seen),
        inner: DefaultSystemDialer::new(),
    })));
    let (up_r, _up_w) = xray_buf::pipe::new();
    let (_dn_r, dn_w) = xray_buf::pipe::new();
    let link = Link::new(
        Box::new(up_r) as Box<dyn xray_buf::io::Reader>,
        Box::new(dn_w) as Box<dyn xray_buf::io::Writer>,
    );
    let dest = xray_common::net::destination::Destination::new(
        xray_common::net::address::Address::new_domain("example.com"),
        xray_common::net::port::Port::new(80),
        xray_common::net::network::Network::TCP,
    );
    let dispatched =
        tokio::time::timeout(std::time::Duration::from_secs(5), handler.dispatch(&dest, link))
            .await;
    use_alternative_system_dialer(None);
    dispatched.expect("dispatch must finish once the probe short-circuits");

    let seen = seen.lock().expect("seen lock");
    assert!(
        seen.iter().any(|o| o.mark == 424_242
            && o.tcp_keepalive_idle == std::time::Duration::from_secs(42)
            && o.receive_buffer_size == 1_048_576),
        "naive 出站的 streamSettings.sockopt 必须原样落到 server TCP 拨号，实收 {seen:?}"
    );
}

/// inbound 表完备性 + fn 指针等同：20 协议（含 hysteria 双键别名 + dokodemo 双键 +
/// Go 老式 `tunnel` 别名 + tun）的表值必须指向对应适配器函数；UDS 形态槽必须恰好
/// 登记 5 个裸流 + 4 个 transport 协议（原手写白名单/inline match 的替代真源）。
#[test]
fn arm_lookup_inbound_table_is_complete() {
    use super::{InboundBuilder, inbound as entries};

    let cases: &[(&str, InboundBuilder)] = &[
        ("socks", entries::socks_entry),
        ("mixed", entries::mixed_entry),
        ("vless", entries::vless_entry),
        ("trojan", entries::trojan_entry),
        ("vmess", entries::vmess_entry),
        ("http", entries::http_entry),
        ("dokodemo", entries::dokodemo_entry),
        // Go 注册名（同臂别名键）：配置按 Go 文档写 `dokodemo-door` 必须命中。
        ("dokodemo-door", entries::dokodemo_entry),
        // Go 老式别名（infra/conf/xray.go:29）：`tunnel` → DokodemoConfig。
        ("tunnel", entries::dokodemo_entry),
        ("shadowsocks", entries::shadowsocks_entry),
        ("hysteria", entries::hysteria_entry),
        ("hysteria2", entries::hysteria_entry),
        ("anytls", entries::anytls_entry),
        ("tuic", entries::tuic_entry),
        ("naive", entries::naive_entry),
        ("wireguard", entries::wireguard_entry),
        ("dns", entries::dns_entry),
        ("loopback", entries::loopback_entry),
        ("blackhole", entries::blackhole_entry),
        ("freedom", entries::freedom_entry),
        ("tun", entries::tun_entry),
    ];
    for (protocol, expected) in cases {
        let got = lookup_inbound_builder(protocol)
            .unwrap_or_else(|| panic!("{protocol}: missing from inbound table"));
        assert_eq!(
            got.stream as usize, *expected as usize,
            "{protocol}: table must map to the expected adapter"
        );
    }
    // UDS 形态槽（bd 7y07s）：裸流 5 协议 + dokodemo（GH #586）/ transport 4 协议——
    // 原 `UDS_SUPPORTED_PROTOCOLS` 白名单与两处 inline match 的真源。
    let uds_streams: Vec<&str> =
        ["socks", "vless", "vmess", "trojan", "shadowsocks", "dokodemo", "dokodemo-door", "tunnel"]
            .into_iter()
            .filter(|p| lookup_inbound_builder(p).expect("key").uds_stream.is_some())
            .collect();
    assert_eq!(
        uds_streams,
        ["socks", "vless", "vmess", "trojan", "shadowsocks", "dokodemo", "dokodemo-door", "tunnel"]
    );
    let uds_transports: Vec<&str> = ["vless", "vmess", "trojan", "shadowsocks"]
        .into_iter()
        .filter(|p| lookup_inbound_builder(p).expect("key").uds_transport.is_some())
        .collect();
    assert_eq!(uds_transports, ["vless", "vmess", "trojan", "shadowsocks"]);
    // 其余协议无 UDS 形态（UDS 入口据此显式 Unsupported，不静默回落 TCP）。
    for protocol in ["mixed", "http", "anytls", "tuic", "hysteria", "dns"] {
        let ctor = lookup_inbound_builder(protocol).expect("key");
        assert!(
            ctor.uds_stream.is_none() && ctor.uds_transport.is_none(),
            "{protocol}: 不应有 UDS 形态"
        );
    }
    // tun 自管监听面：不消费 listen 地址（入口不解析 port/addr，平台门控在表值内）。
    assert!(!lookup_inbound_builder("tun").expect("tun").needs_listen_addr);
    // 未知协议无键 → 入口显式 warn+skip（见 arm_lookup_missing_key_fails_visible）。
    assert!(lookup_inbound_builder("no-such-protocol").is_none());
}

/// loopback inbound（无 bind 副作用的唯一臂）：生产入口 `spawn_one_inbound`
/// （含前置逻辑 + 表分派）与直接调用表值两路 e2e 对照，均须 `Ok(无 listener)`。
#[tokio::test]
async fn arm_lookup_inbound_loopback_entry_matches_table_value() {
    let ib = BuiltInbound {
        entry: BuiltEntry {
            kind: "loopback".to_string(),
            data: serde_json::to_vec(&json!({"inboundTag": "in-main"})).expect("settings"),
        },
        tag: "t-arm-lookup-in".to_string(),
        // port 必须在场以越过「inbound has no port」早退；loopback 臂自身不 bind。
        ports: vec![1],
        listen: Some("127.0.0.1".to_string()),
        stream_settings_json: None,
        sniffing_json: None,
    };
    let token = CancellationToken::new();
    let r1 = spawn_one_inbound(&ib, Arc::new(SimpleOhm::new()), None, token.clone(), None)
        .await
        .expect("entry spawn");
    assert!(r1.is_empty(), "loopback entry path must be Ok(no listener)");
    let entry = lookup_inbound_builder("loopback").expect("loopback missing from inbound table");
    let settings = xray_transport::dialer::StreamSettings::from_json(None);
    let r2 = (entry.stream)(InboundCtx {
        ib: &ib,
        ohm: Arc::new(SimpleOhm::new()),
        policy: None,
        shutdown_token: token,
        addr: "127.0.0.1:1",
        settings: &settings,
        api: None,
        plugin_ctx: Arc::new(xray_frame::PluginContext::for_plugin("loopback")),
    })
    .await
    .expect("table path spawn");
    assert!(r2.is_none(), "loopback table path must be Ok(None)");
}

/// 表未命中必须显式可见（表是唯一构造路径，无 match 可回落）：未注册协议得
/// outbound `Err(Unsupported(协议名))` / inbound `Err(InvalidInput, "unknown
/// inbound protocol: …")`（bd vdl95 fail-visible：Go「unknown protocol」硬错，
/// 旧行为 warn+skip 会让节点静默消失、端口无监听而管理员无感），绝不静默构造
/// handler。
#[tokio::test]
async fn arm_lookup_missing_key_fails_visible() {
    const UNKNOWN: &str = "no-such-protocol";
    assert!(lookup_outbound_builder(UNKNOWN).is_none(), "unknown key must be absent");
    assert!(lookup_inbound_builder(UNKNOWN).is_none(), "unknown key must be absent");

    let empty_rules: HashMap<String, xray_proxy_freedom::DefaultRuleType> = HashMap::new();
    let mut bridges = Vec::new();
    let ob = ob_of(UNKNOWN, &json!({}), None);
    match build_protocol_handler(&ob, None, &mut bridges, None, None, &empty_rules, None) {
        Err(BuildError::Unsupported(kind)) => assert_eq!(kind, UNKNOWN),
        Err(other) => panic!("{UNKNOWN}: expected Unsupported, got {other:?}"),
        Ok(_) => panic!("{UNKNOWN}: table miss must not construct a handler"),
    }
    assert!(bridges.is_empty(), "{UNKNOWN}: table miss must not register mux bridges");

    let ib = BuiltInbound {
        entry: BuiltEntry { kind: UNKNOWN.to_string(), data: b"{}".to_vec() },
        tag: "t-arm-lookup-miss".to_string(),
        ports: vec![1],
        listen: Some("127.0.0.1".to_string()),
        stream_settings_json: None,
        sniffing_json: None,
    };
    let spawned =
        spawn_one_inbound(&ib, Arc::new(SimpleOhm::new()), None, CancellationToken::new(), None)
            .await;
    match spawned {
        Err(e) => {
            assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "got: {e}");
            assert!(
                e.to_string().contains(&format!("unknown inbound protocol: {UNKNOWN}")),
                "error must name the protocol: {e}"
            );
        },
        Ok(spawned) => panic!(
            "{UNKNOWN}: inbound table miss must fail-visible (bd vdl95), got Ok({spawned:?})"
        ),
    }
}

// ============ bd pjg6n / bd 16uis 回归 ============

fn built_from_json(json: serde_json::Value) -> xray_conf::BuiltConfig {
    xray_conf::Config::from_json_str(&json.to_string())
        .expect("config json parses")
        .build()
        .expect("config builds")
}

/// bd pjg6n：Go 老式 outbound 别名 `direct`→freedom、`block`→blackhole 必须走完
/// **生产注册表**（`register_outbounds`，o91s4 的整配置拒启面）——否则 Go 合法
/// 配置在装配期未命中即拒启。
#[tokio::test]
async fn go_legacy_outbound_aliases_assemble_via_register_outbounds() {
    let built = built_from_json(json!({
        "outbounds": [
            {"tag": "direct", "protocol": "direct"},
            {"tag": "blocked", "protocol": "block"}
        ]
    }));
    let ohm = SimpleOhm::new();
    with_dialer_proxy_hook_lock(|| register_outbounds(&built, &ohm, None, None, None, None, None))
        .expect("`direct`/`block` are legal Go protocols, must assemble not reject");
    let tags = ohm.list_tags();
    assert!(tags.iter().any(|t| t == "direct"), "direct alias must register: {tags:?}");
    assert!(tags.iter().any(|t| t == "blocked"), "block alias must register: {tags:?}");
}

/// bd 16uis（a）：端口越界必须报错，不得 `as u16` 静默回绕（70000 → 4464）。
#[test]
fn inbound_port_out_of_range_is_error_not_wraparound() {
    for (what, result) in [
        (
            "dokodemo",
            crate::inbound::parse_dokodemo_settings(br#"{"address":"1.2.3.4","port":70000}"#)
                .map(|_| ()),
        ),
        (
            "freedom",
            crate::inbound::parse_freedom_inbound_dest(br#"{"address":"1.2.3.4","port":70000}"#)
                .map(|_| ()),
        ),
    ] {
        let err = result.expect_err("port 70000 must be rejected, not wrapped to 4464");
        assert!(err.to_string().contains("70000"), "{what}: error must name the value: {err}");
    }
    // 边界值合法（65535 不报错）。
    crate::inbound::parse_dokodemo_settings(br#"{"address":"1.2.3.4","port":65535}"#)
        .expect("65535 is a valid port");
}

/// bd 16uis（c）：mux `via` 指向不存在的出站必须拒启，不得回落 default
/// （default 若是 freedom 则用户以为在走代理、实际明文直连）。
#[tokio::test]
async fn mux_via_unknown_tag_rejects_config() {
    let built = built_from_json(json!({
        "outbounds": [
            {"tag": "muxed", "protocol": "mux", "settings": {"concurrency": 4, "via": "ghost"}},
            {"tag": "direct", "protocol": "freedom"}
        ]
    }));
    let err = with_dialer_proxy_hook_lock(|| {
        register_outbounds(&built, &SimpleOhm::new(), None, None, None, None, None)
    })
    .expect_err("mux via `ghost` must reject the config (bd 16uis)");
    assert!(err.to_string().contains("ghost"), "error must name the via tag: {err}");

    // 正向对照：via 指向在场出站正常装配。
    let built = built_from_json(json!({
        "outbounds": [
            {"tag": "muxed", "protocol": "mux", "settings": {"concurrency": 4, "via": "direct"}},
            {"tag": "direct", "protocol": "freedom"}
        ]
    }));
    with_dialer_proxy_hook_lock(|| {
        register_outbounds(&built, &SimpleOhm::new(), None, None, None, None, None)
    })
    .expect("mux via pointing at a registered outbound must assemble");
}

/// bd 16uis（b）：blackhole outbound 坏 settings JSON 必须报错（旧实现静默
/// `ResponseConfig::None`，用户以为配了 HTTP 403 回包）。
#[test]
fn blackhole_outbound_response_bad_json_is_error() {
    let err = crate::outbound::parse_blackhole_response(b"{not json")
        .expect_err("bad JSON must not silently degrade to ResponseConfig::None");
    assert!(err.contains("blackhole outbound settings JSON"), "got: {err}");
    // 缺省 settings（空字节）仍是 None，不是错——Go `{}` 同义。
    assert_eq!(
        crate::outbound::parse_blackhole_response(b"").expect("empty settings is legal"),
        xray_proxy_blackhole::ResponseConfig::None
    );
}

/// k873k G-4：未知 `response.type` 必须拒启（Go `infra/conf/blackhole.go:36-37`），
/// 不得静默降级成 `None`（拼错 = 用户以为配了拦截/回包，实际什么都没做）。
#[test]
fn blackhole_unknown_response_type_is_error() {
    let err = crate::outbound::parse_blackhole_response(br#"{"response":{"type":"htp"}}"#)
        .expect_err("unknown response type must reject the config");
    assert!(err.contains("blackhole response"), "error must name the bad type: {err}");
    let err = crate::inbound::parse_blackhole_inbound_response(br#"{"response":{"type":"htp"}}"#)
        .expect_err("inbound: unknown response type must reject");
    assert!(err.to_string().contains("blackhole response"), "got: {err}");
}

/// k873k G-5：`type` 大小写不敏感（Go `:24` `strings.ToLower`），且入站有 `custom` 分支。
#[test]
fn blackhole_response_type_case_insensitive_and_custom_on_inbound() {
    use xray_proxy_blackhole::ResponseConfig;
    assert_eq!(
        crate::outbound::parse_blackhole_response(br#"{"response":{"type":"HTTP"}}"#).unwrap(),
        ResponseConfig::Http403
    );
    assert_eq!(
        crate::inbound::parse_blackhole_inbound_response(br#"{"response":{"type":"Http"}}"#)
            .unwrap(),
        ResponseConfig::Http403
    );
    // 入站 custom（此前入站无该分支：配了 custom 静默无回包）。
    assert_eq!(
        crate::inbound::parse_blackhole_inbound_response(
            br#"{"response":{"type":"custom","customResponseData":"eHlheQ=="}}"#
        )
        .unwrap(),
        ResponseConfig::Custom(b"xyay".to_vec())
    );
}

/// bd 16uis（d）：app kind 无 factory 必须拒启（旧实现 warn+skip，app 静默不生效）。
#[test]
fn app_kind_without_factory_is_fatal() {
    let built = xray_conf::BuiltConfig {
        apps: vec![BuiltEntry { kind: "no-such-app-kind".to_string(), data: b"{}".to_vec() }],
        ..xray_conf::BuiltConfig::default()
    };
    match crate::instance::Instance::new_from_built(&built) {
        Err(xray_features::FeatureError::NotFound { name }) => {
            assert_eq!(name, "no-such-app-kind");
        },
        Err(other) => panic!("expected NotFound, got {other:?}"),
        Ok(_) => panic!("unknown app kind must reject the instance, not warn+skip"),
    }
}

// ============ bd anygg G1：network 必须 masque 装配门 ============

/// 装配门「network 必须 masque」：`network:"tcp"` ⇒ build `Err` 且文案对齐 Go
/// proxy/masque/client.go:64 构造器类型断言 `not masque transport`；正控
/// `network:"masque"` 过门（后续 TLS/ALPN 门各自独立语义，不在此断言）。
#[test]
fn masque_outbound_rejects_non_masque_network() {
    let negative = ob_of(
        "masque",
        &json!({"address": "127.0.0.1", "port": 443}),
        Some(&json!({"network": "tcp", "security": "tls", "tlsSettings": {"alpn": ["h2"]}})),
    );
    let err = crate::arm_builders::outbound::build_masque_outbound(
        &negative,
        Arc::new(xray_frame::PluginContext::for_plugin("t-g1-negative")),
        None,
        None,
        None,
        None,
        None,
    )
    .expect_err("network=tcp under masque outbound must fail the assembly gate");
    assert!(
        err.to_string().contains("not masque transport"),
        "error text must match Go proxy/masque/client.go:64, got: {err}"
    );

    let positive = ob_of(
        "masque",
        &json!({"address": "127.0.0.1", "port": 443}),
        Some(&json!({"network": "masque", "security": "tls", "tlsSettings": {"alpn": ["h2"]}})),
    );
    let (handler, _bridge, _chain) = crate::arm_builders::outbound::build_masque_outbound(
        &positive,
        Arc::new(xray_frame::PluginContext::for_plugin("t-g1-positive")),
        None,
        None,
        None,
        None,
        None,
    )
    .expect("network=masque must pass the assembly gate");
    assert_eq!(handler.tag(), "t-arm-lookup");
}

#[test]
fn masque_outbound_accepts_h3_only_and_mixed_alpn() {
    for alpn in [json!(["h3"]), json!(["h2", "h3"]), json!(["http/3"])] {
        let ob = ob_of(
            "masque",
            &json!({"address": "127.0.0.1", "port": 443}),
            Some(&json!({
                "network": "masque",
                "security": "tls",
                "tlsSettings": {"alpn": alpn},
            })),
        );
        let (handler, _bridge, _chain) = crate::arm_builders::outbound::build_masque_outbound(
            &ob,
            Arc::new(xray_frame::PluginContext::for_plugin("t-masque-h3-alpn")),
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap_or_else(|e| panic!("h3-capable ALPN {alpn} must pass builder: {e}"));
        assert_eq!(handler.tag(), "t-arm-lookup");
    }
    // 缺省 ALPN 亦落入 Go 缺省规则（dialer 决定 h2/h3），builder 不再拒。
    let ob = ob_of(
        "masque",
        &json!({"address": "127.0.0.1", "port": 443}),
        Some(&json!({"network": "masque", "security": "tls", "tlsSettings": {}})),
    );
    crate::arm_builders::outbound::build_masque_outbound(
        &ob,
        Arc::new(xray_frame::PluginContext::for_plugin("t-masque-default-alpn")),
        None,
        None,
        None,
        None,
        None,
    )
    .expect("default ALPN must pass builder");
}

// ============ bd fy8i0：tun arm 保活契约（Windows 网卡静默消失回归） ============

/// bd fy8i0 回归契约：tun arm 的 serve future 在 `start()` 成功后**必须继续持有
/// handler**（设备句柄），直到停机令牌取消。
///
/// 根因（bd fy8i0 根因报告）：`TunInboundHandler::start()` 只负责起驱动（长驻驱动
/// 住在 handler 自有 scope 内）并立即返回；原实现 `tokio::spawn(async move {
/// handler.start().await })` 在 start 成功后即结束 ⇒ move 捕获的 handler drop ⇒
/// `AsyncDevice`（wintun 句柄）关闭 ⇒ **wintun adapter 被系统删除 ⇒ 网卡静默消失**
/// （进程存活/零错误日志）。
///
/// 断言方式：用 drop 探针观察 owner 的存活时机（不依赖具体 handler 类型）——
/// ① start 成功 ⇒ 停机前 owner **不得**被 drop；停机 ⇒ owner 被释放；
/// ② start 失败 ⇒ owner **立即**被 drop（失败路径清理设备，不留僵尸网卡）。
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "windows"
))]
mod tun_keep_alive_tests {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    use tokio_util::sync::CancellationToken;

    use crate::arm_builders::inbound::serve_keep_alive_until_shutdown;

    /// drop 探针：owner 被释放时置位（观察「设备句柄何时关闭」的可观测代理）。
    struct DropProbe(Arc<AtomicBool>);

    impl Drop for DropProbe {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// start 成功 ⇒ owner 保活至停机；停机 ⇒ owner 释放（设备随之下线）。
    #[tokio::test]
    async fn owner_is_kept_alive_until_shutdown() {
        let dropped = Arc::new(AtomicBool::new(false));
        let shutdown = CancellationToken::new();
        #[allow(
            clippy::disallowed_methods,
            reason = "②豁免（bd kwevg · §3.5.6）：测试基建——本 spawn 模拟 tun arm serve 承载形态（DropProbe 契约观察 owner 释放时机），寿命 = 本测试函数体，随 #[tokio::test] runtime 结束"
        )]
        let handle = tokio::spawn(serve_keep_alive_until_shutdown(
            DropProbe(Arc::clone(&dropped)),
            Ok::<(), ()>(()),
            shutdown.clone(),
        ));
        // start 成功后：owner 必须仍被持有（否则设备句柄关闭 ⇒ 网卡消失）。
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            !dropped.load(Ordering::SeqCst),
            "start 成功后 owner 不得被 drop（否则 wintun adapter 被系统删除）"
        );
        // 停机 ⇒ owner 释放（设备正常下线）。
        shutdown.cancel();
        handle.await.expect("serve task").expect("start 成功路径");
        assert!(dropped.load(Ordering::SeqCst), "停机后 owner 必须被释放（设备正常下线）");
    }

    /// start 失败 ⇒ owner 立即 drop（失败路径清理设备，不得留下僵尸网卡）。
    #[tokio::test]
    async fn owner_is_dropped_immediately_on_start_failure() {
        let dropped = Arc::new(AtomicBool::new(false));
        let err = serve_keep_alive_until_shutdown(
            DropProbe(Arc::clone(&dropped)),
            Err::<(), &str>("start failed"),
            CancellationToken::new(),
        )
        .await;
        assert_eq!(err, Err("start failed"), "start 失败必须原样上抛");
        assert!(
            dropped.load(Ordering::SeqCst),
            "start 失败必须立即释放 owner（设备清理，不得留僵尸网卡）"
        );
    }
}

// ============ bd i1kgv：wireguard 入站 serve 死亡记账 ============

/// WG 的 `start()` 只把主任务投进 handler 自持 scope 便返回（不是 serve loop），
/// 而监视壳把「serve future 结束 + 令牌未取消」判为死亡 ⇒ 每次启动都记一条假死亡
/// `serve loop ended without error (listener gone)`。以下三条契约钉住修复语义：
/// ①生产入口启动不记账；②停机不记账且主任务确实终止；③主任务自行结束仍记账，
/// reason 指向真实原因。
mod wireguard_serve_death {
    use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

    use serde_json::json;
    use tokio_util::sync::CancellationToken;
    use xray_app_dispatcher::{DispatchHandler, default::SimpleOhm};
    use xray_common::net::destination::Destination;
    use xray_conf::{BuiltEntry, BuiltInbound};
    use xray_transport::link::Link;

    use crate::{
        arm_builders::inbound::spawn_wireguard_serve,
        inbound::{dead_inbound_serves, parse_wireguard_inbound_config, spawn_one_inbound},
    };

    /// 默认出站替身（WG 装配门要求有 default handler；dispatch 不做事）。
    #[derive(Debug)]
    struct FakeOutbound;

    impl DispatchHandler for FakeOutbound {
        fn tag(&self) -> &str {
            "wg-i1kgv-fake-outbound"
        }

        fn dispatch(
            &self,
            _dest: &Destination,
            _link: Link,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
            Box::pin(async {})
        }
    }

    fn fake_dispatch() -> Arc<dyn DispatchHandler> {
        Arc::new(FakeOutbound)
    }

    /// 最小合法 WG 入站 settings（空 peers 合法；port=0 ⇒ 绑临时端口）。
    fn settings() -> serde_json::Value {
        json!({"secretKey": "aa".repeat(32), "peers": [], "port": 0})
    }

    fn built_inbound(tag: &str) -> BuiltInbound {
        BuiltInbound {
            entry: BuiltEntry {
                kind: "wireguard".to_string(),
                data: serde_json::to_vec(&settings()).expect("settings"),
            },
            tag: tag.to_string(),
            ports: vec![0],
            listen: Some("127.0.0.1".to_string()),
            stream_settings_json: None,
            sniffing_json: None,
        }
    }

    async fn new_handler(tag: &str) -> Arc<xray_proxy_wireguard::WireguardInboundHandler> {
        let data = serde_json::to_vec(&settings()).expect("settings");
        let (config, port) =
            parse_wireguard_inbound_config(&data).expect("wireguard inbound settings");
        Arc::new(
            xray_proxy_wireguard::WireguardInboundHandler::new(tag, &config, port, fake_dispatch())
                .await
                .expect("wireguard inbound handler"),
        )
    }

    fn ctx() -> Arc<xray_frame::PluginContext> {
        Arc::new(xray_frame::PluginContext::for_plugin("wg-i1kgv"))
    }

    fn died(tag: &str) -> Option<String> {
        dead_inbound_serves().into_iter().find(|(t, _)| t == tag).map(|(_, r)| r)
    }

    /// 验收 ①：生产入口启动 WG 入站后不记死亡，运行期 serve 壳也不得自行结束。
    ///
    /// 修前：serve future = `start()`（立即返回）⇒ 壳随即结束并落死亡台账。
    #[tokio::test]
    async fn wireguard_inbound_start_does_not_record_serve_death() {
        let tag = "wg-i1kgv-start";
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(fake_dispatch());
        let token = CancellationToken::new();
        let mut handles = spawn_one_inbound(&built_inbound(tag), ohm, None, token.clone(), None)
            .await
            .expect("wireguard inbound 装配");
        assert_eq!(handles.len(), 1, "wireguard inbound 必返回 1 个 serve 句柄");
        let handle = handles.remove(0);
        // 让渡推进 serve 壳到它的第一个等待点（修后：等主任务结局；修前：已结束）。
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        assert!(
            !handle.is_finished(),
            "运行期 serve 壳不得结束（修前 start() 立即返回 ⇒ 壳结束并记假死亡）"
        );
        assert_eq!(died(tag), None, "启动不是死亡（bd i1kgv）");

        token.cancel();
        tokio::time::timeout(Duration::from_secs(10), handle)
            .await
            .expect("停机后 serve 句柄必须收敛")
            .expect("监视壳自身不得 panic");
        assert_eq!(died(tag), None, "停机不是死亡");
    }

    /// 验收 ②：停机不记账，且主任务确实终止（让渡等终局，不用计时断言）。
    #[tokio::test]
    async fn wireguard_shutdown_stops_main_task_without_death() {
        let tag = "wg-i1kgv-shutdown";
        let handler = new_handler(tag).await;
        let token = CancellationToken::new();
        let handle =
            spawn_wireguard_serve(&ctx(), tag.to_string(), token.clone(), Arc::clone(&handler))
                .expect("unbounded test ctx admits serve task");
        // 确定性排序：先等主任务真的被启动，再停机——否则监视壳可能先判令牌、
        // serve future 从未被 poll（主任务压根没起，后面的「已终局」断言无意义）。
        tokio::time::timeout(Duration::from_secs(10), async {
            while !handler.main_task_started() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("serve future 必须先启动 WG 主任务");
        token.cancel();
        tokio::time::timeout(Duration::from_secs(10), handle)
            .await
            .expect("停机后 serve 句柄必须收敛")
            .expect("监视壳自身不得 panic");
        tokio::time::timeout(Duration::from_secs(10), async {
            while !handler.main_task_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("停机后 WG 主任务必须已终局（不能只靠 future drop 停任务）");
        assert_eq!(died(tag), None, "停机不是死亡");
    }

    /// 验收 ③：主任务自行结束 ⇒ 死亡台账一条，reason 指向真实原因。
    #[tokio::test]
    async fn wireguard_main_task_self_exit_records_real_reason() {
        let tag = "wg-i1kgv-self-exit";
        let handler = new_handler(tag).await;
        let handle = spawn_wireguard_serve(
            &ctx(),
            tag.to_string(),
            CancellationToken::new(),
            Arc::clone(&handler),
        )
        .expect("unbounded test ctx admits serve task");
        // 注入「自行结束」（permit 留存 ⇒ 主任务是否已启动都不影响时序）。
        handler.inject_main_task_exit();
        tokio::time::timeout(Duration::from_secs(10), handle)
            .await
            .expect("主任务自行结束后 serve 句柄必须收敛")
            .expect("监视壳自身不得 panic");
        let reason = died(tag).expect("主任务自行结束必须落死亡台账");
        assert!(reason.contains("injected exit"), "reason 必须指向真实原因，got: {reason}");
        assert!(!reason.contains("listener gone"), "reason 不得是旧的假死亡文案：{reason}");
    }
}

// ============ bd kl09u：tuic 入站 serve 死亡记账 ============

/// tuic 的 `start()` 同 WG（见上）：只把 accept 循环投进 handler 自持 scope 便返回
/// （不是 serve loop），监视壳却把「serve future 结束 + 令牌未取消」判为死亡 ⇒ 每次
/// 启动都记一条假死亡 `serve loop ended without error (listener gone)`，且停机后
/// accept 循环无人去停。三条契约同 i1kgv：①生产入口启动不记账；②停机不记账且主任务
/// 确实终止；③主任务自行结束仍记账，reason 指向真实原因。
mod tuic_serve_death {
    use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

    use serde_json::json;
    use tokio_util::sync::CancellationToken;
    use xray_app_dispatcher::{DispatchHandler, default::SimpleOhm};
    use xray_common::net::destination::Destination;
    use xray_conf::{BuiltEntry, BuiltInbound};
    use xray_transport::link::Link;

    use crate::{
        arm_builders::inbound::spawn_tuic_serve,
        inbound::{dead_inbound_serves, parse_tuic_inbound_config, spawn_one_inbound},
    };

    /// 默认出站替身（tuic 装配门要求有 default handler；dispatch 不做事）。
    #[derive(Debug)]
    struct FakeOutbound;

    impl DispatchHandler for FakeOutbound {
        fn tag(&self) -> &str {
            "tuic-kl09u-fake-outbound"
        }

        fn dispatch(
            &self,
            _dest: &Destination,
            _link: Link,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
            Box::pin(async {})
        }
    }

    fn fake_dispatch() -> Arc<dyn DispatchHandler> {
        Arc::new(FakeOutbound)
    }

    /// 最小合法 tuic 入站 settings（uuid + password 必填；证书缺省 rcgen 自签）。
    fn settings() -> serde_json::Value {
        json!({"uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "password": "kl09u"})
    }

    fn built_inbound(tag: &str) -> BuiltInbound {
        BuiltInbound {
            entry: BuiltEntry {
                kind: "tuic".to_string(),
                data: serde_json::to_vec(&settings()).expect("settings"),
            },
            tag: tag.to_string(),
            ports: vec![0],
            listen: Some("127.0.0.1".to_string()),
            stream_settings_json: None,
            sniffing_json: None,
        }
    }

    /// 经生产解析器建 handler（`127.0.0.1:0` ⇒ 绑临时端口）。
    fn new_handler() -> Arc<xray_proxy_tuic::TuicInboundHandler> {
        let data = serde_json::to_vec(&settings()).expect("settings");
        Arc::new(
            parse_tuic_inbound_config(&data, "127.0.0.1:0", None)
                .expect("tuic inbound handler")
                .with_dispatch(fake_dispatch()),
        )
    }

    fn ctx() -> Arc<xray_frame::PluginContext> {
        Arc::new(xray_frame::PluginContext::for_plugin("tuic-kl09u"))
    }

    fn died(tag: &str) -> Option<String> {
        dead_inbound_serves().into_iter().find(|(t, _)| t == tag).map(|(_, r)| r)
    }

    /// 验收 ①：生产入口启动 tuic 入站后不记死亡，运行期 serve 壳也不得自行结束。
    ///
    /// 修前：serve future = `start()`（立即返回）⇒ 壳随即结束并落死亡台账。
    #[tokio::test]
    async fn tuic_inbound_start_does_not_record_serve_death() {
        let tag = "tuic-kl09u-start";
        let ohm = Arc::new(SimpleOhm::new());
        ohm.set_default(fake_dispatch());
        let token = CancellationToken::new();
        let mut handles = spawn_one_inbound(&built_inbound(tag), ohm, None, token.clone(), None)
            .await
            .expect("tuic inbound 装配");
        assert_eq!(handles.len(), 1, "tuic inbound 必返回 1 个 serve 句柄");
        let handle = handles.remove(0);
        // 让渡推进 serve 壳到它的第一个等待点（修后：等主任务结局；修前：已结束）。
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        assert!(
            !handle.is_finished(),
            "运行期 serve 壳不得结束（修前 start() 立即返回 ⇒ 壳结束并记假死亡）"
        );
        assert_eq!(died(tag), None, "启动不是死亡（bd kl09u）");

        token.cancel();
        tokio::time::timeout(Duration::from_secs(10), handle)
            .await
            .expect("停机后 serve 句柄必须收敛")
            .expect("监视壳自身不得 panic");
        assert_eq!(died(tag), None, "停机不是死亡");
    }

    /// 验收 ②：停机不记账，且主任务确实终止（让渡等终局，不用计时断言）；排空后
    /// arm scope 的 in_flight 归零。
    #[tokio::test]
    async fn tuic_shutdown_stops_main_task_without_death() {
        let tag = "tuic-kl09u-shutdown";
        let handler = new_handler();
        let ctx = ctx();
        let token = CancellationToken::new();
        let handle = spawn_tuic_serve(&ctx, tag.to_string(), token.clone(), Arc::clone(&handler))
            .expect("unbounded test ctx admits serve task");
        // 确定性排序：先等主任务真的被启动，再停机——否则监视壳可能先判令牌、
        // serve future 从未被 poll（主任务压根没起，后面的「已终局」断言无意义）。
        tokio::time::timeout(Duration::from_secs(10), async {
            while !handler.main_task_started() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("serve future 必须先启动 tuic 主任务");
        token.cancel();
        tokio::time::timeout(Duration::from_secs(10), handle)
            .await
            .expect("停机后 serve 句柄必须收敛")
            .expect("监视壳自身不得 panic");
        tokio::time::timeout(Duration::from_secs(10), async {
            while !handler.main_task_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("停机后 tuic 主任务必须已终局（不能只靠 future drop 停任务）");
        assert_eq!(ctx.arm_scope().in_flight(), 0, "排空后 arm scope in_flight 必须归零");
        assert_eq!(died(tag), None, "停机不是死亡");
    }

    /// 验收 ③：主任务自行结束 ⇒ 死亡台账一条，reason 指向真实原因。
    #[tokio::test]
    async fn tuic_main_task_self_exit_records_real_reason() {
        let tag = "tuic-kl09u-self-exit";
        let handler = new_handler();
        let handle = spawn_tuic_serve(
            &ctx(),
            tag.to_string(),
            CancellationToken::new(),
            Arc::clone(&handler),
        )
        .expect("unbounded test ctx admits serve task");
        // 注入「自行结束」（permit 留存 ⇒ 主任务是否已启动都不影响时序）。
        handler.inject_main_task_exit();
        tokio::time::timeout(Duration::from_secs(10), handle)
            .await
            .expect("主任务自行结束后 serve 句柄必须收敛")
            .expect("监视壳自身不得 panic");
        let reason = died(tag).expect("主任务自行结束必须落死亡台账");
        assert!(reason.contains("injected exit"), "reason 必须指向真实原因，got: {reason}");
        assert!(!reason.contains("listener gone"), "reason 不得是旧的假死亡文案：{reason}");
    }
}
