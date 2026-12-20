//! Proxyman control-plane 配置的共享 TypedMessage 解码器（GH #396 / bd inv04）。
//!
//! Go 基准 `common/serial/typed_message.go`：`TypedMessage{type, value}` 的 `type`
//! 是 protobuf 全限定消息名，`value` 是该消息的 protobuf wire 字节。本模块是
//! inbound（`built_inbound_from_proto`）与 outbound（`built_outbound_from_proto`）
//! **共用**的唯一解码入口：
//!
//! - 严格按 `TypedMessage.type` 精确匹配期望类型名，再 `prost` 解码 `value`；
//!   类型名不符即使在字节层"恰好能解"也拒绝（不按字节猜类型/格式）；
//! - 解码后的 prost 消息转成内部 [`BuiltInbound`] / [`BuiltOutbound`] 契约 （内部下游仍消费 Go
//!   config JSON 形态的 `serde_json::Value`）；
//! - **不做 JSON/protobuf 猜测**。Rust CLI（`xray api add-inbound/add-outbound`、 `xray convert
//!   pb`）的历史 JSON 方言另走一条**显式隔离**的便利路径：其 `TypedMessage.type` 必须带
//!   `xray.rust.json.` 前缀（见 [`JSON_CONVENIENCE_PREFIX`]），服务端按类型名显式分派到
//!   [`legacy_json`]， 标准 `xray.*` 类型名下出现 JSON 字节一律按 protobuf 解码失败拒绝。

use serde_json::{Map, Value, json};
use xray_conf::{BuiltEntry, BuiltInbound, BuiltOutbound};
use xray_proto::xray::{
    app::proxyman::{MultiplexingConfig, ReceiverConfig, SenderConfig, SniffingConfig},
    common::{
        net::{IpOrDomain, PortList},
        serial::TypedMessage,
    },
    core::{
        InboundHandlerConfig as ProtoInboundConfig,
        OutboundHandlerConfig as OutboundHandlerConfigProto,
    },
    transport::internet::DomainStrategy,
};

mod finalmask;
mod geodata;
mod legacy_json;
mod proxy;
mod proxy_ext;
mod proxy_ss;
mod stream;
mod stream_security;
#[cfg(test)]
mod tests_ext;

/// inbound `receiver_settings` 的 Go 类型名（`xray.app.proxyman.ReceiverConfig`）。
pub(crate) const RECEIVER_CONFIG_TYPE_URL: &str = "xray.app.proxyman.ReceiverConfig";
/// outbound `sender_settings` 的 Go 类型名（`xray.app.proxyman.SenderConfig`）。
pub(crate) const SENDER_CONFIG_TYPE_URL: &str = "xray.app.proxyman.SenderConfig";
/// Rust CLI JSON 便利方言的显式类型名前缀（非 Go wire）。
///
/// 仅用于保持 `xray-cli` 现有 JSON 构造调用方可工作；标准类型名（不带该前缀）
/// 永远按 protobuf wire 严格解码。
pub(crate) const JSON_CONVENIENCE_PREFIX: &str = "xray.rust.json.";

/// TypedMessage 解码/转换错误。
#[derive(Debug, thiserror::Error)]
pub(crate) enum TypedMessageError {
    /// 类型名与期望不符（先校验类型名，不尝试解码）。
    #[error("{field}: expected TypedMessage type `{expected}`, got `{actual}`")]
    WrongType { field: &'static str, expected: String, actual: String },
    /// protobuf wire 解码失败（错误文案保留 prost 原文）。
    #[error("{field}: decode protobuf `{type_url}`: {source}")]
    Decode { field: &'static str, type_url: String, source: prost::DecodeError },
    /// 字段语义非法（范围/缺失/不可表示）。
    #[error("{field}: {message}")]
    Invalid { field: &'static str, message: String },
    /// 未支持的 TypedMessage 类型名。
    #[error("{field}: unsupported TypedMessage type `{type_url}`")]
    UnsupportedType { field: &'static str, type_url: String },
}

pub(crate) fn invalid(field: &'static str, message: impl Into<String>) -> TypedMessageError {
    TypedMessageError::Invalid { field, message: message.into() }
}

pub(crate) fn unsupported_type(field: &'static str, type_url: &str) -> TypedMessageError {
    TypedMessageError::UnsupportedType { field, type_url: type_url.to_string() }
}

/// 严格按类型名解码：`tm.type` 必须精确等于 `expected_type`，再解 protobuf wire。
pub(crate) fn decode_typed<T: prost::Message + Default>(
    tm: &TypedMessage,
    expected_type: &str,
    field: &'static str,
) -> Result<T, TypedMessageError> {
    if tm.r#type != expected_type {
        return Err(TypedMessageError::WrongType {
            field,
            expected: expected_type.to_string(),
            actual: tm.r#type.clone(),
        });
    }
    T::decode(tm.value.as_slice()).map_err(|source| TypedMessageError::Decode {
        field,
        type_url: expected_type.to_string(),
        source,
    })
}

/// 是否显式走 Rust CLI JSON 便利方言（只看类型名前缀，不嗅探字节）。
pub(crate) fn is_json_convenience(type_url: &str) -> bool {
    type_url.starts_with(JSON_CONVENIENCE_PREFIX)
}

/// receiver_settings 转换产物（对应 [`BuiltInbound`] 的接收侧字段）。
pub(crate) struct ReceiverFields {
    pub(crate) ports: Vec<u16>,
    pub(crate) listen: Option<String>,
    pub(crate) stream_settings_json: Option<Value>,
    pub(crate) sniffing_json: Option<Value>,
}

/// sender_settings 转换产物（对应 [`BuiltOutbound`] 的发送侧字段）。
pub(crate) struct SenderFields {
    pub(crate) send_through: Option<String>,
    pub(crate) stream_settings_json: Option<Value>,
    pub(crate) proxy_settings_json: Option<Value>,
    pub(crate) mux_json: Option<Value>,
    pub(crate) target_strategy: Option<String>,
}

/// proto `InboundHandlerConfig` → [`BuiltInbound`]（共享解码入口）。
pub(crate) fn built_inbound_from_proto(
    cfg: &ProtoInboundConfig,
) -> Result<BuiltInbound, TypedMessageError> {
    let proxy_tm = cfg
        .proxy_settings
        .as_ref()
        .ok_or_else(|| invalid("proxy_settings", "TypedMessage is required"))?;
    let (kind, mut settings_json) = if is_json_convenience(&proxy_tm.r#type) {
        legacy_json::decode_inbound_proxy_json(proxy_tm)?
    } else {
        proxy::decode_inbound_proxy_settings(proxy_tm)?
    };
    let receiver = decode_receiver_settings(cfg.receiver_settings.as_ref())?;
    if kind == "wireguard" {
        apply_wireguard_inbound_port(&mut settings_json, &receiver.ports)?;
    }
    let data = serde_json::to_vec(&settings_json)
        .map_err(|e| invalid("proxy_settings", format!("encode settings JSON: {e}")))?;
    Ok(BuiltInbound {
        entry: BuiltEntry { kind, data },
        tag: cfg.tag.clone(),
        ports: receiver.ports,
        listen: receiver.listen,
        stream_settings_json: receiver.stream_settings_json,
        sniffing_json: receiver.sniffing_json,
    })
}

/// proto `OutboundHandlerConfig` → [`BuiltOutbound`]（共享解码入口）。
pub(crate) fn built_outbound_from_proto(
    cfg: &OutboundHandlerConfigProto,
) -> Result<BuiltOutbound, TypedMessageError> {
    let proxy_tm = cfg
        .proxy_settings
        .as_ref()
        .ok_or_else(|| invalid("proxy_settings", "TypedMessage is required"))?;
    let (kind, settings_json) = if is_json_convenience(&proxy_tm.r#type) {
        legacy_json::decode_outbound_proxy_json(proxy_tm)?
    } else {
        proxy::decode_outbound_proxy_settings(proxy_tm)?
    };
    let data = serde_json::to_vec(&settings_json)
        .map_err(|e| invalid("proxy_settings", format!("encode settings JSON: {e}")))?;
    let sender = decode_sender_settings(cfg.sender_settings.as_ref())?;
    Ok(BuiltOutbound {
        entry: BuiltEntry { kind, data },
        tag: cfg.tag.clone(),
        send_through: sender.send_through,
        stream_settings_json: sender.stream_settings_json,
        proxy_settings_json: sender.proxy_settings_json,
        mux_json: sender.mux_json,
        target_strategy: sender.target_strategy,
    })
}

/// Go wireguard 入站监听端口由 receiver_settings 的 PortList 决定（Go
/// `session.Inbound.Source.Port`），而 Rust 内部协议解析读 settings JSON 的 `port`
/// （缺省 51820）。proto 的 `DeviceConfig` 本身不含端口 ⇒ 从 ReceiverConfig 注入。
fn apply_wireguard_inbound_port(
    settings: &mut Value,
    ports: &[u16],
) -> Result<(), TypedMessageError> {
    if ports.is_empty() {
        return Ok(());
    }
    if ports.len() != 1 {
        return Err(invalid(
            "receiver_settings",
            format!("wireguard inbound requires exactly one listen port, got {}", ports.len()),
        ));
    }
    let Some(obj) = settings.as_object_mut() else {
        return Ok(());
    };
    if obj.contains_key("port") {
        return Ok(());
    }
    obj.insert("port".into(), Value::from(ports[0]));
    Ok(())
}

fn decode_receiver_settings(
    tm: Option<&TypedMessage>,
) -> Result<ReceiverFields, TypedMessageError> {
    let Some(tm) = tm else {
        return Ok(ReceiverFields {
            ports: Vec::new(),
            listen: None,
            stream_settings_json: None,
            sniffing_json: None,
        });
    };
    if is_json_convenience(&tm.r#type) {
        return legacy_json::decode_receiver_json(tm);
    }
    let cfg: ReceiverConfig = decode_typed(tm, RECEIVER_CONFIG_TYPE_URL, "receiver_settings")?;
    // `receive_original_destination` 在内部模型无独立字段：Go conf 仅从
    // dokodemo-door 的 settings.followRedirect 派生该位，而 Rust 消费方
    // （`parse_dokodemo_settings`）直接读 settings.followRedirect，等价信息已在
    // `proxy_settings` 里，故此处不丢有效信息（Go 直接构造 proto 时由协议侧兜底）。
    Ok(ReceiverFields {
        ports: match &cfg.port_list {
            Some(pl) => port_list_to_ports(pl)?,
            None => Vec::new(),
        },
        listen: cfg
            .listen
            .as_ref()
            .map(|l| ip_or_domain_to_string(l, "receiver_settings"))
            .transpose()?,
        stream_settings_json: cfg
            .stream_settings
            .as_ref()
            .map(stream::stream_config_to_json)
            .transpose()?,
        sniffing_json: cfg.sniffing_settings.as_ref().map(sniffing_config_to_json).transpose()?,
    })
}

fn decode_sender_settings(tm: Option<&TypedMessage>) -> Result<SenderFields, TypedMessageError> {
    let Some(tm) = tm else {
        return Ok(SenderFields {
            send_through: None,
            stream_settings_json: None,
            proxy_settings_json: None,
            mux_json: None,
            target_strategy: None,
        });
    };
    if is_json_convenience(&tm.r#type) {
        return legacy_json::decode_sender_json(tm);
    }
    let cfg: SenderConfig = decode_typed(tm, SENDER_CONFIG_TYPE_URL, "sender_settings")?;
    let send_through = match (&cfg.via, cfg.via_cidr.as_str()) {
        (Some(via), "") => Some(ip_or_domain_to_string(via, "sender_settings")?),
        (Some(via), cidr) => {
            let addr = ip_or_domain_to_string(via, "sender_settings")?;
            Some(format!("{addr}/{cidr}"))
        },
        (None, "") => None,
        (None, _) => {
            return Err(invalid("sender_settings", "viaCidr is set without via"));
        },
    };
    let mux_json = cfg.multiplex_settings.as_ref().map(multiplex_config_to_json).transpose()?;
    Ok(SenderFields {
        send_through,
        stream_settings_json: cfg
            .stream_settings
            .as_ref()
            .map(stream::stream_config_to_json)
            .transpose()?,
        proxy_settings_json: None,
        mux_json,
        target_strategy: domain_strategy_name(cfg.target_strategy)?,
    })
}

/// proto `IPOrDomain` → 字符串（4/16 字节 IP 或域名；空/非法长度拒）。
pub(crate) fn ip_or_domain_to_string(
    iod: &IpOrDomain,
    field: &'static str,
) -> Result<String, TypedMessageError> {
    use xray_proto::xray::common::net::ip_or_domain::Address;
    match iod.address.as_ref() {
        Some(Address::Ip(bytes)) => match bytes.len() {
            4 => {
                let mut octets = [0u8; 4];
                octets.copy_from_slice(bytes);
                Ok(std::net::Ipv4Addr::from(octets).to_string())
            },
            16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(bytes);
                Ok(std::net::Ipv6Addr::from(octets).to_string())
            },
            n => Err(invalid(field, format!("invalid IP length {n} (expected 4 or 16)"))),
        },
        Some(Address::Domain(domain)) => Ok(domain.clone()),
        None => Err(invalid(field, "empty IPOrDomain address")),
    }
}

/// proto `PortList` → 端口集合（每 range 闭区间展开；越界/倒序拒）。
pub(crate) fn port_list_to_ports(pl: &PortList) -> Result<Vec<u16>, TypedMessageError> {
    let mut ports = Vec::new();
    for range in &pl.range {
        let from = u16::try_from(range.from).map_err(|_| {
            invalid("receiver_settings", format!("port {} out of u16 range", range.from))
        })?;
        let to = u16::try_from(range.to).map_err(|_| {
            invalid("receiver_settings", format!("port {} out of u16 range", range.to))
        })?;
        if from > to {
            return Err(invalid(
                "receiver_settings",
                format!("invalid port range: from {from} > to {to}"),
            ));
        }
        ports.extend(from..=to);
    }
    Ok(ports)
}

/// proto `MultiplexingConfig` → 内部 `MuxConfig` JSON（字段名对齐 `xray_conf::MuxConfig`）。
fn multiplex_config_to_json(cfg: &MultiplexingConfig) -> Result<Value, TypedMessageError> {
    let concurrency = i16::try_from(cfg.concurrency).map_err(|_| {
        invalid(
            "sender_settings",
            format!("multiplex concurrency {} out of i16 range", cfg.concurrency),
        )
    })?;
    let xudp_concurrency = i16::try_from(cfg.xudp_concurrency).map_err(|_| {
        invalid(
            "sender_settings",
            format!("multiplex xudpConcurrency {} out of i16 range", cfg.xudp_concurrency),
        )
    })?;
    Ok(json!({
        "enabled": cfg.enabled,
        "concurrency": concurrency,
        "xudpConcurrency": xudp_concurrency,
        "xudpProxyUDP443": cfg.xudp_proxy_udp443,
    }))
}

/// proto `DomainStrategy` → Go config JSON 的 `targetStrategy` 字符串（AsIs 等价缺省 → None）。
fn domain_strategy_name(value: i32) -> Result<Option<String>, TypedMessageError> {
    let strategy = DomainStrategy::try_from(value).map_err(|_| {
        invalid("sender_settings", format!("unknown targetStrategy enum value {value}"))
    })?;
    let name = match strategy {
        DomainStrategy::AsIs => return Ok(None),
        DomainStrategy::UseIp => "UseIP",
        DomainStrategy::UseIp4 => "UseIPv4",
        DomainStrategy::UseIp6 => "UseIPv6",
        DomainStrategy::UseIp46 => "UseIPv4v6",
        DomainStrategy::UseIp64 => "UseIPv6v4",
        DomainStrategy::ForceIp => "ForceIP",
        DomainStrategy::ForceIp4 => "ForceIPv4",
        DomainStrategy::ForceIp6 => "ForceIPv6",
        DomainStrategy::ForceIp46 => "ForceIPv4v6",
        DomainStrategy::ForceIp64 => "ForceIPv6v4",
    };
    Ok(Some(name.to_string()))
}

/// proto `SniffingConfig` → 内部 `xray_conf::SniffingConfig` JSON 形态。
pub(crate) fn sniffing_config_to_json(cfg: &SniffingConfig) -> Result<Value, TypedMessageError> {
    let domains: Vec<Value> = cfg
        .domains_excluded
        .iter()
        .map(|r| geodata::domain_rule_to_string(r, "sniffing_settings").map(Value::String))
        .collect::<Result<_, _>>()?;
    let ips: Vec<Value> = cfg
        .ips_excluded
        .iter()
        .map(|r| geodata::ip_rule_to_string(r, "sniffing_settings").map(Value::String))
        .collect::<Result<_, _>>()?;
    let mut obj = Map::new();
    obj.insert("enabled".into(), Value::Bool(cfg.enabled));
    obj.insert(
        "destOverride".into(),
        Value::Array(cfg.destination_override.iter().cloned().map(Value::String).collect()),
    );
    obj.insert("domainsExcluded".into(), Value::Array(domains));
    obj.insert("ipsExcluded".into(), Value::Array(ips));
    obj.insert("metadataOnly".into(), Value::Bool(cfg.metadata_only));
    obj.insert("routeOnly".into(), Value::Bool(cfg.route_only));
    Ok(Value::Object(obj))
}

#[cfg(test)]
mod tests {
    use prost::Message as _;
    use xray_proto::xray::{
        common::{
            net::{PortRange, ip_or_domain::Address},
            protocol::{ServerEndpoint, User},
        },
        core::{InboundHandlerConfig, OutboundHandlerConfig},
        proxy::{freedom, socks, trojan, vless},
        transport::internet::{StreamConfig, TransportConfig, tls, websocket},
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

    #[test]
    fn port_list_validates_and_expands_ranges() {
        let pl = PortList {
            range: vec![PortRange { from: 1000, to: 1002 }, PortRange { from: 2000, to: 2000 }],
        };
        assert_eq!(port_list_to_ports(&pl).unwrap(), vec![1000, 1001, 1002, 2000]);
        let bad = PortList { range: vec![PortRange { from: 10, to: 5 }] };
        assert!(port_list_to_ports(&bad).is_err());
        let overflow = PortList { range: vec![PortRange { from: 65536, to: 65537 }] };
        assert!(port_list_to_ports(&overflow).is_err());
    }

    /// Go 兼容 wire 字节 fixture（手写 protobuf，不依赖本仓 prost 编码）：
    /// `ReceiverConfig{port_list: PortList{range: [10000..=10000]},
    /// listen: IPOrDomain{domain: "127.0.0.1"}}`。
    #[test]
    fn go_wire_receiver_config_fixture_decodes_ports_and_listen() {
        let mut wire: Vec<u8> = vec![
            // field 1 (port_list), wire type 2, 8-byte PortList
            0x0a, 0x08, // PortList.range[0], 6-byte PortRange
            0x0a, 0x06, // from=10000 (varint 0x90 0x4e), to=10000
            0x08, 0x90, 0x4e, 0x10, 0x90, 0x4e,
        ];
        // field 2 (listen) = IPOrDomain{domain:"127.0.0.1"} -> 11 bytes
        let mut listen_msg = vec![0x12, 9];
        listen_msg.extend_from_slice(b"127.0.0.1");
        wire.push(0x12);
        wire.push(listen_msg.len() as u8);
        wire.extend_from_slice(&listen_msg);

        let cfg = inbound(
            tm(
                "xray.proxy.blackhole.Config",
                &xray_proto::xray::proxy::blackhole::Config::default(),
            ),
            Some(TypedMessage { r#type: RECEIVER_CONFIG_TYPE_URL.into(), value: wire }),
        );
        let ib = built_inbound_from_proto(&cfg).expect("Go wire fixture must decode");
        assert_eq!(ib.ports, vec![10000]);
        assert_eq!(ib.listen.as_deref(), Some("127.0.0.1"));
        assert_eq!(ib.entry.kind, "blackhole");
    }

    #[test]
    fn sender_config_fixture_preserves_stream_mux_target_strategy() {
        let stream = StreamConfig {
            protocol_name: "websocket".into(),
            transport_settings: vec![TransportConfig {
                protocol_name: "websocket".into(),
                settings: Some(tm(
                    "xray.transport.internet.websocket.Config",
                    &websocket::Config {
                        host: "example.com".into(),
                        path: "/ws".into(),
                        accept_proxy_protocol: true,
                        ed: 2048,
                        heartbeat_period: 15,
                        ..Default::default()
                    },
                )),
            }],
            security_type: "xray.transport.internet.tls.Config".into(),
            security_settings: vec![tm(
                "xray.transport.internet.tls.Config",
                &tls::Config {
                    server_name: "sni.example.com".into(),
                    next_protocol: vec!["h2".into(), "http/1.1".into()],
                    enable_session_resumption: true,
                    fingerprint: "chrome".into(),
                    ..Default::default()
                },
            )],
            ..Default::default()
        };
        let sender = SenderConfig {
            via: Some(ip4_address([203, 0, 113, 7])),
            via_cidr: String::new(),
            stream_settings: Some(stream),
            multiplex_settings: Some(MultiplexingConfig {
                enabled: true,
                concurrency: 6,
                xudp_concurrency: 12,
                xudp_proxy_udp443: "skip".into(),
            }),
            target_strategy: DomainStrategy::ForceIp as i32,
        };
        let proxy = tm(
            "xray.proxy.freedom.Config",
            &freedom::Config {
                domain_strategy: DomainStrategy::UseIp as i32,
                user_level: 2,
                proxy_protocol: 1,
                ..Default::default()
            },
        );
        let ob =
            built_outbound_from_proto(&outbound(proxy, Some(tm(SENDER_CONFIG_TYPE_URL, &sender))))
                .expect("Go-compatible SenderConfig fixture must decode");
        assert_eq!(ob.entry.kind, "freedom");
        let settings: Value = serde_json::from_slice(&ob.entry.data).expect("settings json");
        assert_eq!(settings["domainStrategy"], "UseIP");
        assert_eq!(settings["userLevel"], 2);
        assert_eq!(ob.send_through.as_deref(), Some("203.0.113.7"));
        let stream = ob.stream_settings_json.as_ref().expect("streamSettings preserved");
        assert_eq!(stream["network"], "websocket");
        assert_eq!(stream["wsSettings"]["host"], "example.com");
        assert_eq!(stream["wsSettings"]["path"], "/ws");
        assert_eq!(stream["wsSettings"]["acceptProxyProtocol"], true);
        assert_eq!(stream["security"], "tls");
        assert_eq!(stream["tlsSettings"]["serverName"], "sni.example.com");
        assert_eq!(stream["tlsSettings"]["fingerprint"], "chrome");
        let mux = ob.mux_json.as_ref().expect("multiplexSettings preserved");
        assert_eq!(mux["enabled"], true);
        assert_eq!(mux["concurrency"], 6);
        assert_eq!(mux["xudpConcurrency"], 12);
        assert_eq!(mux["xudpProxyUDP443"], "skip");
        assert_eq!(ob.target_strategy.as_deref(), Some("ForceIP"));
    }

    #[test]
    fn socks_vless_trojan_proxy_settings_decode() {
        // SOCKS inbound
        let mut accounts = std::collections::HashMap::new();
        accounts.insert("alice".to_string(), "secret".to_string());
        let socks_cfg = socks::ServerConfig {
            auth_type: socks::AuthType::Password as i32,
            accounts,
            address: Some(ip4_address([127, 0, 0, 1])),
            udp_enabled: true,
            user_level: 3,
        };
        let ib = built_inbound_from_proto(&inbound(
            tm("xray.proxy.socks.ServerConfig", &socks_cfg),
            Some(tm(
                RECEIVER_CONFIG_TYPE_URL,
                &ReceiverConfig {
                    port_list: Some(PortList { range: vec![PortRange { from: 1080, to: 1080 }] }),
                    listen: Some(domain_address("127.0.0.1")),
                    ..Default::default()
                },
            )),
        ))
        .expect("socks server config");
        assert_eq!(ib.entry.kind, "socks");
        assert_eq!(ib.ports, vec![1080]);
        let v: Value = serde_json::from_slice(&ib.entry.data).unwrap();
        assert_eq!(v["auth"], "password");
        assert_eq!(v["accounts"][0]["user"], "alice");
        assert_eq!(v["udp"], true);
        assert_eq!(v["ip"], "127.0.0.1");

        // VLESS inbound
        let vless_cfg = vless::inbound::Config {
            users: vec![User {
                level: 1,
                email: "u@example.com".into(),
                account: Some(tm(
                    "xray.proxy.vless.Account",
                    &vless::Account {
                        id: "66ad4540-b58c-4ad2-9926-ea63445a9b57".into(),
                        flow: "xtls-rprx-vision".into(),
                        ..Default::default()
                    },
                )),
            }],
            decryption: "none".into(),
            ..Default::default()
        };
        let ib = built_inbound_from_proto(&inbound(
            tm("xray.proxy.vless.inbound.Config", &vless_cfg),
            Some(tm(RECEIVER_CONFIG_TYPE_URL, &ReceiverConfig::default())),
        ))
        .expect("vless inbound config");
        assert_eq!(ib.entry.kind, "vless");
        let v: Value = serde_json::from_slice(&ib.entry.data).unwrap();
        assert_eq!(v["decryption"], "none");
        assert_eq!(v["clients"][0]["id"], "66ad4540-b58c-4ad2-9926-ea63445a9b57");
        assert_eq!(v["clients"][0]["flow"], "xtls-rprx-vision");

        // Trojan inbound
        let trojan_cfg = trojan::ServerConfig {
            users: vec![User {
                level: 2,
                email: "t@example.com".into(),
                account: Some(tm(
                    "xray.proxy.trojan.Account",
                    &trojan::Account { password: "pw".into() },
                )),
            }],
            fallbacks: vec![],
        };
        let ib = built_inbound_from_proto(&inbound(
            tm("xray.proxy.trojan.ServerConfig", &trojan_cfg),
            Some(tm(RECEIVER_CONFIG_TYPE_URL, &ReceiverConfig::default())),
        ))
        .expect("trojan server config");
        assert_eq!(ib.entry.kind, "trojan");
        let v: Value = serde_json::from_slice(&ib.entry.data).unwrap();
        assert_eq!(v["clients"][0]["password"], "pw");
        assert_eq!(v["clients"][0]["email"], "t@example.com");

        // Trojan outbound
        let endpoint = ServerEndpoint {
            address: Some(domain_address("t.example.com")),
            port: 443,
            user: Some(User {
                level: 0,
                email: String::new(),
                account: Some(tm(
                    "xray.proxy.trojan.Account",
                    &trojan::Account { password: "pw".into() },
                )),
            }),
        };
        let ob = built_outbound_from_proto(&outbound(
            tm("xray.proxy.trojan.ClientConfig", &trojan::ClientConfig { server: Some(endpoint) }),
            None,
        ))
        .expect("trojan client config");
        assert_eq!(ob.entry.kind, "trojan");
        let v: Value = serde_json::from_slice(&ob.entry.data).unwrap();
        assert_eq!(v["servers"][0]["address"], "t.example.com");
        assert_eq!(v["servers"][0]["port"], 443);
        assert_eq!(v["servers"][0]["password"], "pw");
    }

    #[test]
    fn invalid_protobuf_wire_bytes_return_protobuf_error() {
        let bad =
            TypedMessage { r#type: RECEIVER_CONFIG_TYPE_URL.into(), value: vec![0xff, 0xff, 0xff] };
        let err = built_inbound_from_proto(&inbound(
            tm(
                "xray.proxy.blackhole.Config",
                &xray_proto::xray::proxy::blackhole::Config::default(),
            ),
            Some(bad),
        ))
        .expect_err("invalid wire must fail");
        assert!(err.to_string().contains("protobuf"), "expected protobuf decode error: {err}");

        let bad_proxy = TypedMessage {
            r#type: "xray.proxy.socks.ServerConfig".into(),
            value: vec![0xff, 0xff, 0xff],
        };
        let err = built_inbound_from_proto(&inbound(bad_proxy, None)).expect_err("invalid wire");
        assert!(err.to_string().contains("protobuf"), "expected protobuf decode error: {err}");
    }

    #[test]
    fn wrong_type_url_rejected_even_if_bytes_decode_as_another_message() {
        // Valid ReceiverConfig bytes whose payload would decode fine, but the
        // TypedMessage.type claims SenderConfig => must reject on type URL alone.
        let receiver = ReceiverConfig {
            port_list: Some(PortList { range: vec![PortRange { from: 8080, to: 8080 }] }),
            ..Default::default()
        };
        let wrong =
            TypedMessage { r#type: SENDER_CONFIG_TYPE_URL.into(), value: receiver.encode_to_vec() };
        let err = built_inbound_from_proto(&inbound(
            tm(
                "xray.proxy.blackhole.Config",
                &xray_proto::xray::proxy::blackhole::Config::default(),
            ),
            Some(wrong),
        ))
        .expect_err("wrong type URL must be rejected");
        assert!(
            err.to_string().contains("expected TypedMessage type"),
            "expected type mismatch error, got: {err}"
        );

        // A valid SOCKS ServerConfig, but tagged as a different proxy type.
        let socks_cfg = socks::ServerConfig {
            auth_type: socks::AuthType::Password as i32,
            ..Default::default()
        };
        let wrong_proxy = TypedMessage {
            r#type: "xray.proxy.trojan.ServerConfig".into(),
            value: socks_cfg.encode_to_vec(),
        };
        let err = built_inbound_from_proto(&inbound(wrong_proxy, None))
            .expect_err("wrong proxy type URL must be rejected");
        assert!(
            err.to_string().contains("decode protobuf") || err.to_string().contains("expected"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn wrong_direction_proxy_type_rejected() {
        let socks_client = tm("xray.proxy.socks.ClientConfig", &socks::ClientConfig::default());
        let err = built_inbound_from_proto(&inbound(socks_client.clone(), None))
            .expect_err("outbound config must be rejected for inbound");
        assert!(err.to_string().contains("outbound proxy config"), "got: {err}");

        let trojan_server = tm("xray.proxy.trojan.ServerConfig", &trojan::ServerConfig::default());
        let err = built_outbound_from_proto(&outbound(trojan_server, None))
            .expect_err("inbound config must be rejected for outbound");
        assert!(err.to_string().contains("inbound proxy config"), "got: {err}");
    }

    #[test]
    fn json_bytes_under_standard_type_urls_are_rejected() {
        let cfg = inbound(
            TypedMessage {
                r#type: "xray.proxy.socks.ServerConfig".into(),
                value: b"{\"auth\":\"password\"}".to_vec(),
            },
            Some(TypedMessage { r#type: RECEIVER_CONFIG_TYPE_URL.into(), value: b"{}".to_vec() }),
        );
        let err = built_inbound_from_proto(&cfg).expect_err("JSON payload must be rejected");
        assert!(err.to_string().contains("protobuf"), "got: {err}");
    }

    #[test]
    fn rust_encode_decode_round_trip_typed_message_wire() {
        // Rust prost encode -> TypedMessage wire decode -> shared decoder -> internal fields.
        let receiver = ReceiverConfig {
            port_list: Some(PortList { range: vec![PortRange { from: 2000, to: 2002 }] }),
            listen: Some(domain_address("127.0.0.1")),
            sniffing_settings: Some(SniffingConfig {
                enabled: true,
                destination_override: vec!["http".into(), "tls".into()],
                metadata_only: true,
                route_only: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        let receiver_tm = TypedMessage {
            r#type: RECEIVER_CONFIG_TYPE_URL.into(),
            value: receiver.encode_to_vec(),
        };
        let encoded = inbound(
            tm(
                "xray.proxy.blackhole.Config",
                &xray_proto::xray::proxy::blackhole::Config::default(),
            ),
            Some(receiver_tm),
        )
        .encode_to_vec();
        let decoded = InboundHandlerConfig::decode(encoded.as_slice()).expect("TypedMessage wire");
        let ib = built_inbound_from_proto(&decoded).expect("round trip inbound");
        assert_eq!(ib.ports, vec![2000, 2001, 2002]);
        assert_eq!(ib.listen.as_deref(), Some("127.0.0.1"));
        let sniff = ib.sniffing_json.as_ref().expect("sniffing preserved");
        assert_eq!(sniff["enabled"], true);
        assert_eq!(sniff["destOverride"], serde_json::json!(["http", "tls"]));
        assert_eq!(sniff["metadataOnly"], true);
        assert_eq!(sniff["routeOnly"], true);
    }
}
