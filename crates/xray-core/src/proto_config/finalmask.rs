//! `StreamConfig.tcpmasks` / `udpmasks` (repeated TypedMessage) → 内部 `finalmask` JSON。
//!
//! Go `infra/conf/transport_internet.go:244-257` 把 JSON `finalmask.tcp[]`/`udp[]`
//! 构建成一组 finalmask proto 消息存进 `StreamConfig.Tcpmasks/Udpmasks`；本模块
//! 做逆映射，产出各 transport 解析器消费的 `{"type","settings"}` 条目。
//!
//! 只接受与掩码所在方向匹配的 proto 类型（TCP 列 / UDP 列与 Go `tcpmaskLoader`
//! `udpmaskLoader` 一致）；其余类型显式 `UnsupportedType`，不静默丢。

use base64::Engine as _;
use serde_json::{Map, Value, json};
use xray_proto::xray::{
    common::serial::TypedMessage,
    transport::internet::finalmask::{
        filter, fragment,
        header::custom::{
            Expr, ExprArg, TcpConfig, TcpItem, TcpSequence, UdpConfig, UdpItem,
            UdpStandaloneConfig, expr_arg,
        },
        mkcp, noise, realm, salamander, sudoku, udphop, xdns, xicmp, xmc,
    },
};

use super::{TypedMessageError, decode_typed, geodata, invalid, unsupported_type};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// TCP 掩码列表 → JSON；空列表返回 `None`。
pub(super) fn finalmask_masks_to_json(
    tcpmasks: &[TypedMessage],
    udpmasks: &[TypedMessage],
) -> Result<Option<Value>, TypedMessageError> {
    if tcpmasks.is_empty() && udpmasks.is_empty() {
        return Ok(None);
    }
    let mut obj = Map::new();
    if !tcpmasks.is_empty() {
        let mut entries = Vec::with_capacity(tcpmasks.len());
        for tm in tcpmasks {
            entries.push(tcp_mask_to_json(tm)?);
        }
        obj.insert("tcp".into(), Value::Array(entries));
    }
    if !udpmasks.is_empty() {
        let mut entries = Vec::with_capacity(udpmasks.len());
        for tm in udpmasks {
            entries.push(udp_mask_to_json(tm)?);
        }
        obj.insert("udp".into(), Value::Array(entries));
    }
    Ok(Some(Value::Object(obj)))
}

fn mask_entry(mask_type: &str, settings: Value) -> Value {
    json!({ "type": mask_type, "settings": settings })
}

/// `xray.transport.internet.finalmask.proxyprotocol.Config`（Go 7daa8e4b）的
/// wire 形态：`{ uint32 version = 1; }`。`protos/` 镜像红线未同步该命名空间，
/// 此处以同 tag 的本地 prost 类型严格解码（wire 与 Go 生成类型一一对应）。
#[derive(Clone, PartialEq, prost::Message)]
struct ProxyProtocolConfig {
    #[prost(uint32, tag = "1")]
    version: u32,
}

/// `xray.transport.internet.finalmask.turn.Config`（Go d936ae39）：`protos/` 红线
/// 未同步 `finalmask.turn` 命名空间，按同 tag 的本地 prost 类型严格解码（wire 与
/// Go config.proto 一一对应：Server{server=1,username=2,password=3}、Config{servers=1,
/// timeout=2,lifetime=3,idle=4,disable_channel_bind=5}）。
#[derive(Clone, PartialEq, prost::Message)]
struct TurnServerConfig {
    #[prost(string, tag = "1")]
    server: String,
    #[prost(string, tag = "2")]
    username: String,
    #[prost(string, tag = "3")]
    password: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct TurnConfig {
    #[prost(message, repeated, tag = "1")]
    servers: Vec<TurnServerConfig>,
    #[prost(int64, tag = "2")]
    timeout: i64,
    #[prost(int64, tag = "3")]
    lifetime: i64,
    #[prost(int64, tag = "4")]
    idle: i64,
    #[prost(bool, tag = "5")]
    disable_channel_bind: bool,
}

fn tcp_mask_to_json(tm: &TypedMessage) -> Result<Value, TypedMessageError> {
    const FIELD: &str = "transport_settings.tcpmasks";
    match tm.r#type.as_str() {
        "xray.transport.internet.finalmask.filter.Config" => {
            let cfg = decode_typed::<filter::Config>(tm, &tm.r#type, FIELD)?;
            Ok(mask_entry("filter", filter_settings(&cfg)?))
        },
        "xray.transport.internet.finalmask.fragment.Config" => {
            let cfg = decode_typed::<fragment::Config>(tm, &tm.r#type, FIELD)?;
            Ok(mask_entry("fragment", fragment_settings(&cfg)?))
        },
        "xray.transport.internet.finalmask.header.custom.TCPConfig" => {
            let cfg = decode_typed::<TcpConfig>(tm, &tm.r#type, FIELD)?;
            Ok(mask_entry("header-custom", tcp_custom_settings(&cfg)?))
        },
        "xray.transport.internet.finalmask.proxyprotocol.Config" => {
            let cfg = decode_typed::<ProxyProtocolConfig>(tm, &tm.r#type, FIELD)?;
            Ok(mask_entry("proxy-protocol", json!({ "version": cfg.version })))
        },
        "xray.transport.internet.finalmask.sudoku.Config" => {
            let cfg = decode_typed::<sudoku::Config>(tm, &tm.r#type, FIELD)?;
            Ok(mask_entry("sudoku", sudoku_settings(&cfg)))
        },
        "xray.transport.internet.finalmask.xmc.Config" => {
            let cfg = decode_typed::<xmc::Config>(tm, &tm.r#type, FIELD)?;
            Ok(mask_entry("xmc", xmc_settings(&cfg)?))
        },
        other => Err(unsupported_type(FIELD, other)),
    }
}

fn udp_mask_to_json(tm: &TypedMessage) -> Result<Value, TypedMessageError> {
    const FIELD: &str = "transport_settings.udpmasks";
    match tm.r#type.as_str() {
        "xray.transport.internet.finalmask.filter.Config" => {
            let cfg = decode_typed::<filter::Config>(tm, &tm.r#type, FIELD)?;
            Ok(mask_entry("filter", filter_settings(&cfg)?))
        },
        "xray.transport.internet.finalmask.header.custom.UDPConfig" => {
            let cfg = decode_typed::<UdpConfig>(tm, &tm.r#type, FIELD)?;
            Ok(mask_entry(
                "header-custom",
                udp_custom_settings("prefix", &cfg.client, &cfg.server)?,
            ))
        },
        "xray.transport.internet.finalmask.header.custom.UDPStandaloneConfig" => {
            let cfg = decode_typed::<UdpStandaloneConfig>(tm, &tm.r#type, FIELD)?;
            Ok(mask_entry(
                "header-custom",
                udp_custom_settings("standalone", &cfg.client, &cfg.server)?,
            ))
        },
        "xray.transport.internet.finalmask.mkcp.original.Config" => {
            let _ = decode_typed::<mkcp::original::Config>(tm, &tm.r#type, FIELD)?;
            Ok(mask_entry("mkcp-legacy", json!({})))
        },
        "xray.transport.internet.finalmask.mkcp.aes128gcm.Config" => {
            let cfg = decode_typed::<mkcp::aes128gcm::Config>(tm, &tm.r#type, FIELD)?;
            Ok(mask_entry("mkcp-legacy", json!({ "value": cfg.password })))
        },
        "xray.transport.internet.finalmask.mkcp.header.Config" => {
            let cfg = decode_typed::<mkcp::header::Config>(tm, &tm.r#type, FIELD)?;
            Ok(mask_entry("mkcp-legacy", mkcp_header_settings(&cfg)?))
        },
        "xray.transport.internet.finalmask.noise.Config" => {
            let cfg = decode_typed::<noise::Config>(tm, &tm.r#type, FIELD)?;
            Ok(mask_entry("noise", noise_settings(&cfg)?))
        },
        "xray.transport.internet.finalmask.salamander.Config" => {
            let cfg = decode_typed::<salamander::Config>(tm, &tm.r#type, FIELD)?;
            Ok(mask_entry("salamander", json!({ "password": cfg.password })))
        },
        "xray.transport.internet.finalmask.salamander.GeckoConfig" => {
            let cfg = decode_typed::<salamander::GeckoConfig>(tm, &tm.r#type, FIELD)?;
            Ok(mask_entry(
                "salamander",
                json!({
                    "password": cfg.password,
                    "packetSize": format!("{}-{}", cfg.min_packet_size, cfg.max_packet_size),
                }),
            ))
        },
        "xray.transport.internet.finalmask.sudoku.Config" => {
            let cfg = decode_typed::<sudoku::Config>(tm, &tm.r#type, FIELD)?;
            Ok(mask_entry("sudoku", sudoku_settings(&cfg)))
        },
        "xray.transport.internet.finalmask.xdns.Config" => {
            let cfg = decode_typed::<xdns::Config>(tm, &tm.r#type, FIELD)?;
            Ok(mask_entry("xdns", xdns_settings(&cfg)?))
        },
        "xray.transport.internet.finalmask.xicmp.Config" => {
            let cfg = decode_typed::<xicmp::Config>(tm, &tm.r#type, FIELD)?;
            Ok(mask_entry("xicmp", json!({ "dgram": cfg.dgram, "ips": cfg.i_ps })))
        },
        "xray.transport.internet.finalmask.realm.Config" => {
            let cfg = decode_typed::<realm::Config>(tm, &tm.r#type, FIELD)?;
            Ok(mask_entry("realm", realm_settings(&cfg)?))
        },
        "xray.transport.internet.finalmask.udphop.Config" => {
            let cfg = decode_typed::<udphop::Config>(tm, &tm.r#type, FIELD)?;
            Ok(mask_entry("udphop", udphop_settings(&cfg)?))
        },
        "xray.transport.internet.finalmask.turn.Config" => {
            let cfg = decode_typed::<TurnConfig>(tm, &tm.r#type, FIELD)?;
            Ok(mask_entry("turn", turn_settings(&cfg)?))
        },
        other => Err(unsupported_type(FIELD, other)),
    }
}

fn filter_settings(cfg: &filter::Config) -> Result<Value, TypedMessageError> {
    let blocked = cfg
        .blocked_source_ips
        .iter()
        .map(|rule| geodata::ip_rule_to_string(rule, "finalmask").map(Value::String))
        .collect::<Result<Vec<_>, _>>()?;
    let allowed = cfg
        .allowed_source_ips
        .iter()
        .map(|rule| geodata::ip_rule_to_string(rule, "finalmask").map(Value::String))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({ "blockedSourceIPs": blocked, "allowedSourceIPs": allowed }))
}

fn range_object(from: i64, to: i64) -> Value {
    json!({ "from": from, "to": to })
}

fn range_pairs(
    mins: &[i64],
    maxs: &[i64],
    field: &'static str,
) -> Result<Vec<Value>, TypedMessageError> {
    if mins.len() != maxs.len() {
        return Err(invalid(
            field,
            format!(
                "fragment range arrays length mismatch ({} min vs {} max)",
                mins.len(),
                maxs.len()
            ),
        ));
    }
    Ok(mins.iter().zip(maxs).map(|(min, max)| range_object(*min, *max)).collect())
}

fn fragment_settings(cfg: &fragment::Config) -> Result<Value, TypedMessageError> {
    let packets = match (cfg.packets_from, cfg.packets_to) {
        (0, 1) => "tlshello".to_string(),
        (0, 0) => String::new(),
        (from, to) => format!("{from}-{to}"),
    };
    let mut obj = Map::new();
    obj.insert("packets".into(), Value::String(packets));
    if !cfg.lengths_min.is_empty() || !cfg.lengths_max.is_empty() {
        obj.insert(
            "lengths".into(),
            Value::Array(range_pairs(&cfg.lengths_min, &cfg.lengths_max, "finalmask")?),
        );
    }
    if !cfg.delays_min.is_empty() || !cfg.delays_max.is_empty() {
        obj.insert(
            "delays".into(),
            Value::Array(range_pairs(&cfg.delays_min, &cfg.delays_max, "finalmask")?),
        );
    }
    obj.insert("maxSplit".into(), range_object(cfg.max_split_min, cfg.max_split_max));
    Ok(Value::Object(obj))
}

fn sudoku_settings(cfg: &sudoku::Config) -> Value {
    json!({
        "password": cfg.password,
        "ascii": cfg.ascii,
        "customTable": cfg.custom_table,
        "customTables": cfg.custom_tables,
        "paddingMin": cfg.padding_min,
        "paddingMax": cfg.padding_max,
    })
}

fn uuid_bytes_to_string(bytes: &[u8]) -> Result<String, TypedMessageError> {
    if bytes.len() != 16 {
        return Err(invalid(
            "finalmask",
            format!("xmc profile uuid must be 16 bytes, got {}", bytes.len()),
        ));
    }
    let hex = hex::encode(bytes);
    Ok(format!("{}-{}-{}-{}-{}", &hex[0..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..32]))
}

fn xmc_settings(cfg: &xmc::Config) -> Result<Value, TypedMessageError> {
    // proto 的 rsa_private_key/rsa_public_key 由 password 确定性派生（Go XMC.Build）；
    // 内部 JSON 契约同样从 password 派生，故只需完整透传 password/profile 字段。
    let mut profiles = Vec::with_capacity(cfg.profiles.len());
    for profile in &cfg.profiles {
        profiles.push(json!({
            "username": profile.username,
            "uuid": uuid_bytes_to_string(&profile.uuid)?,
            "texturesValue": profile.textures_value,
            "texturesSignature": profile.textures_signature,
        }));
    }
    Ok(json!({
        "hostname": cfg.hostname,
        "password": cfg.password,
        "profiles": profiles,
    }))
}

fn packet_fields(obj: &mut Map<String, Value>, packet: &[u8]) {
    if !packet.is_empty() {
        obj.insert("type".into(), Value::String("base64".into()));
        obj.insert("packet".into(), Value::String(B64.encode(packet)));
    }
}

fn expr_to_json(expr: &Expr) -> Result<Value, TypedMessageError> {
    let args = expr.args.iter().map(expr_arg_to_json).collect::<Result<Vec<_>, _>>()?;
    Ok(json!({ "op": expr.op, "args": args }))
}

fn expr_arg_to_json(arg: &ExprArg) -> Result<Value, TypedMessageError> {
    match arg.value.as_ref() {
        Some(expr_arg::Value::Bytes(bytes)) => {
            if bytes.is_empty() {
                // 内部 JSON 的 args[].bytes 判空依赖原始字段非空，空字节 arg 无法表达。
                return Err(invalid(
                    "finalmask",
                    "header-custom transform arg with empty bytes cannot be represented in config JSON",
                ));
            }
            Ok(json!({ "type": "base64", "bytes": B64.encode(bytes) }))
        },
        Some(expr_arg::Value::U64(value)) => Ok(json!({ "u64": value })),
        Some(expr_arg::Value::Var(var)) => {
            if var.is_empty() {
                return Err(invalid(
                    "finalmask",
                    "header-custom transform arg with empty var cannot be represented in config JSON",
                ));
            }
            Ok(json!({ "reuse": var }))
        },
        Some(expr_arg::Value::Metadata(metadata)) => {
            if metadata.is_empty() {
                return Err(invalid(
                    "finalmask",
                    "header-custom transform arg with empty metadata cannot be represented in config JSON",
                ));
            }
            Ok(json!({ "metadata": metadata }))
        },
        Some(expr_arg::Value::Expr(inner)) => Ok(json!({ "transform": expr_to_json(inner)? })),
        None => Err(invalid("finalmask", "header-custom transform arg has no value")),
    }
}

fn tcp_item_to_json(item: &TcpItem) -> Result<Value, TypedMessageError> {
    let mut obj = Map::new();
    obj.insert("delay".into(), range_object(item.delay_min, item.delay_max));
    if item.rand != 0 {
        obj.insert("rand".into(), Value::from(item.rand));
    }
    obj.insert(
        "randRange".into(),
        range_object(i64::from(item.rand_min), i64::from(item.rand_max)),
    );
    packet_fields(&mut obj, &item.packet);
    if !item.save.is_empty() {
        obj.insert("capture".into(), Value::String(item.save.clone()));
    }
    if !item.var.is_empty() {
        obj.insert("reuse".into(), Value::String(item.var.clone()));
    }
    if let Some(expr) = &item.expr {
        obj.insert("transform".into(), expr_to_json(expr)?);
    }
    Ok(Value::Object(obj))
}

fn tcp_sequences_to_json(sequences: &[TcpSequence]) -> Result<Vec<Value>, TypedMessageError> {
    sequences
        .iter()
        .map(|seq| {
            seq.sequence
                .iter()
                .map(tcp_item_to_json)
                .collect::<Result<Vec<_>, _>>()
                .map(Value::Array)
        })
        .collect()
}

fn tcp_custom_settings(cfg: &TcpConfig) -> Result<Value, TypedMessageError> {
    Ok(json!({
        "clients": tcp_sequences_to_json(&cfg.clients)?,
        "servers": tcp_sequences_to_json(&cfg.servers)?,
        "errors": tcp_sequences_to_json(&cfg.errors)?,
    }))
}

fn udp_item_to_json(item: &UdpItem) -> Result<Value, TypedMessageError> {
    let mut obj = Map::new();
    if item.rand != 0 {
        obj.insert("rand".into(), Value::from(item.rand));
    }
    obj.insert(
        "randRange".into(),
        range_object(i64::from(item.rand_min), i64::from(item.rand_max)),
    );
    packet_fields(&mut obj, &item.packet);
    if !item.save.is_empty() {
        obj.insert("capture".into(), Value::String(item.save.clone()));
    }
    if !item.var.is_empty() {
        obj.insert("reuse".into(), Value::String(item.var.clone()));
    }
    if let Some(expr) = &item.expr {
        obj.insert("transform".into(), expr_to_json(expr)?);
    }
    Ok(Value::Object(obj))
}

fn udp_custom_settings(
    mode: &str,
    client: &[UdpItem],
    server: &[UdpItem],
) -> Result<Value, TypedMessageError> {
    let client = client.iter().map(udp_item_to_json).collect::<Result<Vec<_>, _>>()?;
    let server = server.iter().map(udp_item_to_json).collect::<Result<Vec<_>, _>>()?;
    Ok(json!({ "mode": mode, "client": client, "server": server }))
}

fn mkcp_header_settings(cfg: &mkcp::header::Config) -> Result<Value, TypedMessageError> {
    let header = match cfg.id {
        0 => "dns",
        1 => "dtls",
        2 => "srtp",
        3 => "utp",
        4 => "wechat",
        5 => "wireguard",
        other => {
            return Err(invalid("finalmask", format!("unknown mkcp legacy header id {other}")));
        },
    };
    let mut obj = Map::new();
    obj.insert("header".into(), Value::String(header.into()));
    if cfg.id == 0 && !cfg.domain.is_empty() {
        obj.insert("value".into(), Value::String(cfg.domain.clone()));
    }
    Ok(Value::Object(obj))
}

fn noise_segment_to_exp(segment: &noise::Segment) -> Result<String, TypedMessageError> {
    let kind = noise::segment::Kind::try_from(segment.kind).map_err(|_| {
        invalid("finalmask", format!("unknown noise segment kind {}", segment.kind))
    })?;
    match kind {
        noise::segment::Kind::Bytes => {
            if segment.bytes.is_empty() {
                return Err(invalid("finalmask", "noise BYTES segment has empty bytes"));
            }
            if segment.min_size != 0 || segment.max_size != 0 {
                return Err(invalid(
                    "finalmask",
                    "noise BYTES segment has non-zero min_size/max_size",
                ));
            }
            Ok(format!("<b 0x{}>", hex::encode(&segment.bytes)))
        },
        noise::segment::Kind::Random
        | noise::segment::Kind::RandomAscii
        | noise::segment::Kind::RandomDigit => {
            let key = match kind {
                noise::segment::Kind::Random => "r",
                noise::segment::Kind::RandomAscii => "rc",
                _ => "rd",
            };
            if segment.min_size < 0
                || segment.max_size < segment.min_size
                || segment.max_size > 65_535
            {
                return Err(invalid(
                    "finalmask",
                    format!(
                        "invalid noise {} segment size range {}-{}",
                        key, segment.min_size, segment.max_size
                    ),
                ));
            }
            Ok(format!("<{key} {}-{}>", segment.min_size, segment.max_size))
        },
        noise::segment::Kind::Timestamp
        | noise::segment::Kind::Counter
        | noise::segment::Kind::Nonce => {
            if segment.min_size != 0 || segment.max_size != 0 {
                return Err(invalid(
                    "finalmask",
                    "noise timestamp/counter/nonce segment has non-zero size fields",
                ));
            }
            let key = match kind {
                noise::segment::Kind::Timestamp => "t",
                noise::segment::Kind::Counter => "c",
                _ => "n",
            };
            Ok(format!("<{key}>"))
        },
    }
}

fn noise_segments_to_exp(segments: &[noise::Segment]) -> Result<String, TypedMessageError> {
    let mut out = String::new();
    for segment in segments {
        out.push_str(&noise_segment_to_exp(segment)?);
    }
    Ok(out)
}

fn noise_settings(cfg: &noise::Config) -> Result<Value, TypedMessageError> {
    let mut obj = Map::new();
    obj.insert("reset".into(), range_object(cfg.reset_min, cfg.reset_max));
    if !cfg.script.is_empty() {
        obj.insert("script".into(), Value::String(cfg.script.clone()));
    }
    let mut items = Vec::with_capacity(cfg.items.len());
    for item in &cfg.items {
        let mut entry = Map::new();
        entry.insert("delay".into(), range_object(item.delay_min, item.delay_max));
        entry.insert("rand".into(), range_object(item.rand_min, item.rand_max));
        if !item.segments.is_empty() {
            entry.insert("type".into(), Value::String("exp".into()));
            entry.insert("packet".into(), Value::String(noise_segments_to_exp(&item.segments)?));
        } else {
            entry.insert(
                "randRange".into(),
                range_object(i64::from(item.rand_range_min), i64::from(item.rand_range_max)),
            );
            packet_fields(&mut entry, &item.packet);
        }
        items.push(Value::Object(entry));
    }
    obj.insert("noise".into(), Value::Array(items));
    Ok(Value::Object(obj))
}

fn resolver_addr_with_scheme(resolver: &xdns::ResolverProto) -> Result<String, TypedMessageError> {
    let scheme = match resolver.r#type.as_str() {
        "udp" | "tcp" | "https" => resolver.r#type.as_str(),
        other => {
            return Err(invalid("finalmask", format!("unknown xdns resolver type {other:?}")));
        },
    };
    if resolver.addr.contains("://") {
        Ok(resolver.addr.clone())
    } else {
        Ok(format!("{scheme}://{}", resolver.addr))
    }
}

fn xdns_settings(cfg: &xdns::Config) -> Result<Value, TypedMessageError> {
    let mut domains = Vec::with_capacity(cfg.domains.len());
    for domain in &cfg.domains {
        domains.push(json!({
            "names": [domain.name],
            "lenLimit": domain.len_limit,
            "labelLimit": domain.label_limit,
            "types": domain.types,
            "edns0": domain.edns0,
        }));
    }
    let mut resolvers = Vec::with_capacity(cfg.resolvers.len());
    for resolver in &cfg.resolvers {
        let mut entry = Map::new();
        entry.insert(
            "addrs".into(),
            Value::Array(vec![Value::String(resolver_addr_with_scheme(resolver)?)]),
        );
        entry.insert("worker".into(), Value::from(resolver.worker));
        if let Some(tls_cfg) = &resolver.tls_config {
            entry.insert("tlsConfig".into(), super::stream_security::tls_config_to_json(tls_cfg)?);
        }
        if let Some(quic_cfg) = &resolver.quic_config {
            entry.insert(
                "quicConfig".into(),
                super::stream_security::quic_params_to_json(quic_cfg)?,
            );
        }
        resolvers.push(Value::Object(entry));
    }
    Ok(json!({
        "domains": domains,
        "resolvers": resolvers,
        "extraPoll": cfg.extra_poll,
    }))
}

fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn realm_settings(cfg: &realm::Config) -> Result<Value, TypedMessageError> {
    let scheme = match cfg.scheme.as_str() {
        "https" => "realm",
        "http" => "realm+http",
        other => {
            return Err(invalid(
                "finalmask",
                format!("realm scheme must be \"https\" or \"http\", got {other:?}"),
            ));
        },
    };
    let host = if cfg.host.contains(':') && !cfg.host.starts_with('[') {
        format!("[{}]", cfg.host)
    } else {
        cfg.host.clone()
    };
    let hostport = if cfg.port.is_empty() { host } else { format!("{host}:{}", cfg.port) };
    let url =
        format!("{scheme}://{}@{hostport}/{}", percent_encode(&cfg.token), percent_encode(&cfg.id));
    let mut obj = Map::new();
    obj.insert("url".into(), Value::String(url));
    obj.insert(
        "stunServers".into(),
        Value::Array(cfg.stun_servers.iter().cloned().map(Value::String).collect()),
    );
    if let Some(tls_cfg) = &cfg.tls_config {
        obj.insert("tlsConfig".into(), super::stream_security::tls_config_to_json(tls_cfg)?);
    }
    if !cfg.ip_mode.is_empty() {
        obj.insert("ipMode".into(), Value::String(cfg.ip_mode.clone()));
    }
    if let Some(port_mapping) = &cfg.port_mapping {
        obj.insert(
            "portMapping".into(),
            json!({
                "enabled": port_mapping.enabled,
                "timeout": port_mapping.timeout,
                "lifetime": port_mapping.lifetime,
            }),
        );
    }
    Ok(Value::Object(obj))
}

fn turn_settings(cfg: &TurnConfig) -> Result<Value, TypedMessageError> {
    if cfg.servers.is_empty() {
        return Err(invalid("finalmask", r#"turn config: "servers" cannot be empty"#));
    }
    let servers: Vec<Value> = cfg
        .servers
        .iter()
        .map(|s| {
            json!({
                "server": s.server,
                "username": s.username,
                "password": s.password,
            })
        })
        .collect();
    Ok(json!({
        "servers": servers,
        "timeout": cfg.timeout,
        "lifetime": cfg.lifetime,
        "idle": cfg.idle,
        "noChannelBind": cfg.disable_channel_bind,
    }))
}

fn udphop_settings(cfg: &udphop::Config) -> Result<Value, TypedMessageError> {
    let mut modes = Vec::new();
    if cfg.local {
        modes.push("intervallocal");
    }
    if cfg.remote {
        modes.push("intervalremote");
    }
    if cfg.remote_once {
        modes.push("perconnremote");
    }
    if modes.is_empty() {
        return Err(invalid("finalmask", "udphop config sets no mode (local/remote/remote_once)"));
    }
    Ok(json!({
        "mode": modes.join(","),
        "interval": range_object(cfg.interval_min, cfg.interval_max),
        "remoteIPs": cfg.remote_i_ps,
        "remotePorts": cfg.remote_ports,
    }))
}

#[cfg(test)]
mod tests {
    use xray_proto::xray::common::serial::TypedMessage;

    use super::*;

    fn typed(type_url: &str, msg: &impl prost::Message) -> TypedMessage {
        TypedMessage { r#type: type_url.to_string(), value: msg.encode_to_vec() }
    }

    const TURN_TYPE: &str = "xray.transport.internet.finalmask.turn.Config";

    #[test]
    fn turn_typed_message_to_json_and_manager_roundtrip() {
        let turn = TurnConfig {
            servers: vec![TurnServerConfig {
                server: "turn.example.com:3478".into(),
                username: "u".into(),
                password: "p".into(),
            }],
            timeout: 1500,
            lifetime: 300,
            idle: 60,
            disable_channel_bind: true,
        };
        let turn_tm = typed(TURN_TYPE, &turn);
        let fm = finalmask_masks_to_json(&[], &[turn_tm]).expect("turn json").expect("masks");
        assert_eq!(fm["udp"][0]["type"], "turn");
        assert_eq!(fm["udp"][0]["settings"]["servers"][0]["server"], "turn.example.com:3478");
        assert_eq!(fm["udp"][0]["settings"]["servers"][0]["username"], "u");
        assert_eq!(fm["udp"][0]["settings"]["servers"][0]["password"], "p");
        assert_eq!(fm["udp"][0]["settings"]["timeout"], 1500);
        assert_eq!(fm["udp"][0]["settings"]["lifetime"], 300);
        assert_eq!(fm["udp"][0]["settings"]["idle"], 60);
        assert_eq!(fm["udp"][0]["settings"]["noChannelBind"], true);

        let mgr = xray_transport::finalmask::build_udpmask_manager_from_json(Some(&fm))
            .expect("JSON 面可被 finalmask 解析器消费");
        assert_eq!(mgr.udpmasks.len(), 1);

        // 方向不匹配（turn 只属于 udpmasks）
        let tcp_tm = typed(TURN_TYPE, &turn);
        let err = finalmask_masks_to_json(&[tcp_tm], &[]).expect_err("turn in tcpmasks");
        assert!(err.to_string().contains("unsupported TypedMessage type"), "got: {err}");

        // 空 servers 硬错
        let empty = TurnConfig { servers: Vec::new(), ..turn.clone() };
        let empty_tm = typed(TURN_TYPE, &empty);
        let err = finalmask_masks_to_json(&[], &[empty_tm]).expect_err("empty servers");
        assert!(err.to_string().contains(r#""servers" cannot be empty"#), "got: {err}");

        // 非法 wire 字节
        let bad = TypedMessage { r#type: TURN_TYPE.into(), value: vec![0xff, 0xff] };
        let err = finalmask_masks_to_json(&[], &[bad]).expect_err("bad wire");
        assert!(err.to_string().contains("protobuf"), "got: {err}");
    }
}
