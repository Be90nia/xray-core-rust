//! `StreamConfig` proto → 内部 `streamSettings` JSON（Go config JSON 形态）。
//!
//! Go 基准 `transport/internet/config.proto::StreamConfig` 与
//! `infra/conf/transport_internet.go::StreamConfig.Build` 互逆映射；内部传输层
//! 消费方（`xray_transport::dialer::StreamSettings::from_json` 及各 transport
//! crate JSON 解析器）仍按 Go config JSON 读取。

use base64::Engine as _;
use serde_json::{Map, Value, json};
use xray_common::net::transport::{TransportProtocol, canonical_transport_protocol};
use xray_proto::xray::{
    common::serial::TypedMessage,
    transport::internet::{StreamConfig, TransportConfig},
};

use super::{
    TypedMessageError, decode_typed, invalid,
    stream_security::{quic_params_to_json, security_to_json, socket_config_to_json},
    unsupported_type,
};

/// proto `StreamConfig` → 内部 `streamSettings` JSON 对象。
pub(crate) fn stream_config_to_json(cfg: &StreamConfig) -> Result<Value, TypedMessageError> {
    let protocol_raw =
        if cfg.protocol_name.is_empty() { "tcp" } else { cfg.protocol_name.as_str() };
    let canonical = canonical_transport_protocol(protocol_raw).ok_or_else(|| {
        invalid("stream_settings", format!("unknown transport protocol `{protocol_raw}`"))
    })?;
    let mut obj = Map::new();
    obj.insert("network".into(), Value::String(canonical.as_str().to_string()));
    if let Some(address) = &cfg.address {
        obj.insert(
            "address".into(),
            Value::String(super::ip_or_domain_to_string(address, "stream_settings")?),
        );
    }
    if cfg.port != 0 {
        if cfg.port > u32::from(u16::MAX) {
            return Err(invalid("stream_settings", format!("port {} out of u16 range", cfg.port)));
        }
        obj.insert("port".into(), Value::from(cfg.port));
    }
    // 传输协议段：Go `GetTransportSettingsFor(protocol)` 取首个 protocol_name 匹配条目。
    if let Some(tc) =
        cfg.transport_settings.iter().find(|t| t.protocol_name == protocol_raw).or_else(|| {
            cfg.transport_settings.iter().find(|t| {
                canonical_transport_protocol(&t.protocol_name).is_some_and(|p| p == canonical)
            })
        })
    {
        if canonical == TransportProtocol::Reality {
            // REALITY 在 Rust 侧无 transport settings（配置走 security_settings）；
            // 出现 transport settings 无法映射 ⇒ 显式拒绝而非静默丢。
            if let Some(settings) = &tc.settings {
                return Err(unsupported_type("transport_settings", &settings.r#type));
            }
        } else {
            let (key, settings) = transport_config_to_json(canonical, tc)?;
            obj.insert(key.into(), settings);
        }
    }
    // 安全层段。
    if let Some((security, settings)) = security_to_json(cfg)? {
        obj.insert("security".into(), Value::String(security.to_string()));
        if let Some(settings) = settings {
            let key = if security == "reality" { "realitySettings" } else { "tlsSettings" };
            obj.insert(key.into(), settings);
        }
    }
    if let Some(sockopt) = &cfg.socket_settings {
        obj.insert("sockopt".into(), socket_config_to_json(sockopt)?);
    }
    let masks = super::finalmask::finalmask_masks_to_json(&cfg.tcpmasks, &cfg.udpmasks)?;
    if cfg.quic_params.is_some() || masks.is_some() {
        let mut fm = Map::new();
        if let Some(quic_params) = &cfg.quic_params {
            fm.insert("quicParams".into(), quic_params_to_json(quic_params)?);
        }
        if let Some(Value::Object(masks)) = masks {
            fm.extend(masks);
        }
        obj.insert("finalmask".into(), Value::Object(fm));
    }
    Ok(Value::Object(obj))
}

fn transport_config_to_json(
    protocol: TransportProtocol,
    tc: &TransportConfig,
) -> Result<(&'static str, Value), TypedMessageError> {
    // Rust 自带的 quic / domainsocket 网络名在现存 proto 中无 settings 消息：
    // 仅接受缺省 settings（产出空 JSON 对象，走 transport 缺省配置）；带消息即
    // 无类型可解 ⇒ 显式拒绝，不按字节猜。
    match protocol {
        TransportProtocol::Quic | TransportProtocol::DomainSocket => {
            if let Some(settings) = &tc.settings {
                return Err(unsupported_type("transport_settings", &settings.r#type));
            }
            let key =
                if protocol == TransportProtocol::Quic { "quicSettings" } else { "dsSettings" };
            return Ok((key, json!({})));
        },
        _ => {},
    }
    let settings = tc
        .settings
        .as_ref()
        .ok_or_else(|| invalid("stream_settings", "transport settings TypedMessage is missing"))?;
    match protocol {
        TransportProtocol::Tcp => {
            let cfg = decode_typed::<xray_proto::xray::transport::internet::tcp::Config>(
                settings,
                "xray.transport.internet.tcp.Config",
                "transport_settings",
            )?;
            Ok(("tcpSettings", tcp_config_to_json(&cfg)?))
        },
        TransportProtocol::Mkcp => {
            let cfg = decode_typed::<xray_proto::xray::transport::internet::kcp::Config>(
                settings,
                "xray.transport.internet.kcp.Config",
                "transport_settings",
            )?;
            Ok(("kcpSettings", kcp_config_to_json(&cfg)))
        },
        TransportProtocol::Websocket => {
            let cfg = decode_typed::<xray_proto::xray::transport::internet::websocket::Config>(
                settings,
                "xray.transport.internet.websocket.Config",
                "transport_settings",
            )?;
            Ok(("wsSettings", websocket_config_to_json(&cfg)))
        },
        TransportProtocol::Grpc => {
            let cfg = decode_typed::<xray_proto::xray::transport::internet::grpc::encoding::Config>(
                settings,
                "xray.transport.internet.grpc.encoding.Config",
                "transport_settings",
            )?;
            Ok(("grpcSettings", grpc_config_to_json(&cfg)))
        },
        TransportProtocol::HttpUpgrade => {
            let cfg = decode_typed::<xray_proto::xray::transport::internet::httpupgrade::Config>(
                settings,
                "xray.transport.internet.httpupgrade.Config",
                "transport_settings",
            )?;
            Ok(("httpupgradeSettings", httpupgrade_config_to_json(&cfg)))
        },
        TransportProtocol::SplitHttp => {
            let cfg = decode_typed::<xray_proto::xray::transport::internet::splithttp::Config>(
                settings,
                "xray.transport.internet.splithttp.Config",
                "transport_settings",
            )?;
            Ok(("splithttpSettings", splithttp_config_to_json(&cfg)?))
        },
        TransportProtocol::Hysteria => {
            let cfg = decode_typed::<xray_proto::xray::transport::internet::hysteria::Config>(
                settings,
                "xray.transport.internet.hysteria.Config",
                "transport_settings",
            )?;
            Ok(("hysteriaSettings", hysteria_config_to_json(&cfg)))
        },
        TransportProtocol::Masque => {
            let cfg = decode_typed::<xray_proto::xray::transport::internet::masque::Config>(
                settings,
                "xray.transport.internet.masque.Config",
                "transport_settings",
            )?;
            Ok(("masqueSettings", masque_config_to_json(&cfg)?))
        },
        TransportProtocol::XDrive => {
            let cfg = decode_typed::<xray_proto::xray::transport::internet::xdrive::Config>(
                settings,
                "xray.transport.internet.xdrive.Config",
                "transport_settings",
            )?;
            Ok(("xdriveSettings", xdrive_config_to_json(&cfg)?))
        },
        other => Err(invalid(
            "transport_settings",
            format!("transport protocol `{}` has no supported config JSON mapping", other.as_str()),
        )),
    }
}

fn websocket_config_to_json(
    cfg: &xray_proto::xray::transport::internet::websocket::Config,
) -> Value {
    let mut obj = Map::new();
    obj.insert("host".into(), Value::String(cfg.host.clone()));
    obj.insert("path".into(), Value::String(cfg.path.clone()));
    obj.insert("header".into(), string_map_to_json(&cfg.header));
    obj.insert("acceptProxyProtocol".into(), Value::Bool(cfg.accept_proxy_protocol));
    obj.insert("ed".into(), Value::from(cfg.ed));
    obj.insert("heartbeatPeriod".into(), Value::from(cfg.heartbeat_period));
    Value::Object(obj)
}

fn httpupgrade_config_to_json(
    cfg: &xray_proto::xray::transport::internet::httpupgrade::Config,
) -> Value {
    let mut obj = Map::new();
    obj.insert("host".into(), Value::String(cfg.host.clone()));
    obj.insert("path".into(), Value::String(cfg.path.clone()));
    obj.insert("header".into(), string_map_to_json(&cfg.header));
    obj.insert("acceptProxyProtocol".into(), Value::Bool(cfg.accept_proxy_protocol));
    obj.insert("ed".into(), Value::from(cfg.ed));
    Value::Object(obj)
}

fn grpc_config_to_json(
    cfg: &xray_proto::xray::transport::internet::grpc::encoding::Config,
) -> Value {
    json!({
        "authority": cfg.authority,
        "serviceName": cfg.service_name,
        "multiMode": cfg.multi_mode,
        "idleTimeout": cfg.idle_timeout,
        "healthCheckTimeout": cfg.health_check_timeout,
        "permitWithoutStream": cfg.permit_without_stream,
        "initialWindowSize": cfg.initial_windows_size,
        "userAgent": cfg.user_agent,
    })
}

fn kcp_config_to_json(cfg: &xray_proto::xray::transport::internet::kcp::Config) -> Value {
    let mut obj = Map::new();
    if cfg.mtu != 0 {
        obj.insert("mtu".into(), Value::from(cfg.mtu));
    }
    if cfg.tti != 0 {
        obj.insert("tti".into(), Value::from(cfg.tti));
    }
    if cfg.uplink_capacity != 0 {
        obj.insert("uplinkCapacity".into(), Value::from(cfg.uplink_capacity));
    }
    if cfg.downlink_capacity != 0 {
        obj.insert("downlinkCapacity".into(), Value::from(cfg.downlink_capacity));
    }
    if cfg.cwnd_multiplier != 0 {
        obj.insert("cwndMultiplier".into(), Value::from(cfg.cwnd_multiplier));
    }
    if cfg.max_sending_window != 0 {
        obj.insert("maxSendingWindow".into(), Value::from(cfg.max_sending_window));
    }
    Value::Object(obj)
}

fn splithttp_config_to_json(
    cfg: &xray_proto::xray::transport::internet::splithttp::Config,
) -> Result<Value, TypedMessageError> {
    let mut obj = Map::new();
    obj.insert("host".into(), Value::String(cfg.host.clone()));
    obj.insert("path".into(), Value::String(cfg.path.clone()));
    obj.insert("mode".into(), Value::String(cfg.mode.clone()));
    obj.insert("headers".into(), string_map_to_json(&cfg.headers));
    insert_opt_range(&mut obj, "xPaddingBytes", cfg.x_padding_bytes.as_ref());
    obj.insert("noGRPCHeader".into(), Value::Bool(cfg.no_grpc_header));
    obj.insert("noSSEHeader".into(), Value::Bool(cfg.no_sse_header));
    insert_opt_range(&mut obj, "scMaxEachPostBytes", cfg.sc_max_each_post_bytes.as_ref());
    insert_opt_range(&mut obj, "scMinPostsIntervalMs", cfg.sc_min_posts_interval_ms.as_ref());
    obj.insert("scMaxBufferedPosts".into(), Value::from(cfg.sc_max_buffered_posts));
    insert_opt_range(&mut obj, "scStreamUpServerSecs", cfg.sc_stream_up_server_secs.as_ref());
    if let Some(xmux) = &cfg.xmux {
        obj.insert("xmux".into(), xmux_config_to_json(xmux));
    }
    if let Some(ds) = &cfg.download_settings {
        obj.insert("downloadSettings".into(), stream_config_to_json(ds)?);
    }
    obj.insert("xPaddingObfsMode".into(), Value::Bool(cfg.x_padding_obfs_mode));
    obj.insert("xPaddingKey".into(), Value::String(cfg.x_padding_key.clone()));
    obj.insert("xPaddingHeader".into(), Value::String(cfg.x_padding_header.clone()));
    obj.insert("xPaddingPlacement".into(), Value::String(cfg.x_padding_placement.clone()));
    obj.insert("xPaddingMethod".into(), Value::String(cfg.x_padding_method.clone()));
    obj.insert("uplinkHTTPMethod".into(), Value::String(cfg.uplink_http_method.clone()));
    obj.insert("sessionIDPlacement".into(), Value::String(cfg.session_id_placement.clone()));
    obj.insert("sessionIDKey".into(), Value::String(cfg.session_id_key.clone()));
    obj.insert("seqPlacement".into(), Value::String(cfg.seq_placement.clone()));
    obj.insert("seqKey".into(), Value::String(cfg.seq_key.clone()));
    obj.insert("uplinkDataPlacement".into(), Value::String(cfg.uplink_data_placement.clone()));
    obj.insert("uplinkDataKey".into(), Value::String(cfg.uplink_data_key.clone()));
    insert_opt_range(&mut obj, "uplinkChunkSize", cfg.uplink_chunk_size.as_ref());
    obj.insert("serverMaxHeaderBytes".into(), Value::from(cfg.server_max_header_bytes));
    obj.insert("sessionIDTable".into(), Value::String(cfg.session_id_table.clone()));
    insert_opt_range(&mut obj, "sessionIDLength", cfg.session_id_length.as_ref());
    if !cfg.h2_params.is_empty() {
        // Go conf JSON: h2Params 是裸 JSON；proto bytes 存其原文。
        let h2: Value = serde_json::from_slice(&cfg.h2_params).map_err(|e| {
            invalid("transport_settings", format!("splithttp h2Params is not valid JSON: {e}"))
        })?;
        obj.insert("h2Params".into(), h2);
    }
    Ok(Value::Object(obj))
}

fn xmux_config_to_json(
    cfg: &xray_proto::xray::transport::internet::splithttp::XmuxConfig,
) -> Value {
    let mut obj = Map::new();
    insert_opt_range(&mut obj, "maxConcurrency", cfg.max_concurrency.as_ref());
    insert_opt_range(&mut obj, "maxConnections", cfg.max_connections.as_ref());
    insert_opt_range(&mut obj, "cMaxReuseTimes", cfg.c_max_reuse_times.as_ref());
    insert_opt_range(&mut obj, "hMaxRequestTimes", cfg.h_max_request_times.as_ref());
    insert_opt_range(&mut obj, "hMaxReusableSecs", cfg.h_max_reusable_secs.as_ref());
    obj.insert("hKeepAlivePeriod".into(), Value::from(cfg.h_keep_alive_period));
    Value::Object(obj)
}

fn insert_opt_range(
    obj: &mut Map<String, Value>,
    key: &str,
    range: Option<&xray_proto::xray::transport::internet::splithttp::RangeConfig>,
) {
    if let Some(r) = range {
        obj.insert(key.into(), json!({ "from": r.from, "to": r.to }));
    }
}

fn hysteria_config_to_json(cfg: &xray_proto::xray::transport::internet::hysteria::Config) -> Value {
    let mut obj = Map::new();
    obj.insert("auth".into(), Value::String(cfg.auth.clone()));
    obj.insert("udpIdleTimeout".into(), Value::from(cfg.udp_idle_timeout));
    obj.insert("masqType".into(), Value::String(cfg.masq_type.clone()));
    let has_masq = !cfg.masq_type.is_empty()
        || !cfg.masq_file.is_empty()
        || !cfg.masq_url.is_empty()
        || cfg.masq_url_rewrite_host
        || cfg.masq_url_x_forwarded
        || cfg.masq_url_insecure
        || !cfg.masq_string.is_empty()
        || !cfg.masq_string_headers.is_empty()
        || cfg.masq_string_status_code != 0;
    if has_masq {
        let masq = json!({
            "type": cfg.masq_type,
            "dir": cfg.masq_file,
            "url": cfg.masq_url,
            "rewriteHost": cfg.masq_url_rewrite_host,
            "insecure": cfg.masq_url_insecure,
            "xForwarded": cfg.masq_url_x_forwarded,
            "content": cfg.masq_string,
            "headers": string_map_to_json(&cfg.masq_string_headers),
            "statusCode": cfg.masq_string_status_code,
        });
        obj.insert("masquerade".into(), masq);
    }
    Value::Object(obj)
}

fn masque_config_to_json(
    cfg: &xray_proto::xray::transport::internet::masque::Config,
) -> Result<Value, TypedMessageError> {
    let mut obj = Map::new();
    obj.insert("host".into(), Value::String(cfg.host.clone()));
    obj.insert("path".into(), Value::String(cfg.path.clone()));
    obj.insert("headers".into(), string_map_to_json(&cfg.headers));
    if let Some(warp) = &cfg.warp {
        let b64 = base64::engine::general_purpose::STANDARD;
        obj.insert(
            "warp".into(),
            json!({
                "privateKey": b64.encode(&warp.private_key),
                "publicKey": b64.encode(&warp.public_key),
                "address": warp.address,
            }),
        );
    }
    if let Some(xmux) = &cfg.xmux {
        obj.insert("xmux".into(), xmux_config_to_json(xmux));
    }
    Ok(Value::Object(obj))
}

fn xdrive_config_to_json(
    cfg: &xray_proto::xray::transport::internet::xdrive::Config,
) -> Result<Value, TypedMessageError> {
    let mut obj = Map::new();
    obj.insert("remoteFolder".into(), Value::String(cfg.remote_folder.clone()));
    obj.insert("service".into(), Value::String(cfg.service.clone()));
    obj.insert(
        "secrets".into(),
        Value::Array(cfg.secrets.iter().cloned().map(Value::String).collect()),
    );
    for (key, value) in [
        ("segmentBytes", cfg.segment_bytes),
        ("flushIntervalMs", cfg.flush_interval_ms),
        ("pollIntervalMs", cfg.poll_interval_ms),
        ("maxPollIntervalMs", cfg.max_poll_interval_ms),
        ("sessionTtlSeconds", cfg.session_ttl_seconds),
        ("concurrency", cfg.concurrency),
        ("eagerWindowMs", cfg.eager_window_ms),
        ("holeTimeoutMs", cfg.hole_timeout_ms),
    ] {
        obj.insert(key.into(), Value::from(value));
    }
    if !cfg.template.is_empty() {
        let template: Value = serde_json::from_str(&cfg.template).map_err(|e| {
            invalid("transport_settings", format!("xdrive template is not valid JSON: {e}"))
        })?;
        obj.insert("template".into(), template);
    }
    if let Some(xmux) = &cfg.xmux {
        obj.insert("xmux".into(), xmux_config_to_json(xmux));
    }
    if let Some(s3) = &cfg.s3 {
        obj.insert(
            "s3".into(),
            json!({
                "endpoint": s3.endpoint,
                "region": s3.region,
                "bucket": s3.bucket,
                "pathStyle": s3.path_style,
            }),
        );
    }
    Ok(Value::Object(obj))
}

fn tcp_config_to_json(
    cfg: &xray_proto::xray::transport::internet::tcp::Config,
) -> Result<Value, TypedMessageError> {
    let mut obj = Map::new();
    if cfg.accept_proxy_protocol {
        obj.insert("acceptProxyProtocol".into(), Value::Bool(true));
    }
    if let Some(header) = &cfg.header_settings {
        obj.insert("header".into(), tcp_header_to_json(header)?);
    }
    Ok(Value::Object(obj))
}

fn tcp_header_to_json(tm: &TypedMessage) -> Result<Value, TypedMessageError> {
    match tm.r#type.as_str() {
        "xray.transport.internet.headers.noop.Config" => {
            let _ = decode_typed::<xray_proto::xray::transport::internet::headers::noop::Config>(
                tm,
                "xray.transport.internet.headers.noop.Config",
                "tcp_header_settings",
            )?;
            Ok(json!({ "type": "none" }))
        },
        "xray.transport.internet.headers.http.Config" => {
            let cfg = decode_typed::<xray_proto::xray::transport::internet::headers::http::Config>(
                tm,
                "xray.transport.internet.headers.http.Config",
                "tcp_header_settings",
            )?;
            let mut out = Map::new();
            out.insert("type".into(), Value::String("http".into()));
            if let Some(req) = &cfg.request {
                let mut r = Map::new();
                if let Some(v) = &req.version {
                    r.insert("version".into(), Value::String(v.value.clone()));
                }
                if let Some(m) = &req.method {
                    r.insert("method".into(), Value::String(m.value.clone()));
                }
                r.insert(
                    "path".into(),
                    Value::Array(req.uri.iter().cloned().map(Value::String).collect()),
                );
                r.insert("headers".into(), header_entries_to_json(&req.header));
                out.insert("request".into(), Value::Object(r));
            }
            if let Some(resp) = &cfg.response {
                let mut r = Map::new();
                if let Some(v) = &resp.version {
                    r.insert("version".into(), Value::String(v.value.clone()));
                }
                if let Some(status) = &resp.status {
                    r.insert("status".into(), Value::String(status.code.clone()));
                    r.insert("reason".into(), Value::String(status.reason.clone()));
                }
                r.insert("headers".into(), header_entries_to_json(&resp.header));
                out.insert("response".into(), Value::Object(r));
            }
            Ok(Value::Object(out))
        },
        other => Err(unsupported_type("tcp_header_settings", other)),
    }
}

fn header_entries_to_json(
    headers: &[xray_proto::xray::transport::internet::headers::http::Header],
) -> Value {
    let mut map = Map::new();
    for h in headers {
        let entry = map.entry(h.name.clone()).or_insert_with(|| Value::Array(Vec::new()));
        if let Value::Array(values) = entry {
            for v in &h.value {
                values.push(Value::String(v.clone()));
            }
        }
    }
    Value::Object(map)
}

fn string_map_to_json(map: &std::collections::HashMap<String, String>) -> Value {
    let mut obj = Map::new();
    for (k, v) in map {
        obj.insert(k.clone(), Value::String(v.clone()));
    }
    Value::Object(obj)
}
