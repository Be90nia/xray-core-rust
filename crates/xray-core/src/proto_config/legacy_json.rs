//! Rust CLI JSON 便利方言（显式隔离，非 Go wire 契约）。
//!
//! `xray-cli`（`api add-inbound/add-outbound`、`convert pb`）长期以来把
//! `TypedMessage.value` 写成 config JSON。为保持既有调用方可用且不把 JSON
//! 混入标准 protobuf 契约，便利路径只在 `TypedMessage.type` 带
//! [`JSON_CONVENIENCE_PREFIX`](super::JSON_CONVENIENCE_PREFIX) 前缀时启用；
//! 服务端按类型名显式分派，绝不按字节嗅探。

use serde_json::Value;
use xray_proto::xray::common::serial::TypedMessage;

use super::{
    JSON_CONVENIENCE_PREFIX, ReceiverFields, SenderFields, TypedMessageError, invalid,
    unsupported_type,
};

fn strip_convenience(type_url: &str) -> &str {
    type_url.strip_prefix(JSON_CONVENIENCE_PREFIX).unwrap_or(type_url)
}

/// 入站 `proxy_settings` JSON 方言 → (`kind`, settings JSON)。
pub(crate) fn decode_inbound_proxy_json(
    tm: &TypedMessage,
) -> Result<(String, Value), TypedMessageError> {
    let type_url = strip_convenience(&tm.r#type);
    let kind = type_url
        .strip_prefix("xray.proxy.")
        .and_then(|s| s.strip_suffix(".Config"))
        .ok_or_else(|| unsupported_type("proxy_settings", type_url))?;
    let settings: Value = serde_json::from_slice(&tm.value)
        .map_err(|e| invalid("proxy_settings", format!("inbound proxy_settings JSON: {e}")))?;
    Ok((kind.to_string(), settings))
}

/// 出站 `proxy_settings` JSON 方言 → (`kind`, settings JSON)。
pub(crate) fn decode_outbound_proxy_json(
    tm: &TypedMessage,
) -> Result<(String, Value), TypedMessageError> {
    let type_url = strip_convenience(&tm.r#type);
    let kind = type_url
        .strip_prefix("xray.proxy.")
        .and_then(|s| s.strip_suffix(".Config"))
        .ok_or_else(|| unsupported_type("proxy_settings", type_url))?;
    let settings: Value = serde_json::from_slice(&tm.value)
        .map_err(|e| invalid("proxy_settings", format!("outbound proxy_settings JSON: {e}")))?;
    Ok((kind.to_string(), settings))
}

/// `receiver_settings` JSON 方言（config JSON 形态）。
pub(crate) fn decode_receiver_json(tm: &TypedMessage) -> Result<ReceiverFields, TypedMessageError> {
    let receiver: Value = if tm.value.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&tm.value).map_err(|e| {
            invalid("receiver_settings", format!("inbound receiver_settings JSON: {e}"))
        })?
    };
    // 端口：Go proto JSON `portList`（`{"range":[{"from","to"}]}`）优先；否则按
    // 配置文件形态的标量/字符串/数组 `port`（CLI `api add-inbound -c` 原样复制
    // 配置的 port 字段，范围是 `"10000-10003"`）。
    let ports = match receiver.get("portList").or_else(|| receiver.get("port_list")) {
        Some(pl) => parse_receiver_port_list(pl)?,
        None => match receiver.get("port") {
            None | Some(Value::Null) => Vec::new(),
            Some(v) => ports_from_conf_port(v)?,
        },
    };
    Ok(ReceiverFields {
        ports,
        listen: receiver.get("listen").and_then(Value::as_str).map(String::from),
        stream_settings_json: receiver.get("streamSettings").cloned(),
        sniffing_json: receiver.get("sniffing").cloned(),
    })
}

/// `sender_settings` JSON 方言（config JSON 形态）。
pub(crate) fn decode_sender_json(tm: &TypedMessage) -> Result<SenderFields, TypedMessageError> {
    let v: Value = serde_json::from_slice(&tm.value).map_err(|e| {
        invalid(
            "sender_settings",
            format!("senderSettings is not JSON (TypedMessage convention): {e}"),
        )
    })?;
    if v.get("via").is_some_and(|x| !x.is_null()) {
        return Err(invalid(
            "sender_settings",
            "senderSettings.via is not supported in the JSON convenience dialect; use sendThrough/viaCidr",
        ));
    }
    let send_through = v
        .get("sendThrough")
        .and_then(Value::as_str)
        .or_else(|| v.get("viaCidr").and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .map(String::from);
    Ok(SenderFields {
        send_through,
        stream_settings_json: v.get("streamSettings").cloned(),
        proxy_settings_json: v.get("proxySettings").filter(|x| !x.is_null()).cloned(),
        mux_json: v.get("multiplexSettings").filter(|x| !x.is_null()).cloned(),
        target_strategy: v
            .get("targetStrategy")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from),
    })
}

/// Go proto JSON `PortList`（`{"range":[{"from":..,"to":..}]}`）→ 端口集合。
fn parse_receiver_port_list(pl: &Value) -> Result<Vec<u16>, TypedMessageError> {
    let ranges = pl
        .get("range")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("receiver_settings", format!("invalid inbound portList: {pl}")))?;
    let mut ports = Vec::new();
    for range in ranges {
        let from = range
            .get("from")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .ok_or_else(|| {
                invalid("receiver_settings", format!("invalid inbound portList range: {range}"))
            })?;
        let to = range
            .get("to")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .ok_or_else(|| {
                invalid("receiver_settings", format!("invalid inbound portList range: {range}"))
            })?;
        if from > to {
            return Err(invalid(
                "receiver_settings",
                format!("invalid inbound portList range (from > to): {range}"),
            ));
        }
        ports.extend(from..=to);
    }
    Ok(ports)
}

/// 配置文件形态的 `port`（number / `"10000-10003"` / 数组）→ 端口集合。
fn ports_from_conf_port(port: &Value) -> Result<Vec<u16>, TypedMessageError> {
    let list: xray_conf::PortList = serde_json::from_value(port.clone())
        .map_err(|e| invalid("receiver_settings", format!("invalid inbound port: {e}")))?;
    Ok(list.0.iter().flat_map(|r| r.start..=r.end).collect())
}
