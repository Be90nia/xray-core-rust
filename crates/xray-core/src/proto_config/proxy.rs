//! proxy_settings TypedMessage 解码与 proto → 内部 config JSON 转换（GH #396）。
//!
//! 类型名严格按 Go `serial.GetMessageType`（protobuf 全限定消息名）精确分派；
//! 入站/出站方向各自只接受对应方向的 Config 类型，反向类型即便 wire 字节
//! 恰好能解也拒绝。转换产物是内部下游各协议解析器消费的 Go config JSON 形态。

use base64::Engine as _;
use serde_json::{Map, Value, json};
use xray_proto::xray::{
    common::{
        protocol::{SecurityType, ServerEndpoint, User as ProtoUser},
        serial::TypedMessage,
    },
    proxy::{
        blackhole, dns, dokodemo, freedom, http, hysteria, loopback, masque, shadowsocks,
        shadowsocks_2022, socks, trojan, tun, vless, vmess, wireguard,
    },
    transport::internet::DomainStrategy,
};

use super::{
    TypedMessageError, decode_typed, geodata, invalid, proxy_ext, proxy_ss, unsupported_type,
};

// ---- 入站 proxy config 类型名 ----
const VLESS_INBOUND: &str = "xray.proxy.vless.inbound.Config";
const VLESS_ACCOUNT: &str = "xray.proxy.vless.Account";
const VMESS_INBOUND: &str = "xray.proxy.vmess.inbound.Config";
const VMESS_ACCOUNT: &str = "xray.proxy.vmess.Account";
const TROJAN_SERVER: &str = "xray.proxy.trojan.ServerConfig";
const TROJAN_CLIENT: &str = "xray.proxy.trojan.ClientConfig";
const TROJAN_ACCOUNT: &str = "xray.proxy.trojan.Account";
const SOCKS_SERVER: &str = "xray.proxy.socks.ServerConfig";
const SOCKS_CLIENT: &str = "xray.proxy.socks.ClientConfig";
const SOCKS_ACCOUNT: &str = "xray.proxy.socks.Account";
const HTTP_SERVER: &str = "xray.proxy.http.ServerConfig";
const HTTP_CLIENT: &str = "xray.proxy.http.ClientConfig";
const HTTP_ACCOUNT: &str = "xray.proxy.http.Account";
const BLACKHOLE_CONFIG: &str = "xray.proxy.blackhole.Config";
const DOKODEMO_CONFIG: &str = "xray.proxy.dokodemo.Config";
const LOOPBACK_CONFIG: &str = "xray.proxy.loopback.Config";
const SHADOWSOCKS_SERVER: &str = "xray.proxy.shadowsocks.ServerConfig";
const SHADOWSOCKS_2022_SERVER: &str = "xray.proxy.shadowsocks_2022.ServerConfig";
const SHADOWSOCKS_2022_MULTI_USER_SERVER: &str =
    "xray.proxy.shadowsocks_2022.MultiUserServerConfig";
const SHADOWSOCKS_2022_RELAY_SERVER: &str = "xray.proxy.shadowsocks_2022.RelayServerConfig";
const HYSTERIA_SERVER: &str = "xray.proxy.hysteria.ServerConfig";
const WIREGUARD_DEVICE: &str = "xray.proxy.wireguard.DeviceConfig";
const TUN_CONFIG: &str = "xray.proxy.tun.Config";
const MASQUE_SERVER: &str = "xray.proxy.masque.ServerConfig";
// ---- 出站 proxy config 类型名 ----
const VLESS_OUTBOUND: &str = "xray.proxy.vless.outbound.Config";
const VMESS_OUTBOUND: &str = "xray.proxy.vmess.outbound.Config";
const FREEDOM_CONFIG: &str = "xray.proxy.freedom.Config";
const SHADOWSOCKS_CLIENT: &str = "xray.proxy.shadowsocks.ClientConfig";
const SHADOWSOCKS_2022_CLIENT: &str = "xray.proxy.shadowsocks_2022.ClientConfig";
const HYSTERIA_CLIENT: &str = "xray.proxy.hysteria.ClientConfig";
const DNS_CONFIG: &str = "xray.proxy.dns.Config";
const MASQUE_CLIENT: &str = "xray.proxy.masque.ClientConfig";

/// 入站 `proxy_settings` TypedMessage → (`kind`, settings JSON)。
pub(crate) fn decode_inbound_proxy_settings(
    tm: &TypedMessage,
) -> Result<(String, Value), TypedMessageError> {
    let type_url = tm.r#type.as_str();
    match type_url {
        VLESS_INBOUND => {
            let cfg = decode_typed::<vless::inbound::Config>(tm, VLESS_INBOUND, "proxy_settings")?;
            Ok(("vless".into(), vless_inbound_to_json(&cfg)?))
        },
        TROJAN_SERVER => {
            let cfg = decode_typed::<trojan::ServerConfig>(tm, TROJAN_SERVER, "proxy_settings")?;
            Ok(("trojan".into(), trojan_server_to_json(&cfg)?))
        },
        SOCKS_SERVER => {
            let cfg = decode_typed::<socks::ServerConfig>(tm, SOCKS_SERVER, "proxy_settings")?;
            Ok(("socks".into(), socks_server_to_json(&cfg)?))
        },
        HTTP_SERVER => {
            let cfg = decode_typed::<http::ServerConfig>(tm, HTTP_SERVER, "proxy_settings")?;
            Ok(("http".into(), http_server_to_json(&cfg)))
        },
        VMESS_INBOUND => {
            let cfg = decode_typed::<vmess::inbound::Config>(tm, VMESS_INBOUND, "proxy_settings")?;
            Ok(("vmess".into(), vmess_inbound_to_json(&cfg)?))
        },
        BLACKHOLE_CONFIG => {
            let cfg = decode_typed::<blackhole::Config>(tm, BLACKHOLE_CONFIG, "proxy_settings")?;
            Ok(("blackhole".into(), blackhole_to_json(&cfg)))
        },
        DOKODEMO_CONFIG => {
            let cfg = decode_typed::<dokodemo::Config>(tm, DOKODEMO_CONFIG, "proxy_settings")?;
            Ok(("dokodemo-door".into(), dokodemo_to_json(&cfg)?))
        },
        LOOPBACK_CONFIG => {
            let cfg = decode_typed::<loopback::Config>(tm, LOOPBACK_CONFIG, "proxy_settings")?;
            Ok(("loopback".into(), loopback_to_json(&cfg)?))
        },
        SHADOWSOCKS_SERVER => {
            let cfg = decode_typed::<shadowsocks::ServerConfig>(
                tm,
                SHADOWSOCKS_SERVER,
                "proxy_settings",
            )?;
            Ok(("shadowsocks".into(), proxy_ss::shadowsocks_server_to_json(&cfg)?))
        },
        SHADOWSOCKS_2022_SERVER => {
            let cfg = decode_typed::<shadowsocks_2022::ServerConfig>(
                tm,
                SHADOWSOCKS_2022_SERVER,
                "proxy_settings",
            )?;
            Ok(("shadowsocks".into(), proxy_ss::shadowsocks_2022_server_to_json(&cfg)?))
        },
        SHADOWSOCKS_2022_MULTI_USER_SERVER => {
            let cfg = decode_typed::<shadowsocks_2022::MultiUserServerConfig>(
                tm,
                SHADOWSOCKS_2022_MULTI_USER_SERVER,
                "proxy_settings",
            )?;
            Ok(("shadowsocks".into(), proxy_ss::shadowsocks_2022_multi_server_to_json(&cfg)?))
        },
        SHADOWSOCKS_2022_RELAY_SERVER => {
            let cfg = decode_typed::<shadowsocks_2022::RelayServerConfig>(
                tm,
                SHADOWSOCKS_2022_RELAY_SERVER,
                "proxy_settings",
            )?;
            Ok(("shadowsocks".into(), proxy_ss::shadowsocks_2022_relay_server_to_json(&cfg)?))
        },
        HYSTERIA_SERVER => {
            let cfg =
                decode_typed::<hysteria::ServerConfig>(tm, HYSTERIA_SERVER, "proxy_settings")?;
            Ok(("hysteria".into(), proxy_ss::hysteria_server_to_json(&cfg)?))
        },
        WIREGUARD_DEVICE => {
            let cfg =
                decode_typed::<wireguard::DeviceConfig>(tm, WIREGUARD_DEVICE, "proxy_settings")?;
            Ok(("wireguard".into(), proxy_ext::wireguard_device_to_json(&cfg, true)?))
        },
        TUN_CONFIG => {
            let cfg = decode_typed::<tun::Config>(tm, TUN_CONFIG, "proxy_settings")?;
            Ok(("tun".into(), proxy_ext::tun_config_to_json(&cfg)?))
        },
        MASQUE_SERVER => {
            let cfg = decode_typed::<masque::ServerConfig>(tm, MASQUE_SERVER, "proxy_settings")?;
            Ok(("masque".into(), proxy_ext::masque_server_to_json(&cfg)?))
        },
        other if is_outbound_proxy_type(other) => Err(invalid(
            "proxy_settings",
            format!("type `{other}` is an outbound proxy config, not valid for inbound"),
        )),
        other => Err(unsupported_type("proxy_settings", other)),
    }
}

/// 出站 `proxy_settings` TypedMessage → (`kind`, settings JSON)。
pub(crate) fn decode_outbound_proxy_settings(
    tm: &TypedMessage,
) -> Result<(String, Value), TypedMessageError> {
    let type_url = tm.r#type.as_str();
    match type_url {
        FREEDOM_CONFIG => {
            let cfg = decode_typed::<freedom::Config>(tm, FREEDOM_CONFIG, "proxy_settings")?;
            Ok(("freedom".into(), freedom_to_json(&cfg)?))
        },
        VLESS_OUTBOUND => {
            let cfg =
                decode_typed::<vless::outbound::Config>(tm, VLESS_OUTBOUND, "proxy_settings")?;
            Ok(("vless".into(), vless_outbound_to_json(&cfg)?))
        },
        TROJAN_CLIENT => {
            let cfg = decode_typed::<trojan::ClientConfig>(tm, TROJAN_CLIENT, "proxy_settings")?;
            Ok(("trojan".into(), trojan_client_to_json(&cfg)?))
        },
        SOCKS_CLIENT => {
            let cfg = decode_typed::<socks::ClientConfig>(tm, SOCKS_CLIENT, "proxy_settings")?;
            Ok(("socks".into(), socks_client_to_json(&cfg)?))
        },
        HTTP_CLIENT => {
            let cfg = decode_typed::<http::ClientConfig>(tm, HTTP_CLIENT, "proxy_settings")?;
            Ok(("http".into(), http_client_to_json(&cfg)?))
        },
        VMESS_OUTBOUND => {
            let cfg =
                decode_typed::<vmess::outbound::Config>(tm, VMESS_OUTBOUND, "proxy_settings")?;
            Ok(("vmess".into(), vmess_outbound_to_json(&cfg)?))
        },
        BLACKHOLE_CONFIG => {
            let cfg = decode_typed::<blackhole::Config>(tm, BLACKHOLE_CONFIG, "proxy_settings")?;
            Ok(("blackhole".into(), blackhole_to_json(&cfg)))
        },
        LOOPBACK_CONFIG => {
            let cfg = decode_typed::<loopback::Config>(tm, LOOPBACK_CONFIG, "proxy_settings")?;
            Ok(("loopback".into(), loopback_to_json(&cfg)?))
        },
        SHADOWSOCKS_CLIENT => {
            let cfg = decode_typed::<shadowsocks::ClientConfig>(
                tm,
                SHADOWSOCKS_CLIENT,
                "proxy_settings",
            )?;
            Ok(("shadowsocks".into(), proxy_ss::shadowsocks_client_to_json(&cfg)?))
        },
        SHADOWSOCKS_2022_CLIENT => {
            let cfg = decode_typed::<shadowsocks_2022::ClientConfig>(
                tm,
                SHADOWSOCKS_2022_CLIENT,
                "proxy_settings",
            )?;
            Ok(("shadowsocks".into(), proxy_ss::shadowsocks_2022_client_to_json(&cfg)?))
        },
        HYSTERIA_CLIENT => {
            let cfg =
                decode_typed::<hysteria::ClientConfig>(tm, HYSTERIA_CLIENT, "proxy_settings")?;
            Ok(("hysteria".into(), proxy_ss::hysteria_client_to_json(&cfg)?))
        },
        DNS_CONFIG => {
            let cfg = decode_typed::<dns::Config>(tm, DNS_CONFIG, "proxy_settings")?;
            Ok(("dns".into(), proxy_ext::dns_config_to_json(&cfg)?))
        },
        WIREGUARD_DEVICE => {
            let cfg =
                decode_typed::<wireguard::DeviceConfig>(tm, WIREGUARD_DEVICE, "proxy_settings")?;
            Ok(("wireguard".into(), proxy_ext::wireguard_device_to_json(&cfg, false)?))
        },
        MASQUE_CLIENT => {
            let cfg = decode_typed::<masque::ClientConfig>(tm, MASQUE_CLIENT, "proxy_settings")?;
            Ok(("masque".into(), proxy_ext::masque_client_to_json(&cfg)?))
        },
        other if is_inbound_proxy_type(other) => Err(invalid(
            "proxy_settings",
            format!("type `{other}` is an inbound proxy config, not valid for outbound"),
        )),
        other => Err(unsupported_type("proxy_settings", other)),
    }
}

fn is_outbound_proxy_type(type_url: &str) -> bool {
    matches!(
        type_url,
        FREEDOM_CONFIG
            | VLESS_OUTBOUND
            | VMESS_OUTBOUND
            | TROJAN_CLIENT
            | SOCKS_CLIENT
            | HTTP_CLIENT
            | SHADOWSOCKS_CLIENT
            | SHADOWSOCKS_2022_CLIENT
            | HYSTERIA_CLIENT
            | DNS_CONFIG
            | MASQUE_CLIENT
    )
}

fn is_inbound_proxy_type(type_url: &str) -> bool {
    matches!(
        type_url,
        VLESS_INBOUND
            | VMESS_INBOUND
            | TROJAN_SERVER
            | SOCKS_SERVER
            | HTTP_SERVER
            | DOKODEMO_CONFIG
            | SHADOWSOCKS_SERVER
            | SHADOWSOCKS_2022_SERVER
            | SHADOWSOCKS_2022_MULTI_USER_SERVER
            | SHADOWSOCKS_2022_RELAY_SERVER
            | HYSTERIA_SERVER
            | TUN_CONFIG
            | MASQUE_SERVER
    )
}

pub(super) fn decode_account<T: prost::Message + Default>(
    user: &ProtoUser,
    expected_type: &str,
    field: &'static str,
) -> Result<T, TypedMessageError> {
    let tm = user
        .account
        .as_ref()
        .ok_or_else(|| invalid(field, "user account TypedMessage is missing"))?;
    decode_typed(tm, expected_type, field)
}

fn string_map_to_json(map: &std::collections::HashMap<String, String>) -> Value {
    let mut obj = Map::new();
    for (k, v) in map {
        obj.insert(k.clone(), Value::String(v.clone()));
    }
    Value::Object(obj)
}

fn account_map_to_users(map: &std::collections::HashMap<String, String>) -> Value {
    let mut entries: Vec<(&String, &String)> = map.iter().collect();
    entries.sort_by(|a, b| a.0.cmp(b.0));
    Value::Array(
        entries.into_iter().map(|(user, pass)| json!({ "user": user, "pass": pass })).collect(),
    )
}

pub(super) fn endpoint_address(
    endpoint: &ServerEndpoint,
    field: &'static str,
) -> Result<String, TypedMessageError> {
    // Go protocol.NewServerSpecFromPB（5d3b40fc）：spec/Address 为 nil → 同文硬错。
    let address =
        endpoint.address.as_ref().ok_or_else(|| invalid(field, "server address is not set"))?;
    super::ip_or_domain_to_string(address, field)
}

pub(super) fn endpoint_port(
    endpoint: &ServerEndpoint,
    field: &'static str,
) -> Result<u16, TypedMessageError> {
    u16::try_from(endpoint.port)
        .map_err(|_| invalid(field, format!("server port {} out of u16 range", endpoint.port)))
}

// ---------- SOCKS ----------

fn socks_server_to_json(cfg: &socks::ServerConfig) -> Result<Value, TypedMessageError> {
    // Go 运行时按 `AuthType == PASSWORD` 判定；未知枚举值等同 no-auth（同
    // xray-proxy-socks `AuthType::from_proto_value`）。
    let auth =
        if cfg.auth_type == socks::AuthType::Password as i32 { "password" } else { "no-auth" };
    let mut obj = Map::new();
    obj.insert("auth".into(), Value::String(auth.into()));
    obj.insert("accounts".into(), account_map_to_users(&cfg.accounts));
    obj.insert("udp".into(), Value::Bool(cfg.udp_enabled));
    obj.insert("userLevel".into(), Value::from(cfg.user_level));
    if let Some(address) = &cfg.address {
        obj.insert(
            "ip".into(),
            Value::String(super::ip_or_domain_to_string(address, "proxy_settings")?),
        );
    }
    Ok(Value::Object(obj))
}

fn socks_client_to_json(cfg: &socks::ClientConfig) -> Result<Value, TypedMessageError> {
    let endpoint = cfg
        .server
        .as_ref()
        .ok_or_else(|| invalid("proxy_settings", "socks client config requires server"))?;
    let mut entry = Map::new();
    entry.insert("address".into(), Value::String(endpoint_address(endpoint, "proxy_settings")?));
    entry.insert("port".into(), Value::from(endpoint_port(endpoint, "proxy_settings")?));
    if let Some(user) = &endpoint.user {
        let account: socks::Account = decode_account(user, SOCKS_ACCOUNT, "proxy_settings")?;
        entry.insert("user".into(), Value::String(account.username));
        entry.insert("pass".into(), Value::String(account.password));
        entry.insert("level".into(), Value::from(user.level));
        entry.insert("email".into(), Value::String(user.email.clone()));
    }
    Ok(Value::Object(entry))
}

// ---------- HTTP ----------

fn http_server_to_json(cfg: &http::ServerConfig) -> Value {
    json!({
        "users": account_map_to_users(&cfg.accounts),
        "allowTransparent": cfg.allow_transparent,
        "userLevel": cfg.user_level,
    })
}

fn http_client_to_json(cfg: &http::ClientConfig) -> Result<Value, TypedMessageError> {
    let endpoint = cfg
        .server
        .as_ref()
        .ok_or_else(|| invalid("proxy_settings", "http client config requires server"))?;
    let mut entry = Map::new();
    entry.insert("address".into(), Value::String(endpoint_address(endpoint, "proxy_settings")?));
    entry.insert("port".into(), Value::from(endpoint_port(endpoint, "proxy_settings")?));
    if let Some(user) = &endpoint.user {
        let account: http::Account = decode_account(user, HTTP_ACCOUNT, "proxy_settings")?;
        entry.insert("user".into(), Value::String(account.username));
        entry.insert("pass".into(), Value::String(account.password));
        entry.insert("level".into(), Value::from(user.level));
        entry.insert("email".into(), Value::String(user.email.clone()));
    }
    let mut headers = Map::new();
    for h in &cfg.header {
        headers.insert(h.key.clone(), Value::String(h.value.clone()));
    }
    entry.insert("headers".into(), Value::Object(headers));
    Ok(Value::Object(entry))
}

// ---------- VLESS ----------

/// 还原 Go config JSON 的 `decryption` 完整串（proto 存剥离前缀后的 keys 段 +
/// xor_mode/seconds_from/seconds_to/padding 分字段）。
fn vless_inbound_decryption_string(
    cfg: &vless::inbound::Config,
) -> Result<String, TypedMessageError> {
    if cfg.decryption.is_empty() || cfg.decryption == "none" {
        return Ok(cfg.decryption.clone());
    }
    let mode = match cfg.xor_mode {
        0 => "native",
        1 => "xorpub",
        2 => "random",
        other => {
            return Err(invalid("proxy_settings", format!("unknown vless xorMode {other}")));
        },
    };
    let from = u32::try_from(cfg.seconds_from).map_err(|_| {
        invalid("proxy_settings", format!("invalid vless seconds_from {}", cfg.seconds_from))
    })?;
    let to = u32::try_from(cfg.seconds_to).map_err(|_| {
        invalid("proxy_settings", format!("invalid vless seconds_to {}", cfg.seconds_to))
    })?;
    let seconds = if to != 0 { format!("{from}-{to}s") } else { format!("{from}s") };
    let mut out = format!("mlkem768x25519plus.{mode}.{seconds}.");
    if !cfg.padding.is_empty() {
        out.push_str(&cfg.padding);
        out.push('.');
    }
    out.push_str(&cfg.decryption);
    Ok(out)
}

/// 还原客户端 `encryption` 完整串（account 存剥离后的 keys 段 + xor_mode/seconds/padding）。
fn vless_client_encryption_string(acc: &vless::Account) -> Result<String, TypedMessageError> {
    if acc.encryption.is_empty() || acc.encryption == "none" {
        return Ok(acc.encryption.clone());
    }
    let mode = match acc.xor_mode {
        0 => "native",
        1 => "xorpub",
        2 => "random",
        other => {
            return Err(invalid("proxy_settings", format!("unknown vless xorMode {other}")));
        },
    };
    let rtt = match acc.seconds {
        0 => "1rtt",
        1 => "0rtt",
        other => {
            return Err(invalid("proxy_settings", format!("unknown vless seconds {other}")));
        },
    };
    let mut out = format!("mlkem768x25519plus.{mode}.{rtt}.");
    if !acc.padding.is_empty() {
        out.push_str(&acc.padding);
        out.push('.');
    }
    out.push_str(&acc.encryption);
    Ok(out)
}

fn vless_inbound_to_json(cfg: &vless::inbound::Config) -> Result<Value, TypedMessageError> {
    let mut clients = Vec::with_capacity(cfg.users.len());
    for user in &cfg.users {
        let account: vless::Account = decode_account(user, VLESS_ACCOUNT, "proxy_settings")?;
        let mut entry = Map::new();
        entry.insert("id".into(), Value::String(account.id.clone()));
        entry.insert("flow".into(), Value::String(account.flow.clone()));
        entry.insert("encryption".into(), Value::String(account.encryption.clone()));
        entry.insert("email".into(), Value::String(user.email.clone()));
        entry.insert("level".into(), Value::from(user.level));
        if !account.testseed.is_empty() {
            entry.insert(
                "testseed".into(),
                Value::Array(account.testseed.iter().map(|v| Value::from(*v)).collect()),
            );
        }
        if let Some(reverse) = &account.reverse {
            entry.insert("reverse".into(), json!({ "tag": reverse.tag }));
        }
        clients.push(Value::Object(entry));
    }
    let fallbacks: Vec<Value> = cfg.fallbacks.iter().map(fallback_to_json).collect();
    let mut obj = Map::new();
    obj.insert("clients".into(), Value::Array(clients));
    obj.insert("decryption".into(), Value::String(vless_inbound_decryption_string(cfg)?));
    if !fallbacks.is_empty() {
        obj.insert("fallbacks".into(), Value::Array(fallbacks));
    }
    Ok(Value::Object(obj))
}

fn fallback_to_json(fb: &vless::inbound::Fallback) -> Value {
    json!({
        "name": fb.name,
        "alpn": fb.alpn,
        "path": fb.path,
        "type": fb.r#type,
        "dest": fb.dest,
        "xver": fb.xver,
    })
}

fn vless_outbound_to_json(cfg: &vless::outbound::Config) -> Result<Value, TypedMessageError> {
    let endpoint = cfg
        .vnext
        .as_ref()
        .ok_or_else(|| invalid("proxy_settings", "vless outbound config requires vnext"))?;
    let user = endpoint
        .user
        .as_ref()
        .ok_or_else(|| invalid("proxy_settings", "vless vnext.user is missing"))?;
    let account: vless::Account = decode_account(user, VLESS_ACCOUNT, "proxy_settings")?;
    let mut obj = Map::new();
    obj.insert("address".into(), Value::String(endpoint_address(endpoint, "proxy_settings")?));
    obj.insert("port".into(), Value::from(endpoint_port(endpoint, "proxy_settings")?));
    obj.insert("id".into(), Value::String(account.id.clone()));
    obj.insert("flow".into(), Value::String(account.flow.clone()));
    obj.insert("encryption".into(), Value::String(vless_client_encryption_string(&account)?));
    obj.insert("level".into(), Value::from(user.level));
    obj.insert("email".into(), Value::String(user.email.clone()));
    if account.testpre != 0 {
        obj.insert("testpre".into(), Value::from(account.testpre));
    }
    if !account.testseed.is_empty() {
        obj.insert(
            "testseed".into(),
            Value::Array(account.testseed.iter().map(|v| Value::from(*v)).collect()),
        );
    }
    if let Some(reverse) = &account.reverse {
        obj.insert("reverse".into(), json!({ "tag": reverse.tag }));
    }
    Ok(Value::Object(obj))
}

// ---------- Trojan ----------

fn trojan_server_to_json(cfg: &trojan::ServerConfig) -> Result<Value, TypedMessageError> {
    let mut clients = Vec::with_capacity(cfg.users.len());
    for user in &cfg.users {
        let account: trojan::Account = decode_account(user, TROJAN_ACCOUNT, "proxy_settings")?;
        clients.push(json!({
            "password": account.password,
            "email": user.email,
            "level": user.level,
        }));
    }
    let fallbacks: Vec<Value> = cfg
        .fallbacks
        .iter()
        .map(|fb| {
            json!({
                "name": fb.name,
                "alpn": fb.alpn,
                "path": fb.path,
                "type": fb.r#type,
                "dest": fb.dest,
                "xver": fb.xver,
            })
        })
        .collect();
    let mut obj = Map::new();
    obj.insert("clients".into(), Value::Array(clients));
    if !fallbacks.is_empty() {
        obj.insert("fallbacks".into(), Value::Array(fallbacks));
    }
    Ok(Value::Object(obj))
}

fn trojan_client_to_json(cfg: &trojan::ClientConfig) -> Result<Value, TypedMessageError> {
    let endpoint = cfg
        .server
        .as_ref()
        .ok_or_else(|| invalid("proxy_settings", "trojan client config requires server"))?;
    let user = endpoint
        .user
        .as_ref()
        .ok_or_else(|| invalid("proxy_settings", "trojan server endpoint user is missing"))?;
    let account: trojan::Account = decode_account(user, TROJAN_ACCOUNT, "proxy_settings")?;
    Ok(json!({
        "address": endpoint_address(endpoint, "proxy_settings")?,
        "port": endpoint_port(endpoint, "proxy_settings")?,
        "password": account.password,
        "level": user.level,
        "email": user.email,
    }))
}

// ---------- VMess ----------

fn vmess_security_name(
    security: Option<&xray_proto::xray::common::protocol::SecurityConfig>,
) -> &'static str {
    let value = security.map_or(0, |s| s.r#type);
    match SecurityType::try_from(value) {
        Ok(SecurityType::Aes128Gcm) => "aes-128-gcm",
        Ok(SecurityType::Chacha20Poly1305) => "chacha20-poly1305",
        _ => "auto",
    }
}

fn vmess_inbound_to_json(cfg: &vmess::inbound::Config) -> Result<Value, TypedMessageError> {
    let mut clients = Vec::with_capacity(cfg.user.len());
    for user in &cfg.user {
        let account: vmess::Account = decode_account(user, VMESS_ACCOUNT, "proxy_settings")?;
        clients.push(json!({
            "id": account.id,
            "email": user.email,
            "level": user.level,
            "security": vmess_security_name(account.security_settings.as_ref()),
            "experiments": account.tests_enabled,
        }));
    }
    let mut obj = Map::new();
    obj.insert("clients".into(), Value::Array(clients));
    if let Some(default) = &cfg.default {
        obj.insert("default".into(), json!({ "level": default.level }));
    }
    Ok(Value::Object(obj))
}

fn vmess_outbound_to_json(cfg: &vmess::outbound::Config) -> Result<Value, TypedMessageError> {
    let endpoint = cfg
        .receiver
        .as_ref()
        .ok_or_else(|| invalid("proxy_settings", "vmess outbound config requires receiver"))?;
    let user = endpoint
        .user
        .as_ref()
        .ok_or_else(|| invalid("proxy_settings", "vmess receiver.user is missing"))?;
    let account: vmess::Account = decode_account(user, VMESS_ACCOUNT, "proxy_settings")?;
    Ok(json!({
        "address": endpoint_address(endpoint, "proxy_settings")?,
        "port": endpoint_port(endpoint, "proxy_settings")?,
        "id": account.id,
        "security": vmess_security_name(account.security_settings.as_ref()),
        "level": user.level,
        "email": user.email,
        "experiments": account.tests_enabled,
    }))
}

// ---------- Blackhole / Loopback / Dokodemo ----------

fn blackhole_to_json(cfg: &blackhole::Config) -> Value {
    let Some(response) = &cfg.response else {
        return json!({});
    };
    let data = base64::engine::general_purpose::STANDARD.encode(&response.custom_response_data);
    json!({
        "response": {
            "type": response.r#type,
            "customResponseData": data,
        },
    })
}

fn loopback_to_json(cfg: &loopback::Config) -> Result<Value, TypedMessageError> {
    let mut obj = Map::new();
    obj.insert("inboundTag".into(), Value::String(cfg.inbound_tag.clone()));
    if let Some(sniffing) = &cfg.sniffing {
        obj.insert("sniffing".into(), super::sniffing_config_to_json(sniffing)?);
    }
    Ok(Value::Object(obj))
}

fn dokodemo_to_json(cfg: &dokodemo::Config) -> Result<Value, TypedMessageError> {
    let mut obj = Map::new();
    if let Some(address) = &cfg.rewrite_address {
        obj.insert(
            "address".into(),
            Value::String(super::ip_or_domain_to_string(address, "proxy_settings")?),
        );
    }
    if cfg.rewrite_port != 0 {
        if cfg.rewrite_port > u32::from(u16::MAX) {
            return Err(invalid(
                "proxy_settings",
                format!("dokodemo rewrite_port {} out of u16 range", cfg.rewrite_port),
            ));
        }
        obj.insert("port".into(), Value::from(cfg.rewrite_port));
    }
    if !cfg.allowed_networks.is_empty() {
        let networks: Vec<Value> = cfg
            .allowed_networks
            .iter()
            .map(|n| {
                geodata::network_name(*n, "proxy_settings").map(|name| Value::String(name.into()))
            })
            .collect::<Result<_, _>>()?;
        obj.insert("network".into(), Value::Array(networks));
    }
    if cfg.follow_redirect {
        obj.insert("followRedirect".into(), Value::Bool(true));
    }
    if !cfg.port_map.is_empty() {
        obj.insert("portMap".into(), string_map_to_json(&cfg.port_map));
    }
    if cfg.user_level != 0 {
        obj.insert("userLevel".into(), Value::from(cfg.user_level));
    }
    Ok(Value::Object(obj))
}

// ---------- Freedom ----------

fn freedom_domain_strategy_name(value: i32) -> Result<&'static str, TypedMessageError> {
    let strategy = DomainStrategy::try_from(value).map_err(|_| {
        invalid("proxy_settings", format!("unknown freedom domainStrategy {value}"))
    })?;
    Ok(match strategy {
        DomainStrategy::AsIs => "AsIs",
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
    })
}

fn freedom_to_json(cfg: &freedom::Config) -> Result<Value, TypedMessageError> {
    use xray_proto::xray::{common::log::Severity, proxy::freedom::RuleAction};

    let mut obj = Map::new();
    obj.insert(
        "domainStrategy".into(),
        Value::String(freedom_domain_strategy_name(cfg.domain_strategy)?.into()),
    );
    obj.insert("userLevel".into(), Value::from(cfg.user_level));
    // Go 7daa8e4b：proto field 6 已 reserved（旧 `proxyProtocol` 废弃不生效），
    // proto→JSON 不再回填该键；迁移走 streamSettings.finalmask.tcp proxy-protocol。
    if let Some(override_cfg) = &cfg.destination_override {
        if let Some(server) = &override_cfg.server {
            let mut s = Map::new();
            if let Some(address) = &server.address {
                s.insert(
                    "address".into(),
                    Value::String(super::ip_or_domain_to_string(address, "proxy_settings")?),
                );
            }
            s.insert("port".into(), Value::from(server.port));
            obj.insert("destinationOverride".into(), json!({ "server": Value::Object(s) }));
        }
    }
    if let Some(fragment) = &cfg.fragment {
        obj.insert(
            "fragment".into(),
            json!({
                "packets": freedom_packets_str(fragment.packets_from, fragment.packets_to),
                "length": format!("{}-{}", fragment.length_min, fragment.length_max),
                "interval": format!("{}-{}", fragment.interval_min, fragment.interval_max),
                "maxSplit": format!("{}-{}", fragment.max_split_min, fragment.max_split_max),
            }),
        );
    }
    if !cfg.noises.is_empty() {
        let noises: Vec<Value> = cfg
            .noises
            .iter()
            .map(|n| {
                let delay = format!("{}-{}", n.delay_min, n.delay_max);
                if n.packet.is_empty() {
                    json!({
                        "type": "rand",
                        "packet": format!("{}-{}", n.length_min, n.length_max),
                        "delay": delay,
                        "applyTo": n.apply_to,
                    })
                } else {
                    json!({
                        "type": "base64",
                        "packet": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&n.packet),
                        "delay": delay,
                        "applyTo": n.apply_to,
                    })
                }
            })
            .collect();
        obj.insert("noises".into(), Value::Array(noises));
    }
    if !cfg.final_rules.is_empty() {
        // Go 7daa8e4b 键改名：proto repeated final_rules (tag 8) → JSON `firewall`。
        let mut rules = Vec::with_capacity(cfg.final_rules.len());
        for rule in &cfg.final_rules {
            let action = RuleAction::try_from(rule.action).map_err(|_| {
                invalid(
                    "proxy_settings",
                    format!("unknown freedom finalRule action {}", rule.action),
                )
            })?;
            let mut r = Map::new();
            r.insert(
                "action".into(),
                Value::String(
                    match action {
                        RuleAction::Allow => "allow",
                        RuleAction::Block => "block",
                    }
                    .into(),
                ),
            );
            if !rule.networks.is_empty() {
                let names: Vec<&str> = rule
                    .networks
                    .iter()
                    .map(|n| geodata::network_name(*n, "proxy_settings"))
                    .collect::<Result<_, _>>()?;
                r.insert("network".into(), Value::String(names.join(",")));
            }
            if let Some(port_list) = &rule.port_list {
                r.insert(
                    "port".into(),
                    Value::String(geodata::port_list_to_string(port_list, "proxy_settings")?),
                );
            }
            if !rule.ip.is_empty() {
                let ips: Vec<Value> = rule
                    .ip
                    .iter()
                    .map(|ip| geodata::ip_rule_to_string(ip, "proxy_settings").map(Value::String))
                    .collect::<Result<_, _>>()?;
                r.insert("ip".into(), Value::Array(ips));
            }
            if let Some(delay) = &rule.delay {
                r.insert("delay".into(), Value::String(format!("{}-{}", delay.min, delay.max)));
            }
            if let Some(level) = rule.log_level {
                let severity = Severity::try_from(level).map_err(|_| {
                    invalid("proxy_settings", format!("unknown freedom finalRule logLevel {level}"))
                })?;
                r.insert(
                    "logLevel".into(),
                    Value::String(
                        match severity {
                            Severity::Unknown => "none",
                            Severity::Error => "error",
                            Severity::Warning => "warning",
                            Severity::Info => "info",
                            Severity::Debug => "debug",
                        }
                        .into(),
                    ),
                );
            }
            rules.push(Value::Object(r));
        }
        obj.insert("firewall".into(), Value::Array(rules));
    }
    Ok(Value::Object(obj))
}

/// proto `Fragment.packets_from/to` → Go config JSON `packets` 串
/// （`"tlshello"` 对应 (0,1)；"" 对应全包 (0,0)）。
fn freedom_packets_str(from: u64, to: u64) -> String {
    if from == 0 && to == 1 {
        "tlshello".to_string()
    } else if from == 0 && to == 0 {
        String::new()
    } else {
        format!("{from}-{to}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vmess_security_names_map_to_go_config_values() {
        let cfg = |t: i32| xray_proto::xray::common::protocol::SecurityConfig { r#type: t };
        assert_eq!(vmess_security_name(None), "auto");
        assert_eq!(vmess_security_name(Some(&cfg(SecurityType::Unknown as i32))), "auto");
        assert_eq!(vmess_security_name(Some(&cfg(SecurityType::Auto as i32))), "auto");
        assert_eq!(vmess_security_name(Some(&cfg(SecurityType::Aes128Gcm as i32))), "aes-128-gcm");
        assert_eq!(
            vmess_security_name(Some(&cfg(SecurityType::Chacha20Poly1305 as i32))),
            "chacha20-poly1305"
        );
    }

    /// Go `protocol.NewServerSpecFromPB`（5d3b40fc）：nil spec/address →
    /// `server address is not set`（Rust 同文，不 panic）。
    #[test]
    fn endpoint_address_missing_matches_go_server_spec_error() {
        let err = endpoint_address(&ServerEndpoint::default(), "proxy_settings")
            .expect_err("missing address must fail")
            .to_string();
        assert!(err.contains("server address is not set"), "{err}");
    }

    #[test]
    fn freedom_packets_round_trip_forms() {
        assert_eq!(freedom_packets_str(0, 1), "tlshello");
        assert_eq!(freedom_packets_str(0, 0), "");
        assert_eq!(freedom_packets_str(1, 3), "1-3");
    }

    #[test]
    fn vless_decryption_reconstruction_round_trips_go_conf_format() {
        let cfg = vless::inbound::Config {
            decryption: "abc.def".into(),
            xor_mode: 1,
            seconds_from: 60,
            seconds_to: 120,
            padding: "shortpad".into(),
            ..Default::default()
        };
        assert_eq!(
            vless_inbound_decryption_string(&cfg).unwrap(),
            "mlkem768x25519plus.xorpub.60-120s.shortpad.abc.def"
        );
        let none = vless::inbound::Config { decryption: "none".into(), ..Default::default() };
        assert_eq!(vless_inbound_decryption_string(&none).unwrap(), "none");
    }
}
