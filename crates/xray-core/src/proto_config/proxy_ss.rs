//! Shadowsocks / Shadowsocks-2022 / Hysteria proxy config proto → 内部 settings JSON。
//!
//! 转换目标是各协议既有 JSON 解析器消费的 Go config 形态：
//! - SS legacy 入站 `users[]`、出站 `servers[]`；
//! - SS-2022 单用户 / 多用户 / 中继三种入站形态与 `servers[]` 出站；
//! - Hysteria 入站 `users[]` 与出站扁平 `address`/`port`。
//!
//! 无法由内部 JSON 表达的字段（如 legacy `Account.iv_check`）显式报错，不静默丢。

use serde_json::{Map, Value, json};
use xray_proto::xray::{
    common::protocol::User as ProtoUser,
    proxy::{hysteria, shadowsocks, shadowsocks_2022},
};

use super::{
    TypedMessageError, geodata, invalid,
    proxy::{decode_account, endpoint_address, endpoint_port},
};

const SHADOWSOCKS_ACCOUNT: &str = "xray.proxy.shadowsocks.Account";
const SHADOWSOCKS_2022_ACCOUNT: &str = "xray.proxy.shadowsocks_2022.Account";
const HYSTERIA_ACCOUNT: &str = "xray.proxy.hysteria.account.Account";

fn network_names(values: &[i32], field: &'static str) -> Result<Vec<Value>, TypedMessageError> {
    values
        .iter()
        .map(|v| geodata::network_name(*v, field).map(|name| Value::String(name.to_string())))
        .collect()
}

fn insert_networks(
    obj: &mut Map<String, Value>,
    networks: &[i32],
    field: &'static str,
) -> Result<(), TypedMessageError> {
    if !networks.is_empty() {
        obj.insert("network".into(), Value::Array(network_names(networks, field)?));
    }
    Ok(())
}

fn shadowsocks_cipher_name(cipher_type: i32) -> Result<&'static str, TypedMessageError> {
    let cipher = shadowsocks::CipherType::try_from(cipher_type).map_err(|_| {
        invalid("proxy_settings", format!("unknown shadowsocks cipher type {cipher_type}"))
    })?;
    match cipher {
        shadowsocks::CipherType::Unknown => {
            Err(invalid("proxy_settings", "shadowsocks Account.cipher_type is UNKNOWN"))
        },
        shadowsocks::CipherType::Aes128Gcm => Ok("aes-128-gcm"),
        shadowsocks::CipherType::Aes256Gcm => Ok("aes-256-gcm"),
        shadowsocks::CipherType::Chacha20Poly1305 => Ok("chacha20-poly1305"),
        shadowsocks::CipherType::Xchacha20Poly1305 => Ok("xchacha20-poly1305"),
    }
}

fn legacy_account(account: &shadowsocks::Account) -> Result<&'static str, TypedMessageError> {
    if account.iv_check {
        // Go conf JSON 无 ivCheck 键，内部解析器固定构造 iv_check=false。
        return Err(invalid(
            "proxy_settings",
            "shadowsocks Account.iv_check=true cannot be represented in config JSON",
        ));
    }
    shadowsocks_cipher_name(account.cipher_type)
}

fn legacy_user_json(user: &ProtoUser) -> Result<Value, TypedMessageError> {
    let account: shadowsocks::Account =
        decode_account(user, SHADOWSOCKS_ACCOUNT, "proxy_settings")?;
    let method = legacy_account(&account)?;
    Ok(json!({
        "method": method,
        "password": account.password,
        "email": user.email,
        "level": user.level,
    }))
}

pub(super) fn shadowsocks_server_to_json(
    cfg: &shadowsocks::ServerConfig,
) -> Result<Value, TypedMessageError> {
    let users = cfg.users.iter().map(legacy_user_json).collect::<Result<Vec<_>, _>>()?;
    let mut obj = Map::new();
    obj.insert("users".into(), Value::Array(users));
    insert_networks(&mut obj, &cfg.network, "proxy_settings")?;
    Ok(Value::Object(obj))
}

pub(super) fn shadowsocks_client_to_json(
    cfg: &shadowsocks::ClientConfig,
) -> Result<Value, TypedMessageError> {
    let endpoint =
        cfg.server.as_ref().ok_or_else(|| invalid("proxy_settings", "missing server endpoint"))?;
    let user = endpoint
        .user
        .as_ref()
        .ok_or_else(|| invalid("proxy_settings", "shadowsocks server endpoint user is missing"))?;
    let account: shadowsocks::Account =
        decode_account(user, SHADOWSOCKS_ACCOUNT, "proxy_settings")?;
    let method = legacy_account(&account)?;
    Ok(json!({
        "servers": [{
            "address": endpoint_address(endpoint, "proxy_settings")?,
            "port": endpoint_port(endpoint, "proxy_settings")?,
            "method": method,
            "password": account.password,
            "level": user.level,
            "email": user.email,
        }],
    }))
}

/// SS-2022 多用户/中继 users[] 项：`level` 必须非负（解析器按 u64 读取，负值会静默落 0）。
fn ss2022_level(level: i32) -> Result<u32, TypedMessageError> {
    u32::try_from(level)
        .map_err(|_| invalid("proxy_settings", format!("ss2022 level {level} out of range")))
}

fn insert_ss2022_user(
    obj: &mut Map<String, Value>,
    method: &str,
    key: &str,
    users: Value,
    networks: &[i32],
) -> Result<(), TypedMessageError> {
    obj.insert("method".into(), Value::String(method.to_string()));
    obj.insert("password".into(), Value::String(key.to_string()));
    obj.insert("users".into(), users);
    insert_networks(obj, networks, "proxy_settings")
}

pub(super) fn shadowsocks_2022_server_to_json(
    cfg: &shadowsocks_2022::ServerConfig,
) -> Result<Value, TypedMessageError> {
    let mut obj = Map::new();
    obj.insert("method".into(), Value::String(cfg.method.clone()));
    obj.insert("password".into(), Value::String(cfg.key.clone()));
    if !cfg.email.is_empty() {
        obj.insert("email".into(), Value::String(cfg.email.clone()));
    }
    if cfg.level != 0 {
        obj.insert("level".into(), Value::from(ss2022_level(cfg.level)?));
    }
    insert_networks(&mut obj, &cfg.network, "proxy_settings")?;
    Ok(Value::Object(obj))
}

pub(super) fn shadowsocks_2022_multi_server_to_json(
    cfg: &shadowsocks_2022::MultiUserServerConfig,
) -> Result<Value, TypedMessageError> {
    let mut users = Vec::with_capacity(cfg.users.len());
    for user in &cfg.users {
        let account: shadowsocks_2022::Account =
            decode_account(user, SHADOWSOCKS_2022_ACCOUNT, "proxy_settings")?;
        users.push(json!({
            "password": account.key,
            "email": user.email,
            "level": user.level,
        }));
    }
    let mut obj = Map::new();
    insert_ss2022_user(&mut obj, &cfg.method, &cfg.key, Value::Array(users), &cfg.network)?;
    Ok(Value::Object(obj))
}

pub(super) fn shadowsocks_2022_relay_server_to_json(
    cfg: &shadowsocks_2022::RelayServerConfig,
) -> Result<Value, TypedMessageError> {
    let mut users = Vec::with_capacity(cfg.destinations.len());
    for destination in &cfg.destinations {
        let address = destination.address.as_ref().ok_or_else(|| {
            invalid("proxy_settings", "ss2022 relay destination address is missing")
        })?;
        let port = u16::try_from(destination.port).map_err(|_| {
            invalid(
                "proxy_settings",
                format!("ss2022 relay port {} out of u16 range", destination.port),
            )
        })?;
        users.push(json!({
            "address": super::ip_or_domain_to_string(address, "proxy_settings")?,
            "port": port,
            "password": destination.key,
            "email": destination.email,
            "level": ss2022_level(destination.level)?,
        }));
    }
    let mut obj = Map::new();
    insert_ss2022_user(&mut obj, &cfg.method, &cfg.key, Value::Array(users), &cfg.network)?;
    Ok(Value::Object(obj))
}

pub(super) fn shadowsocks_2022_client_to_json(
    cfg: &shadowsocks_2022::ClientConfig,
) -> Result<Value, TypedMessageError> {
    let address = cfg
        .address
        .as_ref()
        .ok_or_else(|| invalid("proxy_settings", "ss2022 client address is missing"))?;
    let port = u16::try_from(cfg.port).map_err(|_| {
        invalid("proxy_settings", format!("ss2022 client port {} out of u16 range", cfg.port))
    })?;
    Ok(json!({
        "servers": [{
            "address": super::ip_or_domain_to_string(address, "proxy_settings")?,
            "port": port,
            "method": cfg.method,
            "password": cfg.key,
        }],
    }))
}

pub(super) fn hysteria_server_to_json(
    cfg: &hysteria::ServerConfig,
) -> Result<Value, TypedMessageError> {
    let mut users = Vec::with_capacity(cfg.users.len());
    for user in &cfg.users {
        let account: hysteria::account::Account =
            decode_account(user, HYSTERIA_ACCOUNT, "proxy_settings")?;
        users.push(json!({
            "auth": account.auth,
            "email": user.email,
            "level": user.level,
        }));
    }
    Ok(json!({ "users": users }))
}

pub(super) fn hysteria_client_to_json(
    cfg: &hysteria::ClientConfig,
) -> Result<Value, TypedMessageError> {
    let endpoint = cfg
        .server
        .as_ref()
        .ok_or_else(|| invalid("proxy_settings", "hysteria client config requires server"))?;
    let mut obj = Map::new();
    obj.insert("address".into(), Value::String(endpoint_address(endpoint, "proxy_settings")?));
    obj.insert("port".into(), Value::from(endpoint_port(endpoint, "proxy_settings")?));
    // 通用 ServerEndpoint 的 user.account（若给出）映射为内部 settings 的 auth 字段；
    // Go conf 形态不带 user，auth 由 streamSettings.hysteriaSettings.auth 注入。
    if let Some(user) = &endpoint.user {
        if let Some(tm) = &user.account {
            let account: hysteria::account::Account =
                super::decode_typed(tm, HYSTERIA_ACCOUNT, "proxy_settings")?;
            if !account.auth.is_empty() {
                obj.insert("auth".into(), Value::String(account.auth));
            }
        }
    }
    Ok(Value::Object(obj))
}
