//! DNS / WireGuard / TUN / MASQUE proxy config proto → 内部 settings JSON。
//!
//! 目标形态是 `xray-core` 既有解析器消费的 Go config JSON（见各转换函数头）。

use serde_json::{Map, Value, json};
use xray_proto::xray::{
    common::net::Network,
    proxy::{dns, masque, tun, wireguard},
};

use super::{
    TypedMessageError, decode_typed, geodata, invalid,
    proxy::{decode_account, endpoint_address, endpoint_port},
};

const MASQUE_ACCOUNT: &str = "xray.proxy.masque.Account";
const WIREGUARD_PEER_CONFIG: &str = "xray.proxy.wireguard.PeerConfig";

// ---------- DNS proxy (outbound only) ----------

fn dns_action_name(action: i32) -> Result<&'static str, TypedMessageError> {
    let action = dns::RuleAction::try_from(action)
        .map_err(|_| invalid("proxy_settings", format!("unknown dns rule action {action}")))?;
    Ok(match action {
        dns::RuleAction::Direct => "direct",
        dns::RuleAction::Drop => "drop",
        dns::RuleAction::Return => "return",
        dns::RuleAction::Hijack => "hijack",
    })
}

fn dns_rule_to_json(rule: &dns::DnsRuleConfig) -> Result<Value, TypedMessageError> {
    let mut obj = Map::new();
    obj.insert("action".into(), Value::String(dns_action_name(rule.action)?.to_string()));
    if !rule.q_type.is_empty() {
        let mut q_types = Vec::with_capacity(rule.q_type.len());
        for q_type in &rule.q_type {
            if !(0..=i32::from(u16::MAX)).contains(q_type) {
                return Err(invalid(
                    "proxy_settings",
                    format!("dns rule qType {q_type} out of u16 range"),
                ));
            }
            q_types.push(Value::from(*q_type));
        }
        obj.insert("qType".into(), Value::Array(q_types));
    }
    if !rule.domain.is_empty() {
        let mut domains = Vec::with_capacity(rule.domain.len());
        for domain in &rule.domain {
            domains.push(Value::String(geodata::domain_rule_to_string(domain, "proxy_settings")?));
        }
        obj.insert("domain".into(), Value::Array(domains));
    }
    if rule.r_code != 0 {
        if rule.r_code > u32::from(u16::MAX) {
            return Err(invalid(
                "proxy_settings",
                format!("dns rule rCode {} out of u16 range", rule.r_code),
            ));
        }
        obj.insert("rCode".into(), Value::from(rule.r_code));
    }
    Ok(Value::Object(obj))
}

pub(super) fn dns_config_to_json(cfg: &dns::Config) -> Result<Value, TypedMessageError> {
    let mut obj = Map::new();
    if cfg.user_level != 0 {
        obj.insert("userLevel".into(), Value::from(cfg.user_level));
    }
    if !cfg.rule.is_empty() {
        let rules = cfg.rule.iter().map(dns_rule_to_json).collect::<Result<Vec<_>, _>>()?;
        obj.insert("rules".into(), Value::Array(rules));
    }
    if let Some(endpoint) = &cfg.rewrite_server {
        // Go config 键：network/address/port 平铺为 rewriteNetwork/rewriteAddress/rewritePort。
        let network = Network::try_from(endpoint.network).map_err(|_| {
            invalid("proxy_settings", format!("unknown dns rewrite network {}", endpoint.network))
        })?;
        match network {
            Network::Unknown => {},
            Network::Tcp => {
                obj.insert("rewriteNetwork".into(), Value::String("tcp".into()));
            },
            Network::Udp => {
                obj.insert("rewriteNetwork".into(), Value::String("udp".into()));
            },
            Network::Unix => {
                obj.insert("rewriteNetwork".into(), Value::String("unix".into()));
            },
        }
        if let Some(address) = &endpoint.address {
            obj.insert(
                "rewriteAddress".into(),
                Value::String(super::ip_or_domain_to_string(address, "proxy_settings")?),
            );
        }
        if endpoint.port != 0 {
            let port = u16::try_from(endpoint.port).map_err(|_| {
                invalid(
                    "proxy_settings",
                    format!("dns rewrite port {} out of u16 range", endpoint.port),
                )
            })?;
            obj.insert("rewritePort".into(), Value::from(port));
        }
    }
    Ok(Value::Object(obj))
}

// ---------- WireGuard (DeviceConfig, direction-validated) ----------

fn wireguard_peer_to_json(
    peer: &wireguard::PeerConfig,
    level: u32,
    email: &str,
) -> Result<Value, TypedMessageError> {
    let mut obj = Map::new();
    obj.insert("publicKey".into(), Value::String(peer.public_key.clone()));
    if !peer.pre_shared_key.is_empty() {
        obj.insert("preSharedKey".into(), Value::String(peer.pre_shared_key.clone()));
    }
    obj.insert("endpoint".into(), Value::String(peer.endpoint.clone()));
    if !peer.keep_alive.is_empty() {
        let interval: u32 = peer.keep_alive.parse().map_err(|_| {
            invalid(
                "proxy_settings",
                format!("wireguard peer keepAlive {:?} is not a decimal u32", peer.keep_alive),
            )
        })?;
        if interval != 0 {
            obj.insert("keepAlive".into(), Value::from(interval));
        }
    }
    // 显式空数组也要保留（解析器缺键时回落全路由双栈，不能把显式空 allowed_ips 变成全路由）。
    obj.insert(
        "allowedIPs".into(),
        Value::Array(peer.allowed_ips.iter().cloned().map(Value::String).collect()),
    );
    if level != 0 {
        obj.insert("level".into(), Value::from(level));
    }
    if !email.is_empty() {
        obj.insert("email".into(), Value::String(email.to_string()));
    }
    Ok(Value::Object(obj))
}

/// `inbound=true` 用于入站（服务端），`false` 用于出站（客户端）。
pub(super) fn wireguard_device_to_json(
    cfg: &wireguard::DeviceConfig,
    inbound: bool,
) -> Result<Value, TypedMessageError> {
    if inbound && cfg.is_client {
        return Err(invalid(
            "proxy_settings",
            "wireguard DeviceConfig.is_client=true is a client config, not valid for inbound",
        ));
    }
    if !inbound && !cfg.is_client {
        return Err(invalid(
            "proxy_settings",
            "wireguard DeviceConfig.is_client=false is a server config, not valid for outbound",
        ));
    }
    if cfg.num_workers != 0 {
        return Err(invalid(
            "proxy_settings",
            "wireguard DeviceConfig.num_workers cannot be represented in settings JSON",
        ));
    }
    if !inbound && !cfg.users.is_empty() {
        return Err(invalid(
            "proxy_settings",
            "wireguard DeviceConfig.users is server-only and not valid for outbound",
        ));
    }

    let mut peers = Vec::new();
    if inbound {
        for user in &cfg.users {
            let tm = user
                .account
                .as_ref()
                .ok_or_else(|| invalid("proxy_settings", "wireguard user account is missing"))?;
            let peer: wireguard::PeerConfig =
                decode_typed(tm, WIREGUARD_PEER_CONFIG, "proxy_settings")?;
            peers.push(wireguard_peer_to_json(&peer, user.level, &user.email)?);
        }
    }
    for peer in &cfg.peers {
        peers.push(wireguard_peer_to_json(peer, 0, "")?);
    }

    let mut obj = Map::new();
    obj.insert("secretKey".into(), Value::String(cfg.secret_key.clone()));
    // Go conf JSON 键是 `address`；显式空数组保留（缺键会回落 bogon 双栈默认）。
    obj.insert(
        "address".into(),
        Value::Array(cfg.endpoint.iter().cloned().map(Value::String).collect()),
    );
    obj.insert("peers".into(), Value::Array(peers));
    obj.insert("mtu".into(), Value::from(cfg.mtu));
    obj.insert(
        "reserved".into(),
        Value::Array(cfg.reserved.iter().map(|b| Value::from(*b)).collect()),
    );
    obj.insert("noKernelTun".into(), Value::Bool(cfg.no_kernel_tun));
    obj.insert(
        "remoteDNS".into(),
        Value::Array(cfg.dns.iter().cloned().map(Value::String).collect()),
    );
    Ok(Value::Object(obj))
}

// ---------- TUN (inbound only) ----------

pub(super) fn tun_config_to_json(cfg: &tun::Config) -> Result<Value, TypedMessageError> {
    let mut obj = Map::new();
    if !cfg.name.is_empty() {
        obj.insert("name".into(), Value::String(cfg.name.clone()));
    }
    if !cfg.desc.is_empty() {
        obj.insert("desc".into(), Value::String(cfg.desc.clone()));
    }
    if cfg.mtu != 0 {
        obj.insert("mtu".into(), Value::from(cfg.mtu));
    }
    if !cfg.gateway.is_empty() {
        obj.insert(
            "gateway".into(),
            Value::Array(cfg.gateway.iter().cloned().map(Value::String).collect()),
        );
    }
    if !cfg.dns.is_empty() {
        obj.insert(
            "dns".into(),
            Value::Array(cfg.dns.iter().cloned().map(Value::String).collect()),
        );
    }
    if cfg.user_level != 0 {
        obj.insert("userLevel".into(), Value::from(cfg.user_level));
    }
    if !cfg.auto_system_routing_table.is_empty() {
        obj.insert(
            "autoSystemRoutingTable".into(),
            Value::Array(
                cfg.auto_system_routing_table.iter().cloned().map(Value::String).collect(),
            ),
        );
    }
    if !cfg.auto_outbounds_interface.is_empty() {
        obj.insert(
            "autoOutboundsInterface".into(),
            Value::String(cfg.auto_outbounds_interface.clone()),
        );
    }
    if cfg.auto_system_dns_to_gateway {
        obj.insert("autoSystemDnsToGateway".into(), Value::Bool(true));
    }
    if !cfg.auto_system_wfp_block_leak.is_empty() {
        obj.insert(
            "autoSystemWfpBlockLeak".into(),
            Value::Array(
                cfg.auto_system_wfp_block_leak.iter().cloned().map(Value::String).collect(),
            ),
        );
    }
    Ok(Value::Object(obj))
}

// ---------- MASQUE ----------

pub(super) fn masque_server_to_json(
    cfg: &masque::ServerConfig,
) -> Result<Value, TypedMessageError> {
    let mut users = Vec::with_capacity(cfg.users.len());
    for user in &cfg.users {
        let account: masque::Account = decode_account(user, MASQUE_ACCOUNT, "proxy_settings")?;
        users.push(json!({
            "pass": account.password,
            "email": user.email,
            "level": user.level,
        }));
    }
    Ok(json!({
        "users": users,
        "address": cfg.address,
        "mtu": cfg.mtu,
    }))
}

pub(super) fn masque_client_to_json(
    cfg: &masque::ClientConfig,
) -> Result<Value, TypedMessageError> {
    let endpoint = cfg
        .server
        .as_ref()
        .ok_or_else(|| invalid("proxy_settings", "masque client config requires server"))?;
    if endpoint.user.is_some() {
        return Err(invalid(
            "proxy_settings",
            "masque ClientConfig.server.user is not representable in client settings JSON",
        ));
    }
    Ok(json!({
        "address": endpoint_address(endpoint, "proxy_settings")?,
        "port": endpoint_port(endpoint, "proxy_settings")?,
        "remoteDNS": cfg.remote_dns,
    }))
}
