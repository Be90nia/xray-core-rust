//! proto 规则消息 → 内部 config JSON 规则字符串（Go `rule_parser` 逆映射）。
//!
//! 内部消费方（sniffing `domainsExcluded`/`ipsExcluded`、freedom `finalRules`）
//! 仍按 Go config JSON 的字符串规则形态解析（`xray_geodata::rule_parser`），
//! 本模块把 proto `DomainRule` / `IpRule` / `PortList` 还原回同一串语法。

use xray_proto::xray::common::{
    geodata::{
        Cidr, DomainRule, IpRule, domain::Type as DomainType, domain_rule::Value as DomainValue,
        ip_rule::Value as IpValue,
    },
    net::{Network, PortList},
};

use super::{TypedMessageError, invalid};

/// proto `DomainRule` → config 规则串（`full:`/`domain:`/`regexp:`/`keyword:` 或
/// `geosite:`/`ext:file:code[@attrs]`）。
pub(crate) fn domain_rule_to_string(
    rule: &DomainRule,
    field: &'static str,
) -> Result<String, TypedMessageError> {
    match rule.value.as_ref() {
        Some(DomainValue::Custom(domain)) => {
            if !domain.attribute.is_empty() {
                return Err(invalid(
                    field,
                    "custom domain rule with attributes cannot be represented as a config rule string",
                ));
            }
            let ty = DomainType::try_from(domain.r#type).map_err(|_| {
                invalid(field, format!("unknown domain rule type {}", domain.r#type))
            })?;
            let prefix = match ty {
                DomainType::Substr => "keyword:",
                DomainType::Regex => "regexp:",
                DomainType::Domain => "domain:",
                DomainType::Full => "full:",
            };
            Ok(format!("{prefix}{}", domain.value))
        },
        Some(DomainValue::Geosite(gs)) => {
            let mut out = if gs.file == "geosite.dat" && !gs.code.is_empty() {
                format!("geosite:{}", gs.code)
            } else {
                format!("ext:{}:{}", gs.file, gs.code)
            };
            if !gs.attrs.is_empty() {
                out.push('@');
                out.push_str(&gs.attrs);
            }
            Ok(out)
        },
        None => Err(invalid(field, "empty DomainRule")),
    }
}

/// proto `IpRule` → config 规则串（CIDR、`geoip:`/`ext:file:code`，`!` 反向）。
pub(crate) fn ip_rule_to_string(
    rule: &IpRule,
    field: &'static str,
) -> Result<String, TypedMessageError> {
    match rule.value.as_ref() {
        Some(IpValue::Custom(custom)) => {
            let cidr =
                custom.cidr.as_ref().ok_or_else(|| invalid(field, "CIDR rule is missing cidr"))?;
            let text = cidr_to_string(cidr, field)?;
            Ok(if custom.reverse_match { format!("!{text}") } else { text })
        },
        Some(IpValue::Geoip(geoip)) => {
            let base = if geoip.file == "geoip.dat" && !geoip.code.is_empty() {
                format!("geoip:{}", geoip.code)
            } else {
                format!("ext:{}:{}", geoip.file, geoip.code)
            };
            Ok(if geoip.reverse_match { format!("!{base}") } else { base })
        },
        None => Err(invalid(field, "empty IpRule")),
    }
}

fn cidr_to_string(cidr: &Cidr, field: &'static str) -> Result<String, TypedMessageError> {
    let ip = match cidr.ip.len() {
        4 => {
            let mut octets = [0u8; 4];
            octets.copy_from_slice(&cidr.ip);
            std::net::IpAddr::from(octets)
        },
        16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&cidr.ip);
            std::net::IpAddr::from(octets)
        },
        n => {
            return Err(invalid(field, format!("invalid CIDR IP length {n} (expected 4 or 16)")));
        },
    };
    let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
    if cidr.prefix > max_prefix {
        return Err(invalid(
            field,
            format!("CIDR prefix {} exceeds max {max_prefix}", cidr.prefix),
        ));
    }
    Ok(format!("{ip}/{}", cidr.prefix))
}

/// proto `PortList` → config 端口列表串（`"443,80-90"`）。
pub(crate) fn port_list_to_string(
    pl: &PortList,
    field: &'static str,
) -> Result<String, TypedMessageError> {
    let mut parts = Vec::with_capacity(pl.range.len());
    for range in &pl.range {
        if range.from > u32::from(u16::MAX) || range.to > u32::from(u16::MAX) {
            return Err(invalid(
                field,
                format!("port out of u16 range: {}-{}", range.from, range.to),
            ));
        }
        if range.from > range.to {
            return Err(invalid(
                field,
                format!("port range reversed: {}-{}", range.from, range.to),
            ));
        }
        if range.from == range.to {
            parts.push(range.from.to_string());
        } else {
            parts.push(format!("{}-{}", range.from, range.to));
        }
    }
    Ok(parts.join(","))
}

/// proto `Network` 枚举值 → config 字符串（tcp/udp/unix）。
pub(crate) fn network_name(
    value: i32,
    field: &'static str,
) -> Result<&'static str, TypedMessageError> {
    match Network::try_from(value) {
        Ok(Network::Tcp) => Ok("tcp"),
        Ok(Network::Udp) => Ok("udp"),
        Ok(Network::Unix) => Ok("unix"),
        Ok(Network::Unknown) => {
            Err(invalid(field, "network enum value Unknown is not a valid network"))
        },
        Err(_) => Err(invalid(field, format!("unknown network enum value {value}"))),
    }
}
