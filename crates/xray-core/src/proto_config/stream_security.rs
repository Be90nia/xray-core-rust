//! `StreamConfig` 安全层 / sockopt / quicParams proto → 内部 config JSON。
//!
//! 与 [`super::stream`] 同属 `StreamConfig` 转换，按体量拆分（安全层配置 +
//! SocketConfig + QuicParams）。

use base64::Engine as _;
use serde_json::{Map, Value, json};
use xray_proto::xray::transport::internet::{
    AddressPortStrategy, DomainStrategy, QuicParams, SocketConfig, StreamConfig,
    socket_config::TProxyMode,
};

use super::{TypedMessageError, decode_typed, invalid, unsupported_type};

/// `security_type` / `security_settings` → (`"tls"`/`"reality"`, settings JSON)。
pub(super) fn security_to_json(
    cfg: &StreamConfig,
) -> Result<Option<(&'static str, Option<Value>)>, TypedMessageError> {
    if cfg.security_type.is_empty() && cfg.security_settings.is_empty() {
        return Ok(None);
    }
    let type_url = if cfg.security_type.is_empty() {
        cfg.security_settings[0].r#type.clone()
    } else {
        cfg.security_type.clone()
    };
    let security = match type_url.as_str() {
        "xray.transport.internet.tls.Config" => "tls",
        "xray.transport.internet.reality.Config" => "reality",
        other => return Err(unsupported_type("stream_settings.security_type", other)),
    };
    let tm = cfg.security_settings.iter().find(|t| t.r#type == type_url);
    let settings = match (security, tm) {
        ("tls", Some(tm)) => Some(tls_config_to_json(&decode_typed::<
            xray_proto::xray::transport::internet::tls::Config,
        >(
            tm,
            "xray.transport.internet.tls.Config",
            "security_settings",
        )?)?),
        ("reality", Some(tm)) => Some(reality_config_to_json(&decode_typed::<
            xray_proto::xray::transport::internet::reality::Config,
        >(
            tm,
            "xray.transport.internet.reality.Config",
            "security_settings",
        )?)?),
        // Go `GetEffectiveSecuritySettings` 在无匹配条目时回落默认配置。
        ("tls", None) => Some(json!({})),
        ("reality", None) => Some(json!({})),
        _ => None,
    };
    Ok(Some((security, settings)))
}

pub(super) fn tls_config_to_json(
    cfg: &xray_proto::xray::transport::internet::tls::Config,
) -> Result<Value, TypedMessageError> {
    use xray_proto::xray::transport::internet::tls::certificate::Usage;
    let mut obj = Map::new();
    if !cfg.certificate.is_empty() {
        let mut certs = Vec::with_capacity(cfg.certificate.len());
        for cert in &cfg.certificate {
            let mut entry = Map::new();
            if !cert.certificate_path.is_empty() {
                entry
                    .insert("certificateFile".into(), Value::String(cert.certificate_path.clone()));
            } else if !cert.certificate.is_empty() {
                let pem = std::str::from_utf8(&cert.certificate).map_err(|_| {
                    invalid("tls_settings", "certificate bytes are not valid UTF-8 PEM text")
                })?;
                entry.insert("certificate".into(), Value::String(pem.to_string()));
            }
            if !cert.key_path.is_empty() {
                entry.insert("keyFile".into(), Value::String(cert.key_path.clone()));
            } else if !cert.key.is_empty() {
                let pem = std::str::from_utf8(&cert.key).map_err(|_| {
                    invalid("tls_settings", "key bytes are not valid UTF-8 PEM text")
                })?;
                entry.insert("key".into(), Value::String(pem.to_string()));
            }
            let usage = Usage::try_from(cert.usage).map_err(|_| {
                invalid("tls_settings", format!("unknown certificate usage {}", cert.usage))
            })?;
            entry.insert(
                "usage".into(),
                Value::String(
                    match usage {
                        Usage::Encipherment => "encipherment",
                        Usage::AuthorityVerify => "verify",
                        Usage::AuthorityIssue => "issue",
                    }
                    .to_string(),
                ),
            );
            if cert.ocsp_stapling != 0 {
                entry.insert("ocspStapling".into(), Value::from(cert.ocsp_stapling));
            }
            if cert.one_time_loading {
                entry.insert("oneTimeLoading".into(), Value::Bool(true));
            }
            if cert.build_chain {
                entry.insert("buildChain".into(), Value::Bool(true));
            }
            certs.push(Value::Object(entry));
        }
        obj.insert("certificates".into(), Value::Array(certs));
    }
    if !cfg.server_name.is_empty() {
        obj.insert("serverName".into(), Value::String(cfg.server_name.clone()));
    }
    if !cfg.next_protocol.is_empty() {
        obj.insert(
            "alpn".into(),
            Value::Array(cfg.next_protocol.iter().cloned().map(Value::String).collect()),
        );
    }
    if cfg.enable_session_resumption {
        obj.insert("enableSessionResumption".into(), Value::Bool(true));
    }
    if cfg.disable_system_root {
        obj.insert("disableSystemRoot".into(), Value::Bool(true));
    }
    if !cfg.min_version.is_empty() {
        obj.insert("minVersion".into(), Value::String(cfg.min_version.clone()));
    }
    if !cfg.max_version.is_empty() {
        obj.insert("maxVersion".into(), Value::String(cfg.max_version.clone()));
    }
    if !cfg.cipher_suites.is_empty() {
        obj.insert("cipherSuites".into(), Value::String(cfg.cipher_suites.clone()));
    }
    if !cfg.fingerprint.is_empty() {
        obj.insert("fingerprint".into(), Value::String(cfg.fingerprint.clone()));
    }
    if cfg.reject_unknown_sni {
        obj.insert("rejectUnknownSni".into(), Value::Bool(true));
    }
    if !cfg.master_key_log.is_empty() {
        obj.insert("masterKeyLog".into(), Value::String(cfg.master_key_log.clone()));
    }
    if !cfg.curve_preferences.is_empty() {
        obj.insert(
            "curvePreferences".into(),
            Value::Array(cfg.curve_preferences.iter().cloned().map(Value::String).collect()),
        );
    }
    if !cfg.verify_peer_cert_by_name.is_empty() {
        obj.insert(
            "verifyPeerCertByName".into(),
            Value::String(cfg.verify_peer_cert_by_name.join(",")),
        );
    }
    if !cfg.ech_server_keys.is_empty() {
        obj.insert(
            "echServerKeys".into(),
            Value::String(base64::engine::general_purpose::STANDARD.encode(&cfg.ech_server_keys)),
        );
    }
    if !cfg.ech_config_list.is_empty() {
        obj.insert("echConfigList".into(), Value::String(cfg.ech_config_list.clone()));
    }
    if let Some(ech_sockopt) = &cfg.ech_socket_settings {
        obj.insert("echSockopt".into(), socket_config_to_json(ech_sockopt)?);
    }
    if !cfg.pinned_peer_cert_sha256.is_empty() {
        let pins: Vec<String> = cfg.pinned_peer_cert_sha256.iter().map(hex::encode).collect();
        obj.insert("pinnedPeerCertSha256".into(), Value::String(pins.join(",")));
    }
    if cfg.use_system_ca {
        obj.insert("useSystemCA".into(), Value::Bool(true));
    }
    Ok(Value::Object(obj))
}

fn reality_config_to_json(
    cfg: &xray_proto::xray::transport::internet::reality::Config,
) -> Result<Value, TypedMessageError> {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut obj = Map::new();
    if cfg.show {
        obj.insert("show".into(), Value::Bool(true));
    }
    if !cfg.dest.is_empty() {
        obj.insert("dest".into(), Value::String(cfg.dest.clone()));
    }
    if !cfg.r#type.is_empty() {
        obj.insert("type".into(), Value::String(cfg.r#type.clone()));
    }
    if cfg.xver != 0 {
        obj.insert("xver".into(), Value::from(cfg.xver));
    }
    if !cfg.server_names.is_empty() {
        obj.insert(
            "serverNames".into(),
            Value::Array(cfg.server_names.iter().cloned().map(Value::String).collect()),
        );
    }
    if !cfg.private_key.is_empty() {
        obj.insert("privateKey".into(), Value::String(b64.encode(&cfg.private_key)));
    }
    if !cfg.min_client_ver.is_empty() {
        obj.insert(
            "minClientVer".into(),
            Value::String(version_bytes_to_string(&cfg.min_client_ver)),
        );
    }
    if !cfg.max_client_ver.is_empty() {
        obj.insert(
            "maxClientVer".into(),
            Value::String(version_bytes_to_string(&cfg.max_client_ver)),
        );
    }
    if cfg.max_time_diff != 0 {
        obj.insert("maxTimeDiff".into(), Value::from(cfg.max_time_diff));
    }
    if !cfg.short_ids.is_empty() {
        obj.insert(
            "shortIds".into(),
            Value::Array(cfg.short_ids.iter().map(|id| Value::String(hex::encode(id))).collect()),
        );
    }
    if !cfg.mldsa65_seed.is_empty() {
        obj.insert("mldsa65Seed".into(), Value::String(b64.encode(&cfg.mldsa65_seed)));
    }
    if let Some(lf) = &cfg.limit_fallback_upload {
        obj.insert(
            "limitFallbackUpload".into(),
            json!({
                "afterBytes": lf.after_bytes,
                "bytesPerSec": lf.bytes_per_sec,
                "burstBytesPerSec": lf.burst_bytes_per_sec,
            }),
        );
    }
    if let Some(lf) = &cfg.limit_fallback_download {
        obj.insert(
            "limitFallbackDownload".into(),
            json!({
                "afterBytes": lf.after_bytes,
                "bytesPerSec": lf.bytes_per_sec,
                "burstBytesPerSec": lf.burst_bytes_per_sec,
            }),
        );
    }
    if !cfg.fingerprint.is_empty() {
        obj.insert("fingerprint".into(), Value::String(cfg.fingerprint.clone()));
    }
    if !cfg.server_name.is_empty() {
        obj.insert("serverName".into(), Value::String(cfg.server_name.clone()));
    }
    if !cfg.public_key.is_empty() {
        obj.insert("publicKey".into(), Value::String(b64.encode(&cfg.public_key)));
    }
    if !cfg.short_id.is_empty() {
        obj.insert("shortId".into(), Value::String(hex::encode(&cfg.short_id)));
    }
    if !cfg.mldsa65_verify.is_empty() {
        obj.insert("mldsa65Verify".into(), Value::String(b64.encode(&cfg.mldsa65_verify)));
    }
    if !cfg.spider_x.is_empty() {
        obj.insert("spiderX".into(), Value::String(cfg.spider_x.clone()));
    }
    if !cfg.spider_y.is_empty() {
        obj.insert(
            "spiderY".into(),
            Value::Array(cfg.spider_y.iter().map(|v| Value::from(*v)).collect()),
        );
    }
    if !cfg.master_key_log.is_empty() {
        obj.insert("masterKeyLog".into(), Value::String(cfg.master_key_log.clone()));
    }
    if cfg.max_useless_records != 0 {
        obj.insert("maxUselessRecords".into(), Value::from(cfg.max_useless_records));
    }
    Ok(Value::Object(obj))
}

fn version_bytes_to_string(bytes: &[u8]) -> String {
    bytes.iter().map(u8::to_string).collect::<Vec<_>>().join(".")
}

pub(super) fn socket_config_to_json(cfg: &SocketConfig) -> Result<Value, TypedMessageError> {
    let mut obj = Map::new();
    if cfg.mark != 0 {
        obj.insert("mark".into(), Value::from(cfg.mark));
    }
    if cfg.tfo != 0 {
        obj.insert("tcpFastOpen".into(), Value::from(cfg.tfo));
    }
    let tproxy = TProxyMode::try_from(cfg.tproxy)
        .map_err(|_| invalid("sockopt", format!("unknown tproxy mode {}", cfg.tproxy)))?;
    let tproxy_name = match tproxy {
        TProxyMode::Off => None,
        TProxyMode::TProxy => Some("tproxy"),
        TProxyMode::Redirect => Some("redirect"),
    };
    if let Some(name) = tproxy_name {
        obj.insert("tproxy".into(), Value::String(name.into()));
    }
    if cfg.receive_original_dest_address {
        obj.insert("receiveOriginalDestAddress".into(), Value::Bool(true));
    }
    if cfg.accept_proxy_protocol {
        obj.insert("acceptProxyProtocol".into(), Value::Bool(true));
    }
    if cfg.domain_strategy != 0 {
        let strategy = DomainStrategy::try_from(cfg.domain_strategy).map_err(|_| {
            invalid("sockopt", format!("unknown domainStrategy {}", cfg.domain_strategy))
        })?;
        obj.insert(
            "domainStrategy".into(),
            Value::String(domain_strategy_label(strategy).to_string()),
        );
    }
    if !cfg.dialer_proxy.is_empty() {
        obj.insert("dialerProxy".into(), Value::String(cfg.dialer_proxy.clone()));
    }
    if cfg.tcp_keep_alive_interval != 0 {
        obj.insert("tcpKeepAliveInterval".into(), Value::from(cfg.tcp_keep_alive_interval));
    }
    if cfg.tcp_keep_alive_idle != 0 {
        obj.insert("tcpKeepAliveIdle".into(), Value::from(cfg.tcp_keep_alive_idle));
    }
    if !cfg.tcp_congestion.is_empty() {
        obj.insert("tcpCongestion".into(), Value::String(cfg.tcp_congestion.clone()));
    }
    if !cfg.interface.is_empty() {
        obj.insert("interface".into(), Value::String(cfg.interface.clone()));
    }
    if cfg.v6only {
        obj.insert("v6only".into(), Value::Bool(true));
    }
    if cfg.tcp_window_clamp != 0 {
        obj.insert("tcpWindowClamp".into(), Value::from(cfg.tcp_window_clamp));
    }
    if cfg.tcp_user_timeout != 0 {
        obj.insert("tcpUserTimeout".into(), Value::from(cfg.tcp_user_timeout));
    }
    if cfg.tcp_max_seg != 0 {
        obj.insert("tcpMaxSeg".into(), Value::from(cfg.tcp_max_seg));
    }
    if cfg.penetrate {
        obj.insert("penetrate".into(), Value::Bool(true));
    }
    if cfg.tcp_mptcp {
        obj.insert("tcpMptcp".into(), Value::Bool(true));
    }
    if !cfg.custom_sockopt.is_empty() {
        obj.insert(
            "customSockopt".into(),
            Value::Array(
                cfg.custom_sockopt
                    .iter()
                    .map(|c| {
                        json!({
                            "system": c.system,
                            "network": c.network,
                            "level": c.level,
                            "opt": c.opt,
                            "value": c.value,
                            "type": c.r#type,
                        })
                    })
                    .collect(),
            ),
        );
    }
    if cfg.address_port_strategy != 0 {
        let strategy = AddressPortStrategy::try_from(cfg.address_port_strategy).map_err(|_| {
            invalid("sockopt", format!("unknown addressPortStrategy {}", cfg.address_port_strategy))
        })?;
        obj.insert(
            "addressPortStrategy".into(),
            Value::String(address_port_strategy_label(strategy).to_string()),
        );
    }
    if let Some(he) = &cfg.happy_eyeballs {
        obj.insert(
            "happyEyeballs".into(),
            json!({
                "prioritizeIPv6": he.prioritize_ipv6,
                "interleave": he.interleave,
                "tryDelayMs": he.try_delay_ms,
                "maxConcurrentTry": he.max_concurrent_try,
            }),
        );
    }
    if !cfg.trusted_x_forwarded_for.is_empty() {
        obj.insert(
            "trustedXForwardedFor".into(),
            Value::Array(cfg.trusted_x_forwarded_for.iter().cloned().map(Value::String).collect()),
        );
    }
    Ok(Value::Object(obj))
}

fn domain_strategy_label(strategy: DomainStrategy) -> &'static str {
    match strategy {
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
    }
}

fn address_port_strategy_label(strategy: AddressPortStrategy) -> &'static str {
    match strategy {
        AddressPortStrategy::None => "None",
        AddressPortStrategy::SrvPortOnly => "SrvPortOnly",
        AddressPortStrategy::SrvAddressOnly => "SrvAddressOnly",
        AddressPortStrategy::SrvPortAndAddress => "SrvPortAndAddress",
        AddressPortStrategy::TxtPortOnly => "TxtPortOnly",
        AddressPortStrategy::TxtAddressOnly => "TxtAddressOnly",
        AddressPortStrategy::TxtPortAndAddress => "TxtPortAndAddress",
    }
}

pub(super) fn quic_params_to_json(cfg: &QuicParams) -> Result<Value, TypedMessageError> {
    let mut obj = Map::new();
    if !cfg.congestion.is_empty() {
        obj.insert("congestion".into(), Value::String(cfg.congestion.clone()));
    }
    if !cfg.bbr_profile.is_empty() {
        obj.insert("bbrProfile".into(), Value::String(cfg.bbr_profile.clone()));
    }
    // proto 字段是 bytes/s；内部 quicParams JSON 带宽串再按 Go Bandwidth.Bps() /8 解析。
    if cfg.brutal_up != 0 {
        let bits = cfg.brutal_up.checked_mul(8).ok_or_else(|| {
            invalid("stream_settings", "quicParams.brutalUp overflows bandwidth encoding")
        })?;
        obj.insert("brutalUp".into(), Value::String(bits.to_string()));
    }
    if cfg.brutal_down != 0 {
        let bits = cfg.brutal_down.checked_mul(8).ok_or_else(|| {
            invalid("stream_settings", "quicParams.brutalDown overflows bandwidth encoding")
        })?;
        obj.insert("brutalDown".into(), Value::String(bits.to_string()));
    }
    if cfg.brutal_disable_loss_compensation {
        obj.insert("brutalDisableLossCompensation".into(), Value::Bool(true));
    }
    if cfg.init_stream_receive_window != 0 {
        obj.insert("initStreamReceiveWindow".into(), Value::from(cfg.init_stream_receive_window));
    }
    if cfg.max_stream_receive_window != 0 {
        obj.insert("maxStreamReceiveWindow".into(), Value::from(cfg.max_stream_receive_window));
    }
    if cfg.init_conn_receive_window != 0 {
        obj.insert("initConnectionReceiveWindow".into(), Value::from(cfg.init_conn_receive_window));
    }
    if cfg.max_conn_receive_window != 0 {
        obj.insert("maxConnectionReceiveWindow".into(), Value::from(cfg.max_conn_receive_window));
    }
    if cfg.max_idle_timeout != 0 {
        obj.insert("maxIdleTimeout".into(), Value::from(cfg.max_idle_timeout));
    }
    if cfg.keep_alive_period != 0 {
        obj.insert("keepAlivePeriod".into(), Value::from(cfg.keep_alive_period));
    }
    if cfg.disable_path_mtu_discovery {
        obj.insert("disablePathMTUDiscovery".into(), Value::Bool(true));
    }
    if cfg.disable_chrome_parrot {
        obj.insert("disableChromeParrot".into(), Value::Bool(true));
    }
    if cfg.disable_gso {
        obj.insert("disableGSO".into(), Value::Bool(true));
    }
    if cfg.max_incoming_streams != 0 {
        obj.insert("maxIncomingStreams".into(), Value::from(cfg.max_incoming_streams));
    }
    if cfg.disable_stateless_reset {
        obj.insert("disableStatelessReset".into(), Value::Bool(true));
    }
    Ok(Value::Object(obj))
}
