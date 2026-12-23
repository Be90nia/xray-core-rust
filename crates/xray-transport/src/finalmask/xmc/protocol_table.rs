//! # Minecraft 协议版本表（对应 Go `xmc/protocol_table.go`）
//!
//! 把 XMC 用到/匹配到的每个包 id 按版本集中成表：Login 状态与 Configuration
//! 状态的注册序随版本可能移动（26.3 在 clientbound configuration 的 0x0a 插入
//! PostEffectsPacket），新版本 = 新增一行而不是散落改常量。26.2（776）起 Login
//! Finished 追加 16 字节 connection session id。

/// 握手/状态包 id（1.7 起未变）。
pub const HANDSHAKE_SERVERBOUND_INTENTION: i32 = 0x00;
pub const STATUS_SERVERBOUND_REQUEST: i32 = 0x00;
pub const STATUS_SERVERBOUND_PING: i32 = 0x01;
pub const STATUS_CLIENTBOUND_RESPONSE: i32 = 0x00;
pub const STATUS_CLIENTBOUND_PONG: i32 = 0x01;

/// 某版本 Login 状态的包 id。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoginPacketIds {
    // Serverbound
    pub serverbound_login_start: i32,
    pub serverbound_key: i32,
    pub serverbound_custom_query_answer: i32,
    pub serverbound_login_acknowledged: i32,
    pub serverbound_cookie_response: i32,
    // Clientbound
    pub clientbound_login_disconnect: i32,
    pub clientbound_hello: i32,
    pub clientbound_login_finished: i32,
    pub clientbound_login_compression: i32,
    pub clientbound_custom_query: i32,
    pub clientbound_cookie_request: i32,
}

/// 某版本 Configuration 状态 XMC 用到的包 id。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigurationPacketIds {
    // Serverbound
    pub serverbound_client_information: i32,
    pub serverbound_cookie_response: i32,
    pub serverbound_custom_payload: i32,
    pub serverbound_keep_alive: i32,
    pub serverbound_pong: i32,
    // Clientbound
    pub clientbound_cookie_request: i32,
    pub clientbound_custom_payload: i32,
    pub clientbound_disconnect: i32,
    pub clientbound_keep_alive: i32,
    pub clientbound_ping: i32,
}

/// 一个 Minecraft 版本的 XMC 相关协议描述（对应 Go `protocolVersion`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolVersion {
    /// 握手广播并在 status response 上报的网络协议号。
    pub number: i32,
    /// 版本名，例如 `26.3`。
    pub name: &'static str,
    pub login: LoginPacketIds,
    pub configuration: ConfigurationPacketIds,
    /// 26.2（776）起 Login Finished 在 game profile 后追加 connection session id。
    pub login_finished_session_id: bool,
}

pub const LOGIN_PACKET_IDS_121: LoginPacketIds = LoginPacketIds {
    serverbound_login_start: 0x00,
    serverbound_key: 0x01,
    serverbound_custom_query_answer: 0x02,
    serverbound_login_acknowledged: 0x03,
    serverbound_cookie_response: 0x04,
    clientbound_login_disconnect: 0x00,
    clientbound_hello: 0x01,
    clientbound_login_finished: 0x02,
    clientbound_login_compression: 0x03,
    clientbound_custom_query: 0x04,
    clientbound_cookie_request: 0x05,
};

pub const CONFIGURATION_PACKET_IDS_121: ConfigurationPacketIds = ConfigurationPacketIds {
    serverbound_client_information: 0x00,
    serverbound_cookie_response: 0x01,
    serverbound_custom_payload: 0x02,
    serverbound_keep_alive: 0x04,
    serverbound_pong: 0x05,
    clientbound_cookie_request: 0x00,
    clientbound_custom_payload: 0x01,
    clientbound_disconnect: 0x02,
    clientbound_keep_alive: 0x04,
    clientbound_ping: 0x05,
};

/// 按协议号升序（767 1.21.1 至 777 26.3）。共享协议号的版本共用一行。
pub static PROTOCOL_VERSIONS: [ProtocolVersion; 11] = [
    ProtocolVersion {
        number: 767,
        name: "1.21.1",
        login: LOGIN_PACKET_IDS_121,
        configuration: CONFIGURATION_PACKET_IDS_121,
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 768,
        name: "1.21.3",
        login: LOGIN_PACKET_IDS_121,
        configuration: CONFIGURATION_PACKET_IDS_121,
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 769,
        name: "1.21.4",
        login: LOGIN_PACKET_IDS_121,
        configuration: CONFIGURATION_PACKET_IDS_121,
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 770,
        name: "1.21.5",
        login: LOGIN_PACKET_IDS_121,
        configuration: CONFIGURATION_PACKET_IDS_121,
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 771,
        name: "1.21.6",
        login: LOGIN_PACKET_IDS_121,
        configuration: CONFIGURATION_PACKET_IDS_121,
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 772,
        name: "1.21.8",
        login: LOGIN_PACKET_IDS_121,
        configuration: CONFIGURATION_PACKET_IDS_121,
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 773,
        name: "1.21.9",
        login: LOGIN_PACKET_IDS_121,
        configuration: CONFIGURATION_PACKET_IDS_121,
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 774,
        name: "1.21.11",
        login: LOGIN_PACKET_IDS_121,
        configuration: CONFIGURATION_PACKET_IDS_121,
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 775,
        name: "26.1",
        login: LOGIN_PACKET_IDS_121,
        configuration: CONFIGURATION_PACKET_IDS_121,
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 776,
        name: "26.2",
        login: LOGIN_PACKET_IDS_121,
        configuration: CONFIGURATION_PACKET_IDS_121,
        login_finished_session_id: true,
    },
    ProtocolVersion {
        number: 777,
        name: "26.3",
        login: LOGIN_PACKET_IDS_121,
        configuration: CONFIGURATION_PACKET_IDS_121,
        login_finished_session_id: true,
    },
];

/// 最新一行：客户端未配置版本时的缺省/探测失败回退，也是服务端 status 上报值。
#[must_use]
pub fn latest_protocol_version() -> &'static ProtocolVersion {
    &PROTOCOL_VERSIONS[PROTOCOL_VERSIONS.len() - 1]
}

/// 按协议号查行；未知号是错误而非猜测。
#[must_use]
pub fn protocol_version_by_number(number: i32) -> Option<&'static ProtocolVersion> {
    PROTOCOL_VERSIONS.iter().find(|version| version.number == number)
}

/// 校验配置的网络协议号：0 合法（选择最新/探测），其余必须命中表内一行。
pub fn validate_protocol_version(number: u32) -> Result<(), String> {
    if number == 0 {
        return Ok(());
    }
    if i32::try_from(number).ok().and_then(protocol_version_by_number).is_none() {
        return Err(format!(
            "unsupported protocol version {number} (supported: {})",
            protocol_version_range()
        ));
    }
    Ok(())
}

/// 支持范围描述（用于错误消息）。
#[must_use]
pub fn protocol_version_range() -> String {
    let first = &PROTOCOL_VERSIONS[0];
    let last = &PROTOCOL_VERSIONS[PROTOCOL_VERSIONS.len() - 1];
    format!("{} ({}) to {} ({})", first.number, first.name, last.number, last.name)
}

/// 识别 vanilla 发送的版本不匹配 Login Disconnect 原因（用于清理探测缓存）。
#[must_use]
pub fn is_protocol_version_reject(reason: &str) -> bool {
    reason.contains("multiplayer.disconnect.incompatible")
        || reason.contains("multiplayer.disconnect.outdated_client")
}

/// vanilla 对不支持版本发送的 Login Disconnect 原因；1.20.5（754）为界：
/// 旧客户端提示升级，新客户端提示服务端不兼容。版本参数是服务端呈现的行名。
#[must_use]
pub fn login_reject_reason(server: &ProtocolVersion, number: i32) -> String {
    let key = if number < 754 {
        "multiplayer.disconnect.outdated_client"
    } else {
        "multiplayer.disconnect.incompatible"
    };
    format!(r#"{{"translate":{key:?},"with":[{:?}]}}"#, server.name)
}

#[cfg(test)]
mod tests {
    use super::*;

    // 固定每个 id 与来源注册序，改行必须是有意编辑。
    #[test]
    fn protocol_table_pins_registration_order() {
        let want_login = LoginPacketIds {
            serverbound_login_start: 0x00,
            serverbound_key: 0x01,
            serverbound_custom_query_answer: 0x02,
            serverbound_login_acknowledged: 0x03,
            serverbound_cookie_response: 0x04,
            clientbound_login_disconnect: 0x00,
            clientbound_hello: 0x01,
            clientbound_login_finished: 0x02,
            clientbound_login_compression: 0x03,
            clientbound_custom_query: 0x04,
            clientbound_cookie_request: 0x05,
        };
        let want_configuration = ConfigurationPacketIds {
            serverbound_client_information: 0x00,
            serverbound_cookie_response: 0x01,
            serverbound_custom_payload: 0x02,
            serverbound_keep_alive: 0x04,
            serverbound_pong: 0x05,
            clientbound_cookie_request: 0x00,
            clientbound_custom_payload: 0x01,
            clientbound_disconnect: 0x02,
            clientbound_keep_alive: 0x04,
            clientbound_ping: 0x05,
        };
        for version in PROTOCOL_VERSIONS {
            assert_eq!(version.login, want_login, "{} ({})", version.name, version.number);
            assert_eq!(
                version.configuration, want_configuration,
                "{} ({})",
                version.name, version.number
            );
        }
    }

    #[test]
    fn protocol_table_coverage_is_contiguous_and_latest_is_263() {
        for (i, version) in PROTOCOL_VERSIONS.iter().enumerate() {
            assert_eq!(version.number, 767 + i as i32, "row {i}");
            assert!(!version.name.is_empty(), "row {i} name");
            assert_eq!(
                version.login_finished_session_id,
                version.number >= 776,
                "{} ({})",
                version.name,
                version.number
            );
        }
        let latest = latest_protocol_version();
        assert_eq!(latest.number, 777);
        assert_eq!(latest.name, "26.3");
        assert!(latest.login_finished_session_id);
        assert!(protocol_version_by_number(776).is_some());
        assert!(protocol_version_by_number(775).is_some());
    }

    #[test]
    fn protocol_version_by_number_rejects_unknown() {
        for number in [0, 1, 766, 778, 9999] {
            assert!(protocol_version_by_number(number).is_none(), "protocol {number}");
        }
    }

    #[test]
    fn protocol_version_range_contains_endpoints() {
        let got = protocol_version_range();
        for want in ["767 (1.21.1)", "777 (26.3)"] {
            assert!(got.contains(want), "range {got:?} missing {want:?}");
        }
    }

    #[test]
    fn validate_protocol_version_accepts_zero_and_table_rows() {
        assert!(validate_protocol_version(0).is_ok());
        for v in PROTOCOL_VERSIONS {
            assert!(validate_protocol_version(v.number as u32).is_ok());
        }
        let err = validate_protocol_version(778).unwrap_err();
        assert!(err.contains("unsupported protocol version 778"), "{err}");
        assert!(validate_protocol_version(u32::MAX).is_err());
    }

    #[test]
    fn login_reject_reason_splits_at_1_20_5() {
        let server = latest_protocol_version();
        assert!(
            login_reject_reason(server, 700).contains("multiplayer.disconnect.outdated_client")
        );
        for number in [754, 775, 778] {
            let got = login_reject_reason(server, number);
            assert!(got.contains("multiplayer.disconnect.incompatible"), "{got}");
            assert!(got.contains(r#""with":["26.3"]"#), "{got}");
        }
        // 服务端呈现旧行时，原因里的版本名跟着该行（Go 7593）。
        let old = &PROTOCOL_VERSIONS[0];
        let got = login_reject_reason(old, 777);
        assert!(got.contains(r#""with":["1.21.1"]"#), "{got}");
    }

    #[test]
    fn is_protocol_version_reject_recognises_version_errors_only() {
        for reason in [
            r#"{"translate":"multiplayer.disconnect.incompatible","with":["26.3"]}"#,
            r#"{"translate":"multiplayer.disconnect.outdated_client","with":["26.3"]}"#,
        ] {
            assert!(is_protocol_version_reject(reason), "{reason}");
        }
        assert!(!is_protocol_version_reject(
            r#"{"translate":"multiplayer.disconnect.not_whitelisted"}"#
        ));
    }
}
