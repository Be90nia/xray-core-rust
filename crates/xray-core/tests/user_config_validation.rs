//! 公开 API / 配置串端到端探针（GH #596 / GH #581）。
//!
//! - VLESS 动态 AddUser：配置 JSON 省略 flow → 继承 inbound `settings.flow`； 非法 inbound / 用户
//!   flow 在编码边界拒绝（Go `infra/conf/vless.go`）。
//! - Trojan 入站：非法 users/clients 容器或字段在真实启动链路拒启， 合法配置（含 level 边界
//!   255）仍正常启动（Go `infra/conf/trojan.go`）。

use prost::Message as _;
use serde_json::json;
use xray_conf::Config;
use xray_core::{
    account::{TYPE_VLESS, account_typed_message_from_config_json, normalize_user_account},
    start_full,
};

#[test]
fn vless_dynamic_add_user_inherits_inbound_flow() {
    let settings = json!({"flow": "xtls-rprx-vision"});
    let id = "27848739-7e62-4138-9fd3-098a63964b6b";
    let entry = json!({"id": id, "email": "dyn@example.com"});

    let tm = account_typed_message_from_config_json("vless", &settings, &entry).expect("encode");
    let acc =
        xray_proto::xray::proxy::vless::Account::decode(tm.value.as_slice()).expect("proto decode");
    assert_eq!(acc.flow, "xtls-rprx-vision", "AddUser 省略 flow 必须继承 inbound flow");

    let mut user = xray_proto::xray::common::protocol::User {
        level: 0,
        email: "dyn@example.com".to_string(),
        account: Some(tm),
    };
    normalize_user_account(&mut user).expect("normalize account");
    let acc = user.account.expect("account");
    assert_eq!(acc.r#type, TYPE_VLESS);
    let internal: serde_json::Value = serde_json::from_slice(&acc.value).expect("internal json");
    assert_eq!(internal["flow"], "xtls-rprx-vision");

    // 非法 flow 在编码边界拒绝，错误文案对齐 Go。
    let err = account_typed_message_from_config_json("vless", &json!({"flow": "bogus"}), &entry)
        .expect_err("invalid inbound flow must reject");
    assert!(err.to_string().contains("settings.flow"), "got: {err}");
    let err = account_typed_message_from_config_json(
        "vless",
        &json!({}),
        &json!({"id": id, "flow": "bogus"}),
    )
    .expect_err("invalid user flow must reject");
    assert!(err.to_string().contains("VLESS users: \"flow\""), "got: {err}");
}

fn trojan_inbound_config(settings: serde_json::Value) -> String {
    json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "trojan-in",
            "listen": "127.0.0.1",
            "port": 0,
            "protocol": "trojan",
            "settings": settings
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}]
    })
    .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_malformed_settings_rejected_at_startup_and_valid_starts() {
    for bad in [
        json!({"clients": "bad"}),
        json!({"clients": {}}),
        json!({"clients": [null]}),
        json!({"clients": [{"password": 123}]}),
        json!({"clients": [{"password": "p", "email": 1}]}),
        json!({"clients": [{"password": "p", "level": -1}]}),
        json!({"clients": [{"password": "p", "level": 1.5}]}),
        json!({"clients": [{"password": "p", "level": "3"}]}),
        json!({"clients": [{"password": "p", "level": 256}]}),
    ] {
        let cfg =
            Config::from_json_str(&trojan_inbound_config(bad.clone())).expect("config json parses");
        let built = cfg.build().expect("config builds");
        let err = match start_full(&built).await {
            Err(e) => e,
            Ok(_) => panic!("malformed trojan settings must fail startup: {bad}"),
        };
        assert!(
            err.to_string().contains("trojan inbound settings"),
            "error should identify trojan settings, got: {err}"
        );
    }

    // 合法配置（level 边界 255）仍正常启动。
    let valid = trojan_inbound_config(
        json!({"clients": [{"password": "p", "email": "a@x", "level": 255}]}),
    );
    let cfg = Config::from_json_str(&valid).expect("config json parses");
    let built = cfg.build().expect("config builds");
    let _started = start_full(&built).await.expect("valid trojan inbound must start");
}

/// GH #580：非法 fallback path/xver 在真实启动链路拒启并点名；合法配置正常启动。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_fallback_path_and_xver_rejected_at_startup_and_valid_starts() {
    for (bad, needle) in [
        (
            json!({"clients": [{"password": "p"}], "fallbacks": [{"dest": "127.0.0.1:80", "path": "ws"}]}),
            r#""path" must be empty or start with "/""#,
        ),
        (
            json!({"clients": [{"password": "p"}], "fallbacks": [{"dest": "127.0.0.1:80", "xver": 3}]}),
            r#""xver" only accepts 0, 1, 2"#,
        ),
        (
            json!({"clients": [{"password": "p"}], "fallbacks": [{"dest": "127.0.0.1:80", "xver": 256}]}),
            r#""xver" only accepts 0, 1, 2"#,
        ),
    ] {
        let cfg = Config::from_json_str(&trojan_inbound_config(bad.clone())).expect("config json");
        let built = cfg.build().expect("config builds");
        let err = match start_full(&built).await {
            Err(e) => e,
            Ok(_) => panic!("malformed trojan fallback must fail startup: {bad}"),
        };
        assert!(err.to_string().contains(needle), "error should name field: {err}");
    }

    let valid = trojan_inbound_config(json!({
        "clients": [{"password": "p"}],
        "fallbacks": [{"dest": "127.0.0.1:80", "path": "/ws", "xver": 2}]
    }));
    let cfg = Config::from_json_str(&valid).expect("config json parses");
    let built = cfg.build().expect("config builds");
    let _started = start_full(&built).await.expect("valid trojan fallback must start");
}
