//! GH #260：`useSystemHosts` 的公开 API / 配置串端到端探针。
//!
//! - 不可读/缺失系统 hosts → 配置构建 Err（点名路径与原因），不产出半成品服务；
//! - 可读（含空文件）→ 配置构建成功，系统映射进入 hosts 表；
//! - `useSystemHosts=false` 不触碰文件系统。

use xray_app_dns::DnsAppConfig;

#[test]
fn use_system_hosts_config_string_probe() {
    let dir = std::env::temp_dir().join(format!("xray-dns-hosts-probe-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let missing = dir.join("missing-hosts");
    let cfg: DnsAppConfig =
        serde_json::from_str(r#"{"servers":[{"address":"8.8.8.8"}],"useSystemHosts":true}"#)
            .unwrap();
    let err =
        cfg.build_with_system_hosts_path(&missing).map(|_| ()).expect_err("missing hosts must Err");
    assert!(err.to_string().contains("failed to read system hosts"), "got: {err}");
    assert!(err.to_string().contains(&missing.display().to_string()), "got: {err}");

    let empty = dir.join("empty-hosts");
    std::fs::write(&empty, "").unwrap();
    let cfg: DnsAppConfig =
        serde_json::from_str(r#"{"servers":[{"address":"8.8.8.8"}],"useSystemHosts":true}"#)
            .unwrap();
    assert!(cfg.build_with_system_hosts_path(&empty).is_ok(), "empty readable file is valid");

    let valid = dir.join("hosts");
    std::fs::write(&valid, "10.9.8.7 probe.example.test\n").unwrap();
    let cfg: DnsAppConfig =
        serde_json::from_str(r#"{"servers":[{"address":"8.8.8.8"}],"useSystemHosts":true}"#)
            .unwrap();
    let built = cfg.build_with_system_hosts_path(&valid).expect("readable hosts builds");
    assert!(
        built
            .hosts
            .lookup("probe.example.test", xray_app_dns::config::IpOption::all())
            .unwrap()
            .is_some(),
        "system hosts mapping must be active"
    );

    let cfg: DnsAppConfig =
        serde_json::from_str(r#"{"servers":[{"address":"8.8.8.8"}],"useSystemHosts":false}"#)
            .unwrap();
    assert!(
        cfg.build_with_system_hosts_path(&missing).is_ok(),
        "useSystemHosts=false must not touch the filesystem"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
