//! GH #715：DNS Lua 脚本在 **Instance 级** 的生命周期验收——
//! 实例自有状态、启动/关闭随 DNS feature、关闭排空脚本任务。

use std::{sync::Arc, time::Duration};

use xray_app_dns::{DnsAppConfig, config::IpOption, server::DnsService};
use xray_core::Instance;

fn all_ip_option() -> IpOption {
    IpOption { ipv4_enable: true, ipv6_enable: true, fake_enable: false }
}

fn temp_script(label: &str, body: &str) -> String {
    let path =
        std::env::temp_dir().join(format!("xray-dns-script-{label}-{}.lua", uuid::Uuid::new_v4()));
    std::fs::write(&path, body).expect("write script fixture");
    path.display().to_string()
}

fn instance_with_dns_script(script: &str) -> (Instance, Arc<DnsService>) {
    let cfg_json = serde_json::json!({
        "servers": [{"address": "8.8.8.8"}],
        "script": script,
    });
    let app: DnsAppConfig = serde_json::from_value(cfg_json).expect("dns app config json");
    let svc = Arc::new(DnsService::new(app.build().expect("dns config builds")));
    let mut inst = Instance::new();
    inst.add_feature(Arc::clone(&svc)).expect("register dns feature");
    (inst, svc)
}

#[tokio::test]
async fn independent_instances_own_and_close_script_runtime() {
    let script = temp_script(
        "isolation",
        r#"
local calls = 0
local server = require("xray.dns").Servers[1]
assert(server.ID == "")
function HandleDNSQuery(domain, ipv4, ipv6, fake)
    calls = calls + 1
    return nil, 0, "calls=" .. calls
end
"#,
    );
    let (mut a, dns_a) = instance_with_dns_script(&script);
    let (mut b, dns_b) = instance_with_dns_script(&script);
    a.start().expect("start instance A");
    b.start().expect("start instance B");

    let err = dns_a.lookup_ip("x.example", all_ip_option()).await.expect_err("A1");
    assert!(err.to_string().contains("calls=1"), "{err}");
    let err = dns_a.lookup_ip("x.example", all_ip_option()).await.expect_err("A2");
    assert!(err.to_string().contains("calls=2"), "{err}");
    // B 独立 Lua 状态：计数从 1 开始，不受 A 的 2 次查询影响。
    let err = dns_b.lookup_ip("x.example", all_ip_option()).await.expect_err("B1");
    assert!(err.to_string().contains("calls=1"), "{err}");
    assert!(!std::ptr::eq(dns_a.scope().fx_scope(), dns_b.scope().fx_scope()));

    // 关闭 A 排空其 DNS scope；A 拒新查询，B 保持可用。
    a.close_async().await.expect("close A");
    assert_eq!(dns_a.scope().in_flight(), 0);
    assert!(dns_a.lookup_ip("x.example", all_ip_option()).await.is_err());
    let err = dns_b.lookup_ip("x.example", all_ip_option()).await.expect_err("B2");
    assert!(err.to_string().contains("calls=2"), "{err}");

    // B 的挂起脚本任务经 close_async 排空（脚本无限循环由取消钩子打断）。
    b.close_async().await.expect("close B");
    assert_eq!(dns_b.scope().in_flight(), 0);

    // 挂起查询实例：start 后发起挂起查询，close_async 必须在预算内排空并返回。
    let hang_script = temp_script(
        "hang",
        "function HandleDNSQuery(domain, ipv4, ipv6, fake) while true do end end",
    );
    let (mut c, dns_c) = instance_with_dns_script(&hang_script);
    c.start().expect("start instance C");
    let baseline = dns_c.scope().in_flight();
    let pending = {
        let dns_c = Arc::clone(&dns_c);
        xray_common::testing::spawn("dns-script-instance-hang", async move {
            dns_c.lookup_ip("hang.example", all_ip_option()).await
        })
    };
    for _ in 0..200 {
        if dns_c.scope().in_flight() > baseline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        dns_c.scope().in_flight() > baseline,
        "hanging script query must be tracked in the instance DNS scope"
    );
    c.close_async().await.expect("close C must drain hanging script query");
    assert_eq!(dns_c.scope().in_flight(), 0, "close_async must zero DNS script tasks");
    let res = pending.await.expect("join lookup task");
    assert!(res.is_err(), "cancelled script query must fail, not hang");
}

#[tokio::test]
async fn invalid_script_fails_instance_start_with_context() {
    let bad = temp_script("bad-hook", "value = 1");
    let (mut inst, _dns) = instance_with_dns_script(&bad);
    let err = inst.start().expect_err("missing HandleDNSQuery must fail Instance::start");
    assert!(err.to_string().contains("HandleDNSQuery"), "{err}");

    let top_error = temp_script("top-error", "error('setup failed')");
    let (mut inst, _dns) = instance_with_dns_script(&top_error);
    let err = inst.start().expect_err("top-level script error must fail Instance::start");
    assert!(err.to_string().contains("setup failed"), "{err}");
}
