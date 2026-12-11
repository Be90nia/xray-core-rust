//! GH #242：WireGuard driver readQueue 字节账在启动预算报告里可见，并按配置的
//! driver 数（wireguard inbound + outbound）线性放大。

use xray_conf::{BuiltConfig, BuiltEntry, BuiltInbound, BuiltOutbound};
use xray_core::memory_budget::budget_report_with;
use xray_frame::budget::plan::MemoryPlan;
use xray_proxy_wireguard::driver::READ_QUEUE_BYTES_CAP;

const MIB: u64 = 1024 * 1024;

fn wireguard_inbound(tag: &str) -> BuiltInbound {
    BuiltInbound {
        entry: BuiltEntry { kind: "wireguard".into(), data: b"{}".to_vec() },
        tag: tag.into(),
        ports: vec![51820],
        listen: None,
        stream_settings_json: None,
        sniffing_json: None,
    }
}

fn wireguard_outbound(tag: &str) -> BuiltOutbound {
    BuiltOutbound {
        entry: BuiltEntry { kind: "wireguard".into(), data: b"{}".to_vec() },
        tag: tag.into(),
        send_through: None,
        stream_settings_json: None,
        proxy_settings_json: None,
        mux_json: None,
        target_strategy: None,
    }
}

#[test]
fn wireguard_read_queue_is_booked_per_driver() {
    let plan = MemoryPlan::from_available(512 * MIB);

    // 无 wireguard ⇒ 该项为 0 字节（与既有 0 值瞬时账行同形态，不虚报）
    let empty = budget_report_with(&BuiltConfig::default(), plan).expect("report");
    let empty_booked = empty
        .hard
        .iter()
        .find(|(name, _)| name.starts_with("0 wireguard drivers"))
        .map(|(_, bytes)| *bytes)
        .unwrap_or_else(|| panic!("缺少 wireguard readQueue 账行：{:?}", empty.hard));
    assert_eq!(empty_booked, 0, "无 wireguard 配置时不得虚报队列字节");

    // 2 个 driver（1 inbound + 1 outbound）⇒ 账面 = 2 × 队列字节上限
    let mut built = BuiltConfig::default();
    built.inbounds.push(wireguard_inbound("wg-in"));
    built.outbounds.push(wireguard_outbound("wg-out"));
    let report = budget_report_with(&built, plan).expect("report");
    let booked = report
        .hard
        .iter()
        .find(|(name, _)| name.starts_with("2 wireguard drivers"))
        .map(|(_, bytes)| *bytes)
        .unwrap_or_else(|| panic!("缺少 wireguard readQueue 账面：{:?}", report.hard));
    assert_eq!(booked, 2 * READ_QUEUE_BYTES_CAP, "账面 = driver 数 × 队列字节上限");
}
