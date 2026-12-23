//! 公开 API 生命周期探针（GH #724）：Instance close 经 AppStatsFeature 委托
//! 底层 Manager，停止 channel worker、清空 channel 注册与 online_map；重复 close
//! 安全；Feature 自身可重复 start/close。

use std::sync::Arc;

use xray_core::{Feature, Instance, register::AppStatsFeature};
use xray_features::stats::{ChannelError, Manager as _};

#[test]
fn instance_close_stops_stats_channels_and_is_repeatable() {
    let mut inst = Instance::new();
    inst.add_feature(Arc::new(AppStatsFeature::new())).expect("add stats feature");
    inst.start().expect("start instance");
    let stats = inst.get_feature::<AppStatsFeature>().expect("stats feature registered");

    let ch = stats.register_channel("live").expect("register channel");
    let _sub = ch.subscribe().expect("subscribe");
    let om = stats.register_online_map("user>>>u").expect("register online map");
    om.add_ip("10.0.0.1");
    assert!(ch.running(), "channel worker must be running before close");

    inst.close().expect("close instance");
    assert!(!ch.running(), "instance close must stop stats worker");
    assert!(stats.get_channel("live").is_none(), "channel registration must be cleared");
    assert!(stats.get_online_map("user>>>u").is_none(), "online map must be cleared");
    assert!(
        matches!(ch.publish(Arc::new(1_u32)), Err(ChannelError::Closed)),
        "closed channel must reject publish"
    );
    inst.close().expect("repeated instance close is safe");

    // Feature 自身的 start/close 也可重复。
    stats.start().expect("feature restart");
    let ch2 = stats.register_channel("live-2").expect("register channel after restart");
    assert!(ch2.running(), "restarted feature auto-starts new channel");
    stats.close().expect("feature close");
    assert!(!ch2.running());
    stats.close().expect("repeated feature close is idempotent");
}
