//! GH #460 公开 API 探针：零时长 alive 样本不入 BurstObserver 统计，正时长样本入。

use xray_app_observatory::{
    BurstObserver, HealthPingSettings, ProbeExecutor, ProbeNanosResult, ProbeResult,
};

struct FixtureProbe;

impl ProbeExecutor for FixtureProbe {
    fn probe(&self, outbound_tag: &str) -> ProbeResult {
        match outbound_tag {
            "zero" => ProbeResult { alive: true, delay: 0, last_error_reason: String::new() },
            "positive" => ProbeResult { alive: true, delay: 5, last_error_reason: String::new() },
            _ => {
                ProbeResult { alive: false, delay: 0, last_error_reason: "unknown fixture".into() }
            },
        }
    }

    fn probe_nanos(&self, outbound_tag: &str) -> ProbeNanosResult {
        match outbound_tag {
            "zero" => ProbeNanosResult {
                alive: true,
                duration_nanos: 0,
                last_error_reason: String::new(),
            },
            "subms" => ProbeNanosResult {
                alive: true,
                duration_nanos: 250_000,
                last_error_reason: String::new(),
            },
            "positive" => ProbeNanosResult {
                alive: true,
                duration_nanos: 5_000_000,
                last_error_reason: String::new(),
            },
            _ => ProbeNanosResult {
                alive: false,
                duration_nanos: 0,
                last_error_reason: "unknown fixture".into(),
            },
        }
    }
}

#[test]
fn zero_duration_samples_ignored_and_positive_recorded() {
    let settings = HealthPingSettings {
        interval: 60_000_000_000,
        sampling_count: 3,
        ..HealthPingSettings::default()
    };
    let obs = BurstObserver::new(settings).expect("valid settings");
    let tags = vec!["zero".to_string(), "positive".to_string(), "subms".to_string()];
    let samples = obs.check(&tags, &FixtureProbe);

    assert!(!samples.contains_key("zero"), "zero-duration sample must be ignored");
    assert_eq!(samples.get("positive"), Some(&5_000_000));
    assert_eq!(samples.get("subms"), Some(&250_000), "sub-millisecond sample retained");

    let mut statuses = obs.get_observation().status;
    statuses.sort_by(|a, b| a.outbound_tag.cmp(&b.outbound_tag));
    assert_eq!(statuses.len(), 2);
    assert_eq!(statuses[0].outbound_tag, "positive");
    assert!(statuses[0].alive);
    assert_eq!(statuses[1].outbound_tag, "subms");
    assert_eq!(statuses[1].health_ping.as_ref().expect("health_ping").average, 250_000);
}
