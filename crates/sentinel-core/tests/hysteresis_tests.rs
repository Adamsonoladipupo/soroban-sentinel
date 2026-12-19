use sentinel_core::{HysteresisFilter, HysteresisSnapshot, RiskLevel, HYSTERESIS_STATE_VERSION};

#[test]
fn observe_fires_once_per_severity_and_clears_on_ok() {
    let mut filter = HysteresisFilter::new();
    assert!(filter.observe("k1", RiskLevel::Warn));
    assert!(!filter.observe("k1", RiskLevel::Warn));
    assert!(filter.observe("k1", RiskLevel::Critical));
    assert!(!filter.observe("k1", RiskLevel::Critical));
    assert!(!filter.observe("k1", RiskLevel::Ok));
    assert!(filter.observe("k1", RiskLevel::Warn));
}

#[test]
fn snapshot_round_trips_through_json() {
    let mut filter = HysteresisFilter::new();
    filter.observe("net:contract:key", RiskLevel::Critical);
    let snapshot = filter.snapshot();
    assert_eq!(snapshot.version, HYSTERESIS_STATE_VERSION);
    let json = serde_json::to_string(&snapshot).unwrap();
    assert!(json.contains("\"version\":1"));
    let restored: HysteresisSnapshot = serde_json::from_str(&json).unwrap();
    let restored = HysteresisFilter::from_snapshot(restored).unwrap();
    assert!(restored.already_reported("net:contract:key", RiskLevel::Critical));
    assert!(!restored.already_reported("net:contract:key", RiskLevel::Warn));
}

#[test]
fn unsupported_snapshot_version_rejected() {
    let snapshot = HysteresisSnapshot {
        version: 999,
        reported: Default::default(),
    };
    assert!(HysteresisFilter::from_snapshot(snapshot).is_err());
}
