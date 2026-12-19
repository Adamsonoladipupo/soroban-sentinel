//! Alert hysteresis / deduplication state with a versioned, serializable
//! snapshot so `sentinel watch` can persist reported incidents across
//! restarts and avoid re-firing duplicate alerts.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::domain::RiskLevel;

/// Current persisted hysteresis state schema version.
pub const HYSTERESIS_STATE_VERSION: u32 = 1;

/// Tracks which incident keys have already been reported, and at what
/// severity, so unchanged breaches do not re-alert.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HysteresisFilter {
    /// Reported incident dedup keys mapped to their last reported severity.
    pub reported: BTreeMap<String, RiskLevel>,
}

/// Versioned on-disk snapshot of [`HysteresisFilter`] state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HysteresisSnapshot {
    /// Schema version; currently always [`HYSTERESIS_STATE_VERSION`].
    pub version: u32,
    /// Reported incident dedup keys mapped to their last reported severity.
    #[serde(default)]
    pub reported: BTreeMap<String, RiskLevel>,
}

impl HysteresisFilter {
    /// Create an empty filter (fresh state).
    pub fn new() -> Self {
        Self::default()
    }

    /// Record an observation for `key` at `status`.
    ///
    /// Returns `true` when an alert should fire: the key entered a non-`Ok`
    /// state, or its severity changed since it was last reported. Returning
    /// to `Ok` clears the key so a future regression alerts again.
    pub fn observe(&mut self, key: &str, status: RiskLevel) -> bool {
        if status == RiskLevel::Ok {
            self.reported.remove(key);
            return false;
        }
        if self.reported.get(key).copied() == Some(status) {
            return false;
        }
        self.reported.insert(key.to_string(), status);
        true
    }

    /// Whether `key` was already reported at exactly `status`.
    pub fn already_reported(&self, key: &str, status: RiskLevel) -> bool {
        status != RiskLevel::Ok && self.reported.get(key).copied() == Some(status)
    }

    /// Capture a versioned snapshot for persistence.
    pub fn snapshot(&self) -> HysteresisSnapshot {
        HysteresisSnapshot {
            version: HYSTERESIS_STATE_VERSION,
            reported: self.reported.clone(),
        }
    }

    /// Restore a filter from a snapshot. Unknown schema versions are
    /// rejected so callers can fall back to fresh state with a warning.
    pub fn from_snapshot(snapshot: HysteresisSnapshot) -> Result<Self, String> {
        if snapshot.version != HYSTERESIS_STATE_VERSION {
            return Err(format!(
                "unsupported hysteresis state version {} (expected {})",
                snapshot.version, HYSTERESIS_STATE_VERSION
            ));
        }
        Ok(Self {
            reported: snapshot.reported,
        })
    }
}
