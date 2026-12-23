//! Go `time.Location` subset used by the geodata cron planner (GH #393).
//!
//! Mirrors `time.LoadLocation` name handling and the robfig/cron v3.0.1
//! `SpecSchedule.Next` location contract:
//! - default schedule location = host local time (`time.Local` sentinel);
//! - `TZ=` / `CRON_TZ=` names resolve like Go: `""`/`"UTC"` -> UTC, `"Local"` -> host local,
//!   everything else is a case-sensitive IANA name;
//! - instants are converted through the zone's real offset transitions (spring gaps / fall folds
//!   come from the tzdb rules, not fixed 86400s days).

use chrono::{Offset, TimeZone};
use chrono_tz::Tz;

use crate::error::GeodataError;

/// Calendar zone for cron next-fire computation.
///
/// `CronSchedule::zone == None` is Go's `time.Local` sentinel: the scheduler's
/// injected local zone is used. Explicit `TZ=`/`CRON_TZ=` names are stored as
/// `Some(Zone)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Zone {
    /// Host local timezone (`time.Local`).
    Local,
    /// UTC (`time.UTC`).
    Utc,
    /// Explicit IANA zone from the embedded tzdb.
    Tz(Tz),
}

impl Zone {
    /// UTC offset in seconds east of Greenwich at `unix_secs`.
    pub(crate) fn offset_at(&self, unix_secs: i64) -> i32 {
        match self {
            Zone::Utc => 0,
            Zone::Local => offset_at(&chrono::Local, unix_secs),
            Zone::Tz(tz) => offset_at(tz, unix_secs),
        }
    }
}

fn offset_at<Z: TimeZone>(zone: &Z, unix_secs: i64) -> i32 {
    chrono::DateTime::from_timestamp(unix_secs, 0)
        .map(|dt| dt.with_timezone(zone).offset().fix().local_minus_utc())
        .unwrap_or(0)
}

/// Resolve a `TZ=`/`CRON_TZ=` name with Go `time.LoadLocation` semantics.
///
/// Returns `Ok(None)` for `"Local"` (Go's `time.Local` sentinel), `Ok(Some)`
/// for explicit zones, and `InvalidCron` for bad/unknown names or path-like
/// names (Go rejects `..`, leading `/` and `\`).
pub(crate) fn load_location(name: &str) -> Result<Option<Zone>, GeodataError> {
    if name.is_empty() || name == "UTC" {
        return Ok(Some(Zone::Utc));
    }
    if name == "Local" {
        return Ok(None);
    }
    if name.contains("..") || name.starts_with('/') || name.starts_with('\\') {
        return Err(GeodataError::InvalidCron(format!(
            "provided bad location {name}: invalid location name"
        )));
    }
    name.parse::<Tz>().map(|tz| Some(Zone::Tz(tz))).map_err(|_| {
        GeodataError::InvalidCron(format!("provided bad location {name}: unknown time zone {name}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_location_matches_go_special_names() {
        assert_eq!(load_location("").unwrap(), Some(Zone::Utc));
        assert_eq!(load_location("UTC").unwrap(), Some(Zone::Utc));
        assert_eq!(load_location("Local").unwrap(), None);
        assert!(matches!(load_location("America/New_York").unwrap(), Some(Zone::Tz(_))));
        assert!(load_location("America/Not_A_Place").is_err());
        assert!(load_location("america/new_york").is_err(), "Go names are case-sensitive");
        assert!(load_location("../UTC").is_err());
        assert!(load_location("/UTC").is_err());
    }

    #[test]
    fn offsets_follow_dst_transitions() {
        // 2024-03-10T07:00:00Z is 03:00 EDT (-4h); one second earlier is 01:59:59 EST (-5h).
        let ny = Zone::Tz("America/New_York".parse().unwrap());
        assert_eq!(ny.offset_at(1_710_054_000), -4 * 3600);
        assert_eq!(ny.offset_at(1_710_053_999), -5 * 3600);
        // Fall back 2024-11-03T06:00:00Z: 01:00 EST (-5h); one second earlier 01:59:59 EDT (-4h).
        assert_eq!(ny.offset_at(1_730_613_600), -5 * 3600);
        assert_eq!(ny.offset_at(1_730_613_599), -4 * 3600);
        let tokyo = Zone::Tz("Asia/Tokyo".parse().unwrap());
        assert_eq!(tokyo.offset_at(0), 9 * 3600);
    }
}
