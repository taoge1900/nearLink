//! Where the strategy layer keeps its files, and the two clock helpers it needs.
//!
//! ## Why a user-scoped directory
//!
//! Same reasoning as the authorization store in the adapter, and deliberately the same location:
//! **an adaptation the user cannot find is an adaptation the user cannot audit or undo**. The
//! blueprint's whole claim about the program being "alive" rests on the changes it makes being
//! inspectable, so they live in plain files under one directory rather than in a database or a
//! registry key.
//!
//! ```text
//! %APPDATA%\<app name>\
//!   authorization.json          consent, written by the adapter (interactive path only)
//!   strategy\
//!     layers\                   adaptation layers, applied in filename order
//!       00-builtin.json
//!       10-knowledge.json
//!       20-local-agent.json
//!     journal.jsonl             append-only record of every change and its inverse
//!     records.json              environment → technique → outcome
//!     composition.json          which plugins this machine mounts
//! ```
//!
//! ## Why the timestamps are strings
//!
//! `YYYY-MM-DDTHH:MM:SSZ` sorts lexicographically in the same order it sorts chronologically, so an
//! expiry can be compared as a string and the whole layer stays free of a date library. That is the
//! same trick the adapter's diagnosis timestamps use, and the same implementation.

use std::path::PathBuf;

/// Overrides the data directory. Used by tests, and by an operator who wants the files elsewhere.
pub const DATA_DIR_ENV: &str = "NEARLINK_DATA_DIR";

/// Names the product this library is embedded in, which decides the data directory's last
/// component. A host that ships NearDesk sets it to NearDesk so the strategy files sit beside
/// that product's own configuration instead of appearing as a second, unrelated program.
pub const APP_NAME_ENV: &str = "NEARLINK_APP_NAME";

/// The directory name when no host name is supplied: the standalone adapter's own identity.
pub const DEFAULT_APP_NAME: &str = "NearLink";

fn resolve_app_name(value: Option<&str>) -> String {
    value
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or(DEFAULT_APP_NAME)
        .to_string()
}

/// The host product's name, from APP_NAME_ENV, defaulting to DEFAULT_APP_NAME.
pub fn app_name() -> String {
    resolve_app_name(std::env::var(APP_NAME_ENV).ok().as_deref())
}

/// The subdirectory of the strategy directory that holds the adaptation layers.
pub const LAYERS_DIR_NAME: &str = "layers";

/// The journal file's name.
pub const JOURNAL_FILE_NAME: &str = "journal.jsonl";

/// The record file's name.
pub const RECORDS_FILE_NAME: &str = "records.json";

/// The composition file's name: which capabilities this machine is made of.
pub const COMPOSITION_FILE_NAME: &str = "composition.json";

/// The directory the product's persistent, user-visible state lives in.
///
/// Created on demand by whoever writes, never here: a "get a path" function that has the side effect
/// of creating directories is one that cannot be called from a read-only diagnostic path.
pub fn data_dir() -> PathBuf {
    if let Some(explicit) = std::env::var_os(DATA_DIR_ENV) {
        return PathBuf::from(explicit);
    }
    let base = if cfg!(windows) {
        std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
            .unwrap_or_else(std::env::temp_dir)
    };
    base.join(app_name())
}

/// Where the strategy layer's files live.
pub fn strategy_dir() -> PathBuf {
    data_dir().join("strategy")
}

/// Where the adaptation layers live, applied in filename order.
pub fn layers_dir() -> PathBuf {
    strategy_dir().join(LAYERS_DIR_NAME)
}

/// The journal of applied changes, one JSON object per line, append-only.
pub fn journal_path() -> PathBuf {
    strategy_dir().join(JOURNAL_FILE_NAME)
}

/// The outcome records, keyed by environment fingerprint.
pub fn records_path() -> PathBuf {
    strategy_dir().join(RECORDS_FILE_NAME)
}

/// The composition: which plugins this machine mounts.
///
/// In the same directory as the adaptation layers because it is the same kind of thing — a file a
/// person or an agent edits — and a different file because it answers a different question: which
/// capabilities exist, versus how they are tuned.
pub fn composition_path() -> PathBuf {
    strategy_dir().join(COMPOSITION_FILE_NAME)
}

/// RFC 3339-ish UTC timestamp, seconds precision, without pulling in a date library.
pub fn now_iso8601() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Days-since-epoch to civil date (Howard Hinnant's algorithm, shortened).
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

/// Whether a timestamp is in the past.
///
/// String comparison, which is exact for this format: fixed width, always UTC, always `Z`.
pub fn is_expired(expires_at: Option<&str>, now: &str) -> bool {
    match expires_at {
        Some(at) => at <= now,
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_timestamp_sorts_chronologically_as_text() {
        // The property the expiry check relies on. If this ever fails, expiries silently stop
        // working — which would look like an adaptation that refuses to go away.
        assert!(now_iso8601().as_str() < "9999-01-01T00:00:00Z");
        assert!("2026-01-01T00:00:00Z" < "2026-01-01T00:00:01Z");
        assert!("2026-09-30T23:59:59Z" < "2026-10-01T00:00:00Z");
    }

    #[test]
    fn the_timestamp_is_fixed_width_and_utc() {
        let now = now_iso8601();
        assert_eq!(now.len(), 20, "fixed width is what makes text order equal time order: {now}");
        assert!(now.ends_with('Z'));
        assert_eq!(now.matches(':').count(), 2);
    }

    #[test]
    fn the_app_name_decides_the_data_directory_without_a_host_override() {
        assert_eq!(resolve_app_name(None), DEFAULT_APP_NAME);
        assert_eq!(resolve_app_name(Some("   ")), DEFAULT_APP_NAME);
        assert_eq!(resolve_app_name(Some(" NearDesk ")), "NearDesk");
    }

    #[test]
    fn nothing_expires_without_a_deadline() {
        assert!(!is_expired(None, "9999-01-01T00:00:00Z"));
        assert!(is_expired(Some("2020-01-01T00:00:00Z"), "2026-01-01T00:00:00Z"));
        assert!(!is_expired(Some("2030-01-01T00:00:00Z"), "2026-01-01T00:00:00Z"));
    }
}
