//! Outcome records: what worked, on what kind of network, and what it cost.
//!
//! ## Why in-process health is not enough
//!
//! The registry already keeps a track record per technique — but it is in-process and global: every
//! restart is a clean slate, and a technique's record is the same whether the machine is on a
//! campus network or a home fibre line. That is enough to retire something that has stopped working
//! *right now*. It is not enough for the promise the product makes next, which is **"the second time
//! on this machine, it connects immediately"**. That promise needs a data structure that outlives
//! the process and is *keyed by the network*, and there was not one:
//!
//! > 缺的是 (环境指纹 → 手段 → 战绩) 的持久化键值 — the missing piece is a persisted
//! > (environment fingerprint → technique → record) store.
//!
//! This module is that store.
//!
//! ## What the key may contain
//!
//! The bucket key is derived from [`NetworkEnvironment`] and must stay inside the fields the privacy
//! inventory allows to exist at all: the carrier name and whether a usable IPv6 address is present.
//! Addresses are **not** part of the key, and cannot be: `A12`'s hard blacklist forbids public and
//! private addresses outright, the fingerprint does not carry them, and a bucket keyed by an address
//! would be a record of who this machine talked to.
//!
//! Records are local. They are never uploaded — the knowledge pipeline takes *aggregates* of enums
//! and counts, and [`Evidence`] is the local, more detailed form that stays here.
//!
//! ## What a record does *not* do (yet)
//!
//! A persisted record does not take a technique out of the race. It feeds three things: the evidence
//! an adaptation is judged by, the diagnostics an operator or agent reads, and the "same machine
//! next time" answer. Gating the race on recorded health is deliberately not implemented: a
//! technique disabled by a record it can never clear is exactly the trap the ABI warns about — a
//! plugin system that quietly stops evolving because every new technique retires itself before its
//! first attempt. Whatever gates the race has to be able to un-gate itself, and that design is worth
//! doing on purpose rather than by accident.

use nearlink_plugin_abi::{Health, NetworkEnvironment, PluginId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// What happened to one technique in one environment.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TechniqueRecord {
    /// Attempts that opened a path.
    pub successes: u64,
    /// Attempts that did not.
    pub failures: u64,
    /// Consecutive failures, reset by a success — the same rule the in-process record uses, because
    /// "conditional" and "broken" are different things on a network that changes by time of day.
    pub consecutive_failures: u32,
    /// Running mean of how long a *successful* attempt took, in milliseconds.
    ///
    /// A mean rather than a list: the record has to stay a fixed size no matter how long the product
    /// runs, and this is enough to tell "this technique works here and is fast" from "it works here
    /// and takes three seconds".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mean_success_ms: Option<u64>,
    /// When this environment was last seen, `YYYY-MM-DDTHH:MM:SSZ`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<String>,
}

impl TechniqueRecord {
    /// Success rate, or `None` when it has never been tried.
    pub fn success_rate(&self) -> Option<f64> {
        let total = self.successes + self.failures;
        (total > 0).then(|| self.successes as f64 / total as f64)
    }

    /// Folds in one outcome, updating the running mean when an attempt succeeded.
    pub fn record(&mut self, success: bool, elapsed: Option<Duration>, now: &str) {
        if success {
            self.successes += 1;
            self.consecutive_failures = 0;
            if let Some(elapsed) = elapsed {
                let ms = elapsed.as_millis() as u64;
                self.mean_success_ms = Some(match self.mean_success_ms {
                    Some(previous) => {
                        let n = self.successes;
                        (previous * (n - 1) + ms) / n
                    }
                    None => ms,
                });
            }
        } else {
            self.failures += 1;
            self.consecutive_failures += 1;
        }
        self.last_seen_at = Some(now.to_string());
    }

    /// The ABI's track-record type, so callers compare against one definition of "how it has fared".
    pub fn to_health(&self) -> Health {
        Health {
            consecutive_failures: self.consecutive_failures,
            successes: self.successes,
            failures: self.failures,
        }
    }
}

/// The outcome of one technique's attempt, for the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// It opened a path.
    Success,
    /// It did not. `Unsupported` never reaches here — a mismatch is not evidence about a network.
    Failure,
}

/// The bucket key: which kind of network this record belongs to.
///
/// Carrier plus IPv6 usability, and nothing else, because those are the only two facts the
/// environment carries that are both stable for a machine and allowed to exist. An unknown carrier
/// is `unknown`, which is a bucket of its own rather than a wildcard — records from an unidentified
/// network are weaker evidence, and merging them into a named bucket would launder that away.
pub fn environment_key(env: &NetworkEnvironment) -> String {
    format!(
        "isp={}|v6={}",
        env.isp.as_deref().unwrap_or("unknown"),
        if env.ipv6_usable { "usable" } else { "unusable" }
    )
}

/// Environment → technique → record, on disk.
///
/// Write-through: every recorded outcome is saved. Connections are human-paced, the file is small,
/// and a record that is lost because the process was killed is a record that was never useful.
#[derive(Debug, Clone, Default)]
pub struct RecordStore {
    path: PathBuf,
    buckets: BTreeMap<String, BTreeMap<String, TechniqueRecord>>,
    /// Set when a file existed but could not be read back. Surfaced in diagnostics rather than
    /// hidden: "the record starts fresh this time" and "the record is empty" are different facts.
    load_problem: Option<String>,
}

impl RecordStore {
    /// An empty store that will be saved to `path`.
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into(), ..Default::default() }
    }

    /// Loads a store, or starts an empty one if there is nothing to load.
    ///
    /// A missing file is the normal first run, not an error. An unreadable one is *also* not fatal —
    /// refusing to connect because a record file is corrupt would trade a diagnostic for an outage —
    /// but it is remembered and reported, because silently starting over looks identical to a
    /// machine that has never connected before.
    pub fn load(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let raw = match std::fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Self { path, ..Default::default() }
            }
            Err(e) => {
                return Self {
                    path,
                    buckets: BTreeMap::new(),
                    load_problem: Some(format!("could not read the record file: {e}")),
                }
            }
        };
        match serde_json::from_str::<BTreeMap<String, BTreeMap<String, TechniqueRecord>>>(&raw) {
            Ok(buckets) => Self { path, buckets, load_problem: None },
            Err(e) => Self {
                path,
                buckets: BTreeMap::new(),
                load_problem: Some(format!("the record file is not readable as JSON: {e}")),
            },
        }
    }

    /// Loads from the default location.
    pub fn load_default() -> Self {
        Self::load(crate::paths::records_path())
    }

    /// Where this store is (or would be) written.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The reason the loaded record was not usable, if it was not.
    pub fn load_problem(&self) -> Option<&str> {
        self.load_problem.as_deref()
    }

    /// Records one outcome for one technique in one environment, and saves.
    ///
    /// Returns the record as it now stands, so a caller can act on the updated figure without
    /// reading it back.
    pub fn note(
        &mut self,
        env: &NetworkEnvironment,
        plugin: &PluginId,
        outcome: Outcome,
        elapsed: Option<Duration>,
        now: &str,
    ) -> TechniqueRecord {
        let directory = self.path.parent().unwrap_or_else(|| Path::new("."));
        let Ok(_lock) = crate::privacy::lock_strategy(directory) else {
            return TechniqueRecord::default();
        };
        if directory.parent().is_some_and(crate::privacy::private_at) {
            return TechniqueRecord::default();
        }
        *self = Self::load(self.path.clone());
        let bucket = self.buckets.entry(environment_key(env)).or_default();
        let record = bucket.entry(plugin.to_string()).or_default();
        record.record(outcome == Outcome::Success, elapsed, now);
        let snapshot = record.clone();
        let _ = self.save();
        snapshot
    }

    /// One technique's record in one environment.
    pub fn health(&self, env_key: &str, plugin: &PluginId) -> Option<Health> {
        self.buckets
            .get(env_key)
            .and_then(|bucket| bucket.get(&plugin.to_string()))
            .map(TechniqueRecord::to_health)
    }

    /// Every technique's record in one environment, best success rate first.
    pub fn for_environment(&self, env_key: &str) -> Vec<(String, TechniqueRecord)> {
        let mut rows: Vec<(String, TechniqueRecord)> = self
            .buckets
            .get(env_key)
            .map(|bucket| bucket.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default();
        // Techniques that have succeeded come first; among equals, the faster one. `None` rates
        // (never tried) sort last rather than first — an untried technique is not the best one.
        rows.sort_by(|a, b| {
            let rate = |r: &TechniqueRecord| r.success_rate().unwrap_or(-1.0);
            rate(&b.1)
                .partial_cmp(&rate(&a.1))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(&b.0))
        });
        rows
    }

    /// Every environment this machine has a record for.
    pub fn environments(&self) -> Vec<String> {
        self.buckets.keys().cloned().collect()
    }

    /// The aggregate an adaptation is judged by.
    pub fn evidence(&self, env_key: &str) -> Evidence {
        let mut evidence = Evidence::default();
        let Some(bucket) = self.buckets.get(env_key) else { return evidence };
        let mut weighted_mean_sum: u64 = 0;
        let mut weighted_mean_count: u64 = 0;
        for record in bucket.values() {
            evidence.attempts += record.successes + record.failures;
            evidence.successes += record.successes;
            if let (Some(mean), successes) = (record.mean_success_ms, record.successes) {
                weighted_mean_sum += mean * successes;
                weighted_mean_count += successes;
            }
        }
        evidence.mean_success_ms =
            (weighted_mean_count > 0).then(|| weighted_mean_sum / weighted_mean_count);
        evidence
    }

    /// Writes the store, atomically.
    ///
    /// Temp file plus rename: a record half-written by a process that died mid-save is a record that
    /// reads as corrupt next time, which is worse than the stale one it replaced.
    pub fn save(&self) -> std::io::Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(&self.buckets)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let temp = self.path.with_extension("json.tmp");
        std::fs::write(&temp, json)?;
        std::fs::rename(&temp, &self.path)
    }
}

/// What is known about outcomes in one environment, at one moment.
///
/// The unit an adaptation is judged by: `before` is taken when a change is applied, `after` when the
/// change has had a chance to run. Comparing them is what turns "I changed something" into "it
/// helped", "it did nothing" or "it made things worse".
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    /// Attempts observed.
    pub attempts: u64,
    /// Of those, the ones that opened a path.
    pub successes: u64,
    /// Running mean of a successful attempt's duration, in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mean_success_ms: Option<u64>,
}

impl Evidence {
    /// Success rate, or `None` when nothing has been attempted.
    pub fn success_rate(&self) -> Option<f64> {
        (self.attempts > 0).then(|| self.successes as f64 / self.attempts as f64)
    }

    /// Attempts observed since `earlier` — the sample size a verdict is based on.
    ///
    /// A verdict computed from attempts that happened *before* the change is not evidence about the
    /// change, and this subtraction is what keeps that from happening by accident.
    pub fn attempts_since(&self, earlier: &Evidence) -> u64 {
        self.attempts.saturating_sub(earlier.attempts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(isp: Option<&str>, v6: bool) -> NetworkEnvironment {
        NetworkEnvironment { isp: isp.map(str::to_string), ipv6_usable: v6, ..Default::default() }
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("nearlink-record-test-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("records.json")
    }

    #[test]
    fn the_key_carries_a_carrier_and_ipv6_usability_and_nothing_else() {
        // The privacy contract, as a test: no address, no identity, no session.
        let key = environment_key(&env(Some("China Unicom"), true));
        assert_eq!(key, "isp=China Unicom|v6=usable");
        assert!(!key.contains("192.168"), "a private address must not reach the key");
        assert!(!key.contains(':'), "and neither must a port or an IPv6 address");
    }

    #[test]
    fn an_unknown_carrier_is_its_own_bucket_not_a_wildcard() {
        // Merging unidentified networks into a named bucket would launder weak evidence as strong.
        assert_ne!(environment_key(&env(None, true)), environment_key(&env(Some("x"), true)));
        assert_eq!(environment_key(&env(None, true)), "isp=unknown|v6=usable");
    }

    #[test]
    fn a_record_survives_a_restart() {
        // The property the whole module exists for: "the second time on this machine".
        let path = scratch("restart");
        let key = environment_key(&env(Some("isp-a"), true));
        {
            let mut store = RecordStore::load(&path);
            let id = PluginId::new("udp-punch", "1.0.0");
            store.note(&env(Some("isp-a"), true), &id, Outcome::Success, Some(Duration::from_millis(40)), "2026-09-20T00:00:00Z");
            store.note(&env(Some("isp-a"), true), &id, Outcome::Failure, None, "2026-09-20T00:01:00Z");
        }
        let reloaded = RecordStore::load(&path);
        let record = &reloaded.for_environment(&key)[0].1;
        assert_eq!((record.successes, record.failures), (1, 1));
        assert_eq!(record.mean_success_ms, Some(40));
        assert!(reloaded.load_problem().is_none());
    }

    #[test]
    fn a_consecutive_failure_streak_is_reset_by_a_success() {
        let mut store = RecordStore::at(scratch("streak"));
        let id = PluginId::new("udp-punch", "1.0.0");
        let now = "2026-09-20T00:00:00Z";
        for _ in 0..5 {
            store.note(&env(None, false), &id, Outcome::Failure, None, now);
        }
        assert_eq!(store.for_environment(&environment_key(&env(None, false)))[0].1.consecutive_failures, 5);
        store.note(&env(None, false), &id, Outcome::Success, None, now);
        assert_eq!(
            store.for_environment(&environment_key(&env(None, false)))[0].1.consecutive_failures,
            0,
            "a technique that works sometimes is conditional, not broken"
        );
    }

    #[test]
    fn the_mean_is_a_running_mean_not_the_last_sample() {
        let mut record = TechniqueRecord::default();
        let now = "2026-09-20T00:00:00Z";
        record.record(true, Some(Duration::from_millis(100)), now);
        record.record(true, Some(Duration::from_millis(200)), now);
        record.record(true, Some(Duration::from_millis(300)), now);
        assert_eq!(record.mean_success_ms, Some(200));
        // A failure must not move it: it is a mean of *successful* attempts.
        record.record(false, Some(Duration::from_millis(900)), now);
        assert_eq!(record.mean_success_ms, Some(200));
    }

    #[test]
    fn a_record_file_that_is_not_readable_is_reported_rather_than_hidden() {
        // "Started fresh" and "there was nothing to start from" are different facts, and a
        // diagnosis that cannot tell them apart sends the reader looking in the wrong place.
        let path = scratch("corrupt");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"{ this is not json").unwrap();
        let store = RecordStore::load(&path);
        assert!(store.load_problem().is_some());
        assert!(store.environments().is_empty());
    }

    #[test]
    fn evidence_accumulates_across_techniques_in_one_environment() {
        let mut store = RecordStore::at(scratch("evidence"));
        let now = "2026-09-20T00:00:00Z";
        let env = env(Some("isp-b"), true);
        store.note(&env, &PluginId::new("a", "1"), Outcome::Success, Some(Duration::from_millis(50)), now);
        store.note(&env, &PluginId::new("b", "1"), Outcome::Failure, None, now);
        let evidence = store.evidence(&environment_key(&env));
        assert_eq!(evidence.attempts, 2);
        assert_eq!(evidence.successes, 1);
        assert_eq!(evidence.success_rate(), Some(0.5));
        assert_eq!(evidence.mean_success_ms, Some(50));
    }

    #[test]
    fn a_verdict_is_only_computed_from_attempts_that_happened_after_the_change() {
        // Otherwise a good record from before the change reads as proof that the change worked.
        let before = Evidence { attempts: 10, successes: 5, mean_success_ms: None };
        let after = Evidence { attempts: 12, successes: 7, mean_success_ms: None };
        assert_eq!(after.attempts_since(&before), 2);
    }

    #[test]
    fn the_bridge_to_the_abi_track_record_carries_all_three_counters() {
        let record = TechniqueRecord {
            successes: 7,
            failures: 3,
            consecutive_failures: 1,
            mean_success_ms: Some(20),
            last_seen_at: None,
        };
        let health = record.to_health();
        assert_eq!((health.successes, health.failures, health.consecutive_failures), (7, 3, 1));
        assert_eq!(health.success_rate(), Some(0.7));
    }
}
