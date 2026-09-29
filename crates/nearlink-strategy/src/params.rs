//! Strategy parameters: the numbers a deployment may need to change, as data rather than as
//! constants.
//!
//! ## Why this exists
//!
//! Every timing decision in the engine used to be a `const`: the punch cadence, the STUN timeout,
//! the mapping refresh, the connection budget, the failure count that retires a technique. That is
//! fine for a program that is only ever changed by editing source and shipping a binary. It is a
//! dead end for a program that is supposed to **improve in place**: the whole premise of the plugin
//! architecture is that techniques get added, tuned and retired as networks change, and a technique
//! whose cadence cannot be adjusted without a recompile cannot be tuned at all.
//!
//! So the numbers live here, as a structure that is validated, layered and diffable. The defaults
//! are exactly the constants that were here before — this module changes *where the numbers come
//! from*, not what they are.
//!
//! ## What is a parameter and what is not
//!
//! The line is deliberate, and follows the same distinction the plugin ABI draws:
//!
//! - **Parameters** are choices a deployment may legitimately disagree about: how patient to be,
//!   how often to probe, how many failures mean a technique is dead *here*. Two networks can have
//!   different right answers.
//! - **Not parameters** are protocol constants and security invariants: the STUN magic cookie, the
//!   message framing, the failure count's *meaning*, the fact that a handshake is what authenticates
//!   a peer. Making these configurable would not be flexibility, it would be a way to break the
//!   protocol — or to weaken its security — while appearing to be configuration.
//!
//! ## Honesty about what is wired
//!
//! [`StrategyParams::WIRED`] lists the keys that actually take effect in this build. A patch that
//! names anything else is **rejected**, not ignored: a configuration file that silently does nothing
//! is worse than one that fails, because it turns "I tuned this" into a belief with no evidence
//! behind it.
//!
//! ```no_run
//! use nearlink_strategy::{ParamPatch, StrategyParams};
//!
//! let mut patch = ParamPatch::default();
//! patch.punch_interval_ms = Some(80);
//! let params = StrategyParams::default().overlay(&patch)?;
//! # Ok::<(), nearlink_strategy::ParamError>(())
//! ```

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;

/// The bounds a parameter must stay inside, and where they come from.
///
/// One table rather than a check per field, so that validation, the adaptation layer's rejection
/// messages and the documentation of the ranges cannot drift apart.
///
/// The bounds are not symmetry: each one is the range inside which the value still means the same
/// thing to the protocols on both ends.
///
/// | Parameter | Floor | Ceiling | Why the ceiling is where it is |
/// |---|---|---|---|
/// | `punch_interval_ms` | 20 | 2000 | Below 20 ms this is a flood; above 2 s a sweep no longer fits the budget |
/// | `stun_timeout_ms` | 50 | 10000 | A STUN reply slower than 10 s is not a mapping we can use |
/// | `stun_attempts` | 1 | 10 | Attempts multiply against the connection budget |
/// | `mapping_refresh_secs` | 1 | 900 | Refreshing a mapping older than 15 min is a mapping already gone |
/// | `probe_interval_ms` | 20 | 2000 | Same reasoning as the punch cadence |
/// | `connect_budget_ms` | 200 | 30000 | The product's red line is P50 ≤ 2 s; a 30 s budget is the absolute ceiling an operator may set for a hostile network, never the default |
/// | `direct_timeout_ms` | 200 | 30000 | Same |
/// | `service_slice_ms` | 10 | 2000 | A slice holds the link's lock; too long starves the application, too short services nothing |
/// | `registration_ttl_secs` | 10 | 3600 | How long the signalling service keeps a peer's candidates |
/// | `pending_ttl_secs` | 5 | 900 | How long an unanswered lookup is held |
/// | `request_timeout_secs` | 1 | 120 | Signalling round trip |
/// | `failures_before_disable` | 1 | 1000 | 1 retires on a single failure; 1000 is a technique that will never retire |
const BOUNDS: &[(&str, i64, i64)] = &[
    ("punch_interval_ms", 20, 2000),
    ("stun_timeout_ms", 50, 10_000),
    ("stun_attempts", 1, 10),
    ("mapping_refresh_secs", 1, 900),
    ("probe_interval_ms", 20, 2000),
    ("connect_budget_ms", 200, 30_000),
    ("direct_timeout_ms", 200, 30_000),
    ("service_slice_ms", 10, 2000),
    ("registration_ttl_secs", 10, 3600),
    ("pending_ttl_secs", 5, 900),
    ("request_timeout_secs", 1, 120),
    ("failures_before_disable", 1, 1000),
];

/// The tuning a connection attempt runs with.
///
/// All fields are plain integers in their natural unit (`_ms` milliseconds, `_secs` seconds,
/// `_attempts`/`_interval`/`_disable` counts) rather than `Duration`s, because the whole point of
/// this structure is that it round-trips through JSON — into a config file an agent writes, into a
/// journal entry, into the knowledge the server aggregates. A `Duration` would arrive as an opaque
/// pair and make every diff unreadable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrategyParams {
    /// How often a puncher probes each candidate. The ABI's staggering exists so that two punchers
    /// racing the same peer do not interfere; this is that number.
    pub punch_interval_ms: u64,
    /// How long to wait for one STUN binding response.
    pub stun_timeout_ms: u64,
    /// How many STUN requests to send before concluding the server is not answering.
    pub stun_attempts: u32,
    /// How often to refresh a NAT mapping that is still in use.
    pub mapping_refresh_secs: u64,
    /// Cadence of the engine's own probe sweep (the non-plugin `punch` path).
    pub probe_interval_ms: u64,
    /// The engine's budget for punch plus handshake.
    pub connect_budget_ms: u64,
    /// The SDK's default budget for a whole connection.
    pub direct_timeout_ms: u64,
    /// How long the SDK may hold the link while servicing it (reconnect probes, liveness).
    pub service_slice_ms: u64,
    /// How long the signalling service keeps a peer's candidates valid.
    pub registration_ttl_secs: u64,
    /// How long an unanswered signalling lookup is held.
    pub pending_ttl_secs: u64,
    /// Signalling request timeout.
    pub request_timeout_secs: u64,
    /// Consecutive failures after which a puncher leaves rotation.
    ///
    /// A parameter, unlike the *meaning* of failure, which is not: an operator who knows their
    /// carrier flaps in the evening may want to be more patient than twelve attempts, and that is a
    /// legitimate disagreement about their network rather than a way to break anything.
    pub failures_before_disable: u32,
}

impl StrategyParams {
    /// The keys this build actually reads.
    ///
    /// Two of twelve, stated rather than implied. The rest are declared and validated so that a
    /// patch naming them fails loudly; they become live as each call site is threaded. A parameter
    /// that is accepted and ignored is the failure mode this list exists to prevent.
    pub const WIRED: &'static [&'static str] = &[
        "punch_interval_ms",
        "failures_before_disable",
        "stun_timeout_ms",
        "stun_attempts",
        "mapping_refresh_secs",
        "probe_interval_ms",
        "service_slice_ms",
        "connect_budget_ms",
        "request_timeout_secs",
    ];

    /// The values a deployment gets if it says nothing.
    ///
    /// Every one of these is the constant that was hard-coded before this module existed, so
    /// introducing the parameter surface changed no behaviour.
    pub fn new() -> Self {
        Self {
            punch_interval_ms: nearlink_plugin_abi::PUNCH_INTERVAL_MS,
            stun_timeout_ms: 300,
            stun_attempts: 3,
            mapping_refresh_secs: 10,
            probe_interval_ms: 200,
            connect_budget_ms: 1500,
            direct_timeout_ms: 1500,
            service_slice_ms: 100,
            registration_ttl_secs: 90,
            pending_ttl_secs: 45,
            request_timeout_secs: 5,
            failures_before_disable: nearlink_plugin_abi::FAILURES_BEFORE_DISABLE,
        }
    }

    /// The punch cadence as a duration.
    pub fn punch_interval(&self) -> Duration {
        Duration::from_millis(self.punch_interval_ms)
    }

    /// The engine's connection budget as a duration.
    pub fn connect_budget(&self) -> Duration {
        Duration::from_millis(self.connect_budget_ms)
    }

    /// The signalling request timeout as a duration.
    pub fn request_timeout(&self) -> Duration {
        Duration::from_secs(self.request_timeout_secs)
    }

    /// The supervisor's service slice as a duration.
    pub fn service_slice(&self) -> Duration {
        Duration::from_millis(self.service_slice_ms)
    }

    /// A patch describing every field, for diffing two parameter sets.
    pub fn to_patch(&self) -> ParamPatch {
        ParamPatch {
            punch_interval_ms: Some(self.punch_interval_ms),
            stun_timeout_ms: Some(self.stun_timeout_ms),
            stun_attempts: Some(self.stun_attempts),
            mapping_refresh_secs: Some(self.mapping_refresh_secs),
            probe_interval_ms: Some(self.probe_interval_ms),
            connect_budget_ms: Some(self.connect_budget_ms),
            direct_timeout_ms: Some(self.direct_timeout_ms),
            service_slice_ms: Some(self.service_slice_ms),
            registration_ttl_secs: Some(self.registration_ttl_secs),
            pending_ttl_secs: Some(self.pending_ttl_secs),
            request_timeout_secs: Some(self.request_timeout_secs),
            failures_before_disable: Some(self.failures_before_disable),
        }
    }

    /// Applies a patch on top of these values.
    ///
    /// Fields the patch does not name keep their current value — that is what makes a patch a
    /// *layer* rather than a replacement, and what lets three layers (built-in, knowledge, this
    /// machine's agent) stack without each having to restate everything below it.
    ///
    /// Fails on an unknown key, an out-of-range value, or a key that exists but is not wired.
    pub fn overlay(&self, patch: &ParamPatch) -> Result<Self, ParamError> {
        patch.validate()?;
        patch.ensure_wired()?;
        let mut next = *self;
        if let Some(v) = patch.punch_interval_ms {
            next.punch_interval_ms = v;
        }
        if let Some(v) = patch.stun_timeout_ms {
            next.stun_timeout_ms = v;
        }
        if let Some(v) = patch.stun_attempts {
            next.stun_attempts = v;
        }
        if let Some(v) = patch.mapping_refresh_secs {
            next.mapping_refresh_secs = v;
        }
        if let Some(v) = patch.probe_interval_ms {
            next.probe_interval_ms = v;
        }
        if let Some(v) = patch.connect_budget_ms {
            next.connect_budget_ms = v;
        }
        if let Some(v) = patch.direct_timeout_ms {
            next.direct_timeout_ms = v;
        }
        if let Some(v) = patch.service_slice_ms {
            next.service_slice_ms = v;
        }
        if let Some(v) = patch.registration_ttl_secs {
            next.registration_ttl_secs = v;
        }
        if let Some(v) = patch.pending_ttl_secs {
            next.pending_ttl_secs = v;
        }
        if let Some(v) = patch.request_timeout_secs {
            next.request_timeout_secs = v;
        }
        if let Some(v) = patch.failures_before_disable {
            next.failures_before_disable = v;
        }
        Ok(next)
    }

    /// Checks every field against [`BOUNDS`].
    pub fn validate(&self) -> Result<(), ParamError> {
        self.to_patch().validate()
    }

    /// The fields that differ between two parameter sets, as `key -> (from, to)`.
    ///
    /// This is the evidence half of "an adaptation must be verifiable": before/after is computed,
    /// not asserted.
    pub fn diff(&self, other: &StrategyParams) -> BTreeMap<String, (String, String)> {
        let before = self.to_patch().to_map();
        let after = other.to_patch().to_map();
        before
            .into_iter()
            .filter_map(|(key, from)| {
                let to = after.get(&key)?;
                (from != *to).then(|| (key, (from.to_string(), to.to_string())))
            })
            .collect()
    }
}

impl Default for StrategyParams {
    fn default() -> Self {
        Self::new()
    }
}

/// A partial set of parameters: only the fields that are actually being changed.
///
/// `Option` per field rather than a map, so a typo becomes a deserialization error instead of an
/// entry that nothing reads. A configuration file is written by an agent or a human describing one
/// change; "which fields did you mean" must be answerable by the type, not by convention.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParamPatch {
    /// See [`StrategyParams::punch_interval_ms`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub punch_interval_ms: Option<u64>,
    /// See [`StrategyParams::stun_timeout_ms`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stun_timeout_ms: Option<u64>,
    /// See [`StrategyParams::stun_attempts`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stun_attempts: Option<u32>,
    /// See [`StrategyParams::mapping_refresh_secs`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mapping_refresh_secs: Option<u64>,
    /// See [`StrategyParams::probe_interval_ms`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe_interval_ms: Option<u64>,
    /// See [`StrategyParams::connect_budget_ms`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connect_budget_ms: Option<u64>,
    /// See [`StrategyParams::direct_timeout_ms`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direct_timeout_ms: Option<u64>,
    /// See [`StrategyParams::service_slice_ms`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_slice_ms: Option<u64>,
    /// See [`StrategyParams::registration_ttl_secs`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration_ttl_secs: Option<u64>,
    /// See [`StrategyParams::pending_ttl_secs`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_ttl_secs: Option<u64>,
    /// See [`StrategyParams::request_timeout_secs`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_timeout_secs: Option<u64>,
    /// See [`StrategyParams::failures_before_disable`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failures_before_disable: Option<u32>,
}

impl ParamPatch {
    /// Whether this patch changes anything.
    pub fn is_empty(&self) -> bool {
        self.to_map().is_empty()
    }

    /// Every field this patch names, with its value.
    ///
    /// The one place that knows the field list, so that validation, the journal and the refusal
    /// messages cannot disagree about what "a parameter" is.
    pub fn to_map(&self) -> BTreeMap<String, i64> {
        let mut map = BTreeMap::new();
        let mut put = |key: &str, value: Option<i64>| {
            if let Some(v) = value {
                map.insert(key.to_string(), v);
            }
        };
        put("punch_interval_ms", self.punch_interval_ms.map(|v| v as i64));
        put("stun_timeout_ms", self.stun_timeout_ms.map(|v| v as i64));
        put("stun_attempts", self.stun_attempts.map(|v| v as i64));
        put("mapping_refresh_secs", self.mapping_refresh_secs.map(|v| v as i64));
        put("probe_interval_ms", self.probe_interval_ms.map(|v| v as i64));
        put("connect_budget_ms", self.connect_budget_ms.map(|v| v as i64));
        put("direct_timeout_ms", self.direct_timeout_ms.map(|v| v as i64));
        put("service_slice_ms", self.service_slice_ms.map(|v| v as i64));
        put("registration_ttl_secs", self.registration_ttl_secs.map(|v| v as i64));
        put("pending_ttl_secs", self.pending_ttl_secs.map(|v| v as i64));
        put("request_timeout_secs", self.request_timeout_secs.map(|v| v as i64));
        put("failures_before_disable", self.failures_before_disable.map(|v| v as i64));
        map
    }

    /// The fields of this patch that `other` also names.
    ///
    /// This is how an inverse is computed without anyone deciding what to invert: take the current
    /// values, keep only the fields the change touches, and that subset *is* the patch that undoes
    /// it. A field the change did not name has nothing to revert, so it is not in the answer.
    pub fn restrict_to(&self, other: &ParamPatch) -> ParamPatch {
        let named = other.to_map();
        let kept: BTreeMap<String, i64> = self
            .to_map()
            .into_iter()
            .filter(|(key, _)| named.contains_key(key))
            .collect();
        // A subset of a validated patch is valid by construction; the ranges are per-field.
        Self::from_map(&kept).expect("a subset of a valid patch is valid")
    }

    /// Rebuilds a patch from `key -> value` pairs.
    ///
    /// Used to invert a change: an adaptation records the *values* it replaced, and rolling it back
    /// means turning those values into a patch again. Keeping this here rather than at the call site
    /// means the inverse of a change is produced by the same code that validated the change.
    pub fn from_map(map: &BTreeMap<String, i64>) -> Result<Self, ParamError> {
        let mut patch = Self::default();
        for (key, value) in map {
            patch.set(key, *value)?;
        }
        Ok(patch)
    }

    /// Sets one field by name.
    pub fn set(&mut self, key: &str, value: i64) -> Result<(), ParamError> {
        let (_, floor, ceiling) = BOUNDS
            .iter()
            .find(|(name, _, _)| *name == key)
            .ok_or_else(|| ParamError::UnknownKey(key.to_string()))?;
        if value < *floor || value > *ceiling {
            return Err(ParamError::OutOfRange {
                key: key.to_string(),
                value,
                floor: *floor,
                ceiling: *ceiling,
            });
        }
        let value = value as u64;
        match key {
            "punch_interval_ms" => self.punch_interval_ms = Some(value),
            "stun_timeout_ms" => self.stun_timeout_ms = Some(value),
            "stun_attempts" => self.stun_attempts = Some(value as u32),
            "mapping_refresh_secs" => self.mapping_refresh_secs = Some(value),
            "probe_interval_ms" => self.probe_interval_ms = Some(value),
            "connect_budget_ms" => self.connect_budget_ms = Some(value),
            "direct_timeout_ms" => self.direct_timeout_ms = Some(value),
            "service_slice_ms" => self.service_slice_ms = Some(value),
            "registration_ttl_secs" => self.registration_ttl_secs = Some(value),
            "pending_ttl_secs" => self.pending_ttl_secs = Some(value),
            "request_timeout_secs" => self.request_timeout_secs = Some(value),
            "failures_before_disable" => self.failures_before_disable = Some(value as u32),
            // Unreachable: the key came from BOUNDS, which is the same list this match covers.
            other => return Err(ParamError::UnknownKey(other.to_string())),
        }
        Ok(())
    }

    /// Checks every named field is known and in range.
    ///
    /// Separate from [`ParamPatch::ensure_wired`] on purpose: a *default* is a value this build
    /// uses even when it is not yet overridable, so range-checking and wire-checking cannot be the
    /// same test without making the parameter set invalid by construction.
    pub fn validate(&self) -> Result<(), ParamError> {
        for (key, value) in self.to_map() {
            let (_, floor, ceiling) = BOUNDS
                .iter()
                .find(|(name, _, _)| *name == key)
                .ok_or_else(|| ParamError::UnknownKey(key.clone()))?;
            if value < *floor || value > *ceiling {
                return Err(ParamError::OutOfRange {
                    key,
                    value,
                    floor: *floor,
                    ceiling: *ceiling,
                });
            }
        }
        Ok(())
    }

    /// Checks that every named field is one this build actually reads.
    ///
    /// The failure this prevents: an agent writes a parameter, the file is accepted, and nothing
    /// changes — leaving a belief with no evidence behind it.
    ///
    /// Two declared parameters are **deliberately never wired**: `registration_ttl_secs` and
    /// `pending_ttl_secs` are the *signalling server's* housekeeping, not this client machine's
    /// to tune — an adaptation file on one machine has no business changing how the shared
    /// service treats everyone. Naming them is refused with this same error, which is the
    /// correct behaviour rather than a gap: the refusal says "not read by this build", and these
    /// two never will be. Removing them from the declared set entirely would lose the range check
    /// for whoever runs the server, so they stay declared and unwired.
    pub fn ensure_wired(&self) -> Result<(), ParamError> {
        for key in self.to_map().into_keys() {
            if !StrategyParams::WIRED.contains(&key.as_str()) {
                return Err(ParamError::NotWired(key));
            }
        }
        Ok(())
    }
}

/// Why a patch was refused.
///
/// Structured, because the caller's next move differs: an unknown key is a typo to fix, an
/// out-of-range value is a disagreement about the network to resolve, and a not-yet-wired key is
/// nothing the writer did wrong at all — it is this build being honest about its own state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParamError {
    /// No such parameter.
    UnknownKey(String),
    /// The value is outside the range in which it still means anything.
    OutOfRange {
        /// The parameter.
        key: String,
        /// What was asked for.
        value: i64,
        /// The smallest value that works.
        floor: i64,
        /// The largest value that works.
        ceiling: i64,
    },
    /// The parameter exists but this build does not read it yet.
    NotWired(String),
}

impl std::fmt::Display for ParamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownKey(key) => write!(f, "unknown strategy parameter `{key}`"),
            Self::OutOfRange { key, value, floor, ceiling } => write!(
                f,
                "`{key} = {value}` is outside the usable range {floor}..={ceiling}"
            ),
            Self::NotWired(key) => write!(
                f,
                "`{key}` is declared but not read by this build (wired: {})",
                StrategyParams::WIRED.join(", ")
            ),
        }
    }
}

impl std::error::Error for ParamError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_defaults_are_the_constants_they_replaced() {
        // The point of the parameter surface is where the numbers come from, not what they are.
        // If this fails, introducing it changed behaviour.
        let params = StrategyParams::default();
        assert_eq!(params.punch_interval_ms, nearlink_plugin_abi::PUNCH_INTERVAL_MS);
        assert_eq!(
            params.failures_before_disable,
            nearlink_plugin_abi::FAILURES_BEFORE_DISABLE
        );
        assert_eq!(params.connect_budget_ms, 1500);
        assert_eq!(params.stun_attempts, 3);
        assert!(params.validate().is_ok(), "the defaults must be inside their own bounds");
    }

    #[test]
    fn a_patch_changes_only_what_it_names() {
        let patch: ParamPatch = serde_json::from_str(r#"{"punch_interval_ms": 80}"#).unwrap();
        let next = StrategyParams::default().overlay(&patch).unwrap();
        assert_eq!(next.punch_interval_ms, 80);
        assert_eq!(
            next.stun_timeout_ms,
            StrategyParams::default().stun_timeout_ms,
            "a layer must not restate the layers below it"
        );
    }

    #[test]
    fn an_unknown_key_is_a_deserialization_error_not_a_silent_no_op() {
        let result: Result<ParamPatch, _> =
            serde_json::from_str(r#"{"punch_intervall_ms": 80}"#);
        assert!(result.is_err(), "a typo must not become a parameter nothing reads");
    }

    #[test]
    fn a_value_outside_the_usable_range_is_refused_with_the_range() {
        let patch = ParamPatch { punch_interval_ms: Some(1), ..Default::default() };
        match patch.validate() {
            Err(ParamError::OutOfRange { key, value, floor, ceiling }) => {
                assert_eq!(key, "punch_interval_ms");
                assert_eq!((value, floor, ceiling), (1, 20, 2000));
            }
            other => panic!("expected a range refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_declared_but_unwired_parameter_fails_loudly() {
        // The failure this prevents: an agent writes `stun_timeout_ms`, the file is accepted, and
        // nothing changes — leaving a belief with no evidence behind it.
        // `registration_ttl_secs` is the pair deliberately never wired: it belongs to the
        // signalling server, not to a client machine's adaptation file. The refusal is the
        // correct behaviour — see `ensure_wired`'s documentation.
        let patch = ParamPatch { registration_ttl_secs: Some(600), ..Default::default() };
        assert!(patch.validate().is_ok(), "the value itself is fine");
        assert_eq!(patch.ensure_wired(), Err(ParamError::NotWired("registration_ttl_secs".into())));
        assert!(!StrategyParams::WIRED.contains(&"registration_ttl_secs"));
    }

    #[test]
    fn a_diff_names_the_fields_that_changed_and_their_before_and_after() {
        let before = StrategyParams::default();
        let after = before
            .overlay(&ParamPatch { punch_interval_ms: Some(60), ..Default::default() })
            .unwrap();
        let diff = before.diff(&after);
        assert_eq!(diff.len(), 1);
        assert_eq!(diff["punch_interval_ms"], ("150".to_string(), "60".to_string()));
    }

    #[test]
    fn a_change_can_be_inverted_by_the_values_it_replaced() {
        // This is what makes an adaptation revertible: the inverse is data the runtime held, not a
        // decision someone has to make again later.
        let before = StrategyParams::default();
        let patch = ParamPatch { punch_interval_ms: Some(60), ..Default::default() };
        let after = before.overlay(&patch).unwrap();

        let inverse =
            ParamPatch::from_map(&before.to_patch().restrict_to(&patch).to_map()).unwrap();
        let restored = after.overlay(&inverse).unwrap();
        assert_eq!(restored, before, "applying the inverse must return to the previous values");
    }

    #[test]
    fn bounds_cover_every_field() {
        // A field with no bounds is a field nothing validates.
        let mut named: Vec<String> =
            StrategyParams::default().to_patch().to_map().into_keys().collect();
        let mut bounded: Vec<String> = BOUNDS.iter().map(|(k, _, _)| (*k).to_string()).collect();
        named.sort();
        bounded.sort();
        assert_eq!(named, bounded, "BOUNDS and the parameter set must not drift apart");
    }
}
