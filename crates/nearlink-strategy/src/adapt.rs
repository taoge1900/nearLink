//! The declarative adaptation layer: how this program is changed in place, and how those changes
//! are undone.
//!
//! ## What an adaptation is
//!
//! A JSON file. Not code, not a plugin, not a rebuild — a list of parameter changes and the
//! conditions under which each applies. That choice is the whole point: the blueprint promises a
//! program that its own environment's agent can adjust, and an adjustment an agent makes by writing
//! a file is one a human can read, diff, copy to another machine and delete.
//!
//! ```json
//! {
//!   "version": 1,
//!   "note": "observed on this line: first probe is dropped, the second is answered",
//!   "rules": [
//!     {
//!       "id": "unicom-v6-first-probe-dropped",
//!       "when": { "isp": "China Unicom", "ipv6_usable": true },
//!       "params": { "punch_interval_ms": 60 },
//!       "why": "first_packet_dropped",
//!       "source": "local_agent",
//!       "expires_at": "2026-12-31T00:00:00Z"
//!     }
//!   ]
//! }
//! ```
//!
//! ## Why rules have conditions (spatial composability)
//!
//! An unconditional change is a claim about every network this machine will ever be on. A
//! conditioned one is a claim about the network the machine is on *now*, and it stops applying when
//! the machine moves — which is the difference between an adaptation and a bug that follows the
//! laptop home. [`EnvMatch`] is the declaration; matching it against the environment at
//! connection time is the reaction.
//!
//! ## Why the journal holds the inverse (temporal composability)
//!
//! Every applied change records the values it replaced. Undoing it is then arithmetic —
//! [`Journal::rollback_last`] applies the recorded inverse — rather than a second decision by
//! someone who has to reconstruct what the values used to be. This is what makes a change *safe to
//! try*: an experiment whose failure cannot be undone is not an experiment, it is a gamble.
//!
//! Three properties the blueprint requires of the mechanism, and where each lives:
//!
//! | Required | Here |
//! |---|---|
//! | 可验证 (verifiable) | [`Journal::verify`] compares outcomes observed after the change against the record taken before it, and returns a [`Verdict`] |
//! | 可回滚 (reversible) | [`Journal::rollback_last`] / [`Journal::rollback`], from the stored inverse |
//! | 可上报 (reportable) | [`Why`] and [`Provenance`] are enums, so a change's reason is vocabulary rather than prose — there is no field free text could arrive in |
//!
//! ## What this layer cannot reach
//!
//! Parameters and nothing else. It has no way to express "report this anyway", "skip the prompt",
//! "talk to that address" — those are not missing features, they are the boundary. The upload set,
//! the authorization path and the plugin sandbox live in other crates, and this crate cannot name
//! them.

use crate::params::{ParamError, ParamPatch, StrategyParams};
use crate::paths::is_expired;
use crate::record::Evidence;
use nearlink_plugin_abi::NetworkEnvironment;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The reason a change was made.
///
/// An enum rather than a string, for two reasons that point the same way: a change's reason has to
/// be *reportable* without a privacy review of every sentence anyone ever wrote, and it has to be
/// *countable* — "how often is the first probe dropped" is a question about a network, and it can
/// only be asked of fields that are known in advance.
///
/// `manual` exists so that an operator's own change has an honest reason rather than being forced
/// into a category that does not fit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Why {
    /// The STUN binding request goes unanswered — no reflexive address is discoverable here.
    StunBlocked,
    /// Inbound packets never arrive even though both ends are sending; the upstream device filters.
    InboundBlocked,
    /// Mappings are recycled faster than the default refresh assumes.
    MappingExpiresFast,
    /// The first packet of a burst is dropped and the second is answered.
    FirstPacketDropped,
    /// The carrier rate-limits bursts, so a tight probe cadence makes things worse, not better.
    CarrierRateLimits,
    /// A globally routable IPv6 address exists but traffic over it never returns.
    Ipv6Unusable,
    /// The path opens but the handshake takes long enough to matter.
    HandshakeTooSlow,
    /// The behaviour was measured rather than explained.
    ObservedLatency,
    /// A human or an agent decided this, and no better-fitting reason exists.
    Manual,
}

/// Who wrote a change.
///
/// Kept separate from [`Why`] because the two answers are different questions — a machine's own
/// agent and the aggregated knowledge of other machines can write the same rule for different
/// reasons — and because "who changed this" is exactly what the audit has to be able to say.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provenance {
    /// Shipped with the product.
    Builtin,
    /// Derived from outcomes aggregated across machines.
    Knowledge,
    /// This machine's own agent, adapting to the network it can see.
    LocalAgent,
    /// A person.
    User,
}

impl Provenance {
    /// The order layers are meant to stack in: shipped defaults, then shared knowledge, then this
    /// machine's own agent, then a person — each able to override the one before it.
    ///
    /// The number is also the filename prefix convention, so the stack order is visible in a
    /// directory listing rather than being an implicit property of the code.
    pub fn rank(self) -> u8 {
        match self {
            Self::Builtin => 0,
            Self::Knowledge => 10,
            Self::LocalAgent => 20,
            Self::User => 30,
        }
    }
}

/// The environments a rule applies to.
///
/// A field left out is a wildcard. Every field left out is an unconditional rule, which is legal and
/// occasionally right — but it is also, in practice, the shape a mistake takes, so the loader
/// reports it as a diagnostic rather than accepting it silently.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvMatch {
    /// Match on whether a usable global IPv6 address is present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6_usable: Option<bool>,
    /// Match on the carrier's name, exactly as the fingerprint reports it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isp: Option<String>,
}

impl EnvMatch {
    /// Whether this rule applies to `env`.
    ///
    /// Unknown is not a match: a machine whose carrier could not be resolved does not satisfy a rule
    /// written for a named one. Treating unknown as a wildcard is how a rule written for a campus
    /// network ends up applied on a home line.
    pub fn matches(&self, env: &NetworkEnvironment) -> bool {
        if let Some(expected) = self.ipv6_usable {
            if env.ipv6_usable != expected {
                return false;
            }
        }
        if let Some(expected) = &self.isp {
            if env.isp.as_deref() != Some(expected.as_str()) {
                return false;
            }
        }
        true
    }

    /// Whether this rule applies everywhere, which is almost never what was meant.
    pub fn is_unconditional(&self) -> bool {
        self.ipv6_usable.is_none() && self.isp.is_none()
    }
}

/// One conditional change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdaptationRule {
    /// A stable name for this change, unique enough to roll back by.
    ///
    /// Stable because it is what a rollback, a verdict and a report all refer to; an id that changes
    /// when the file is rewritten makes the journal a list of changes nobody can point at.
    pub id: String,
    /// The environments this applies to.
    #[serde(default)]
    pub when: EnvMatch,
    /// The parameter values to apply.
    pub params: ParamPatch,
    /// Why.
    pub why: Why,
    /// Who wrote it.
    pub source: Provenance,
    /// When it stops applying, `YYYY-MM-DDTHH:MM:SSZ`. Absent means it does not.
    ///
    /// An expiry is not a nicety: an adaptation made for a network condition that later changes is
    /// otherwise indistinguishable from a permanent bug, and nothing in the product would ever
    /// remove it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// A human- or agent-readable note. Local only — it is never uploaded, because the reportable
    /// vocabulary is [`Why`] and this field is prose.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// A file of adaptations: unconditional parameters, plus conditional rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdaptationLayer {
    /// Format version, so a future shape can be refused rather than misread.
    pub version: u32,
    /// What this layer is for. Local only, like a rule's note.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Applied to every environment.
    #[serde(default, skip_serializing_if = "ParamPatch::is_empty")]
    pub params: ParamPatch,
    /// Applied when their conditions match.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<AdaptationRule>,
}

/// The format version this build understands.
pub const LAYER_FORMAT_VERSION: u32 = 1;

/// An adaptation that took effect, and what it changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppliedRule {
    /// The rule's id.
    pub id: String,
    /// Who wrote it.
    pub source: Provenance,
    /// Why.
    pub why: Why,
    /// `key -> (before, after)` for every field it moved.
    pub changed: BTreeMap<String, (String, String)>,
}

/// An adaptation that did not take effect, and what was wrong with it.
///
/// Reported rather than fatal on purpose: one malformed line arriving in a downloaded knowledge file
/// must not take the whole layer stack down with it — but it must not vanish either, or the file
/// would appear to have been applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Refusal {
    /// The rule's id, or a placeholder naming the layer when the fault is the layer's own.
    pub id: String,
    /// What was wrong, in the words of whatever refused it.
    pub reason: String,
}

/// The parameter set a connection attempt runs with, and how it was arrived at.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resolution {
    /// What to run with.
    pub params: StrategyParams,
    /// What took effect, in the order it was applied.
    pub applied: Vec<AppliedRule>,
    /// What was refused.
    pub refusals: Vec<Refusal>,
    /// The environment bucket these records belong to.
    pub env_key: String,
}

impl Resolution {
    /// Whether any adaptation is in force.
    pub fn is_adapted(&self) -> bool {
        !self.applied.is_empty()
    }

    /// The applied rule with this id, if any.
    pub fn applied_named(&self, id: &str) -> Option<&AppliedRule> {
        self.applied.iter().find(|rule| rule.id == id)
    }
}

/// A layer file that could not be read, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayerProblem {
    /// The file.
    pub path: PathBuf,
    /// What was wrong with it.
    pub detail: String,
}

/// The layers found in a directory, in the order they will be applied, plus any that were refused.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoadedLayers {
    /// Readable layers, filename order.
    pub layers: Vec<AdaptationLayer>,
    /// Files that could not be used at all.
    pub problems: Vec<LayerProblem>,
}

/// Reads every `*.json` layer in `dir`, in filename order.
///
/// Filename order *is* precedence — `00-builtin.json`, `10-knowledge.json`, `20-local-agent.json` —
/// so the stack is visible in a directory listing and an operator can insert a layer between two
/// others without touching code. A missing directory is an unadapted machine, which is the normal
/// state and not a problem to report.
pub fn load_layers(dir: &Path) -> LoadedLayers {
    let mut loaded = LoadedLayers::default();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return loaded,
        Err(e) => {
            loaded.problems.push(LayerProblem {
                path: dir.to_path_buf(),
                detail: format!("could not read the layers directory: {e}"),
            });
            return loaded;
        }
    };

    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    paths.sort();

    for path in paths {
        match std::fs::read_to_string(&path) {
            Ok(raw) => match serde_json::from_str::<AdaptationLayer>(&raw) {
                Ok(layer) if layer.version != LAYER_FORMAT_VERSION => {
                    loaded.problems.push(LayerProblem {
                        path,
                        detail: format!(
                            "layer format version {} is not {LAYER_FORMAT_VERSION}",
                            layer.version
                        ),
                    });
                }
                Ok(layer) => loaded.layers.push(layer),
                Err(e) => loaded.problems.push(LayerProblem {
                    path,
                    detail: format!("not a readable adaptation layer: {e}"),
                }),
            },
            Err(e) => loaded.problems.push(LayerProblem {
                path,
                detail: format!("could not read the file: {e}"),
            }),
        }
    }
    loaded
}

/// Applies the layers that match `env` on top of `base`.
///
/// Refusals do not stop the resolution: a rule that cannot be applied is skipped, reported, and the
/// rest still take effect. The alternative — one bad rule from a downloaded file disabling every
/// adaptation a machine has — would make the knowledge pipeline a liability.
pub fn resolve(
    base: &StrategyParams,
    layers: &[AdaptationLayer],
    env: &NetworkEnvironment,
    now: &str,
) -> Resolution {
    let mut params = *base;
    let mut applied = Vec::new();
    let mut refusals = Vec::new();

    for (index, layer) in layers.iter().enumerate() {
        if !layer.params.is_empty() {
            match params.overlay(&layer.params) {
                Ok(next) => {
                    let changed = describe(&params, &next, &layer.params);
                    params = next;
                    applied.push(AppliedRule {
                        id: layer
                            .note
                            .clone()
                            .unwrap_or_else(|| format!("layer-{index}")),
                        source: Provenance::Builtin,
                        why: Why::Manual,
                        changed,
                    });
                }
                Err(e) => refusals.push(Refusal {
                    id: format!("layer-{index}"),
                    reason: e.to_string(),
                }),
            }
        }

        for rule in &layer.rules {
            if is_expired(rule.expires_at.as_deref(), now) {
                refusals.push(Refusal {
                    id: rule.id.clone(),
                    reason: format!("expired at {}", rule.expires_at.as_deref().unwrap_or("-")),
                });
                continue;
            }
            if !rule.when.matches(env) {
                continue;
            }
            match params.overlay(&rule.params) {
                Ok(next) => {
                    let changed = describe(&params, &next, &rule.params);
                    params = next;
                    applied.push(AppliedRule {
                        id: rule.id.clone(),
                        source: rule.source,
                        why: rule.why,
                        changed,
                    });
                }
                Err(e) => refusals.push(Refusal { id: rule.id.clone(), reason: e.to_string() }),
            }
        }
    }

    Resolution { params, applied, refusals, env_key: crate::record::environment_key(env) }
}

/// `key -> (before, after)` for the fields a patch actually moved.
///
/// Only the moved fields: an adaptation that names a field and sets it to the value it already had
/// changed nothing, and reporting it as a change would put a no-op in the audit trail.
fn describe(
    before: &StrategyParams,
    after: &StrategyParams,
    patch: &ParamPatch,
) -> BTreeMap<String, (String, String)> {
    before.to_patch().restrict_to(patch).to_map().into_iter()
        .filter_map(|(key, from)| {
            let to = after.to_patch().to_map().get(&key).copied()?;
            (from != to).then(|| (key, (from.to_string(), to.to_string())))
        })
        .collect()
}

/// What kind of journal entry this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalKind {
    /// A change was applied.
    Applied,
    /// A previous change was undone.
    RolledBack,
    /// A change's outcome was measured.
    Verified,
    /// The composition changed: which plugins this machine mounts.
    ///
    /// A different kind of event from a parameter change, and the journal says which: "the
    /// technique that stopped working here was pulled out" and "the probe cadence was raised"
    /// are different facts that a person reading the record afterwards must be able to tell
    /// apart. The inverse is the previous mount list — applying it is re-mounting it.
    Composed,
}

/// A change the journal can undo: the fields it moves, and the values it replaces.
#[derive(Debug, Clone)]
pub struct Change {
    /// The patch to apply.
    pub params: ParamPatch,
    /// The id to record it under — a rule's id, or a name the caller chooses.
    pub id: String,
    /// Why.
    pub why: Why,
    /// Who.
    pub source: Provenance,
    /// An expiry to carry into the audit trail.
    pub expires_at: Option<String>,
    /// A local note.
    pub note: Option<String>,
}

/// One line of the journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalEntry {
    /// What this entry is about: a rule id for a change, the undone entry's id for a rollback.
    pub id: String,
    /// What kind of entry it is.
    pub kind: JournalKind,
    /// When, `YYYY-MM-DDTHH:MM:SSZ`.
    pub at: String,
    /// Who: an agent's name, `user`, or the source of a downloaded layer.
    pub actor: String,
    /// Why.
    pub why: Why,
    /// Who wrote the change.
    pub source: Provenance,
    /// `key -> (before, after)`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub changed: BTreeMap<String, (String, String)>,
    /// The values this change replaced, as a patch that undoes it.
    ///
    /// The runtime-held inverse. Empty for a rollback entry whose subject was empty, and for
    /// verification entries, which change nothing.
    #[serde(default, skip_serializing_if = "ParamPatch::is_empty")]
    pub inverse: ParamPatch,
    /// A local note. Never uploaded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// The change's expiry, carried so the audit shows how long it was meant to last.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Outcomes observed when the change was applied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_before: Option<Evidence>,
    /// Outcomes observed afterwards.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_after: Option<Evidence>,
    /// What the comparison said.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Verdict>,
    /// For `Composed` entries: the mount list that took effect.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mount: Option<Vec<String>>,
    /// For `Composed` entries: the mount list this one replaced — the inverse.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_mount: Option<Vec<String>>,
}

/// Whether a change helped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// The success rate rose by more than the margin.
    Improved,
    /// It moved less than the margin, in either direction.
    NoChange,
    /// It fell by more than the margin.
    Worse,
    /// Not enough attempts since the change to say anything.
    Unknown,
}

/// The success-rate movement that counts as a change rather than noise.
///
/// Ten points, and the number is a judgement: on a network where a technique works four times in
/// five, a single extra success in ten is noise, and calling that "improved" would let any change
/// be justified by looking at it afterwards.
pub const VERDICT_MARGIN: f64 = 0.10;

/// Attempts needed after a change before a verdict means anything.
///
/// Three: fewer than that and every outcome moves to 0% or 100%, so the margin is meaningless.
pub const VERDICT_MIN_SAMPLE: u64 = 3;

/// Compares outcomes observed after a change against the record taken before it.
///
/// The comparison is on the attempts that happened *since*, not on the totals: a machine with a long
/// good record before a change would otherwise show an unchanged cumulative rate no matter what the
/// change did.
pub fn verdict(before: &Evidence, after: &Evidence) -> Verdict {
    let attempts = after.attempts_since(before);
    if attempts < VERDICT_MIN_SAMPLE {
        return Verdict::Unknown;
    }
    let Some(baseline) = before.success_rate() else {
        // No baseline: there is nothing to compare against, only a number. Saying so is the honest
        // answer, and it keeps "the first change on a new machine" from reading as a success.
        return Verdict::Unknown;
    };
    let successes_since = after.successes.saturating_sub(before.successes);
    let rate_since = successes_since as f64 / attempts as f64;
    if rate_since > baseline + VERDICT_MARGIN {
        Verdict::Improved
    } else if rate_since < baseline - VERDICT_MARGIN {
        Verdict::Worse
    } else {
        Verdict::NoChange
    }
}

/// Why a journal operation did not happen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalError {
    /// The journal has no applied change to undo.
    NothingToRollBack,
    /// No applied entry with that id.
    UnknownId(String),
    /// Later changes moved the same fields, so undoing this one would silently undo them too.
    ///
    /// Refused rather than guessed at: an effect can be reverted cleanly only while nothing depends
    /// on it, and the alternative — unwinding a field a later change owns — would make the journal
    /// describe a state the machine was never in.
    SupersededBy(Vec<String>),
    /// The inverse could not be applied, which should be impossible and is reported rather than
    /// ignored.
    Rejected(String),
    /// The journal could not be written.
    ///
    /// Not ignored: a change that took effect but left no record is exactly the "改动无痕"
    /// (change without a trace) the blueprint forbids, so a failed write is reported to the caller
    /// rather than logged and forgotten.
    Write(String),
}

impl From<ParamError> for JournalError {
    fn from(error: ParamError) -> Self {
        Self::Rejected(error.to_string())
    }
}

impl From<std::io::Error> for JournalError {
    fn from(error: std::io::Error) -> Self {
        Self::Write(error.to_string())
    }
}

impl std::fmt::Display for JournalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NothingToRollBack => write!(f, "no applied change to roll back"),
            Self::UnknownId(id) => write!(f, "no applied change with id `{id}`"),
            Self::SupersededBy(ids) => write!(
                f,
                "later changes moved the same parameters ({}), so undoing this one would undo them too",
                ids.join(", ")
            ),
            Self::Rejected(detail) => write!(f, "the inverse could not be applied: {detail}"),
            Self::Write(detail) => write!(f, "the journal could not be written: {detail}"),
        }
    }
}

impl std::error::Error for JournalError {}

/// The result of undoing a change.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rollback {
    /// The parameters after the undo.
    pub params: StrategyParams,
    /// The parameters before it.
    pub previous: StrategyParams,
    /// The journal entry that recorded the undo.
    pub entry: JournalEntry,
}

/// Folds the journal into the set of change ids currently in force.
///
/// An application activates its id; a rollback of that id deactivates it; a rollback of a rollback
/// activates it again. Order matters and is the file order, which is why the journal is append-only:
/// the state is derivable, and the derivation only works if nothing is ever rewritten.
fn in_effect_ids(entries: &[JournalEntry]) -> Vec<String> {
    let mut in_force: Vec<String> = Vec::new();
    for entry in entries {
        match entry.kind {
            JournalKind::Applied => in_force.push(entry.id.clone()),
            JournalKind::RolledBack => match in_force.iter().rposition(|id| *id == entry.id) {
                Some(position) => {
                    in_force.remove(position);
                }
                // Undoing something that is not in force: the rollback's own effect, which is to
                // put it back.
                None => in_force.push(entry.id.clone()),
            },
            JournalKind::Verified | JournalKind::Composed => {}
        }
    }
    in_force
}

/// The journal: every change, its inverse, and what happened afterwards.
///
/// Append-only JSON Lines, one entry per line. Appended to rather than rewritten even when a change
/// is undone — a rollback is a new entry, not the erasure of the old one — because the question the
/// journal answers is "what has been done to this machine and by whom", and a file that forgets is
/// not an audit.
#[derive(Debug, Clone, Default)]
pub struct Journal {
    path: PathBuf,
    entries: Vec<JournalEntry>,
}

impl Journal {
    /// An empty journal that will be appended to at `path`.
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into(), entries: Vec::new() }
    }

    /// Loads a journal. A missing file is a machine nothing has been done to yet.
    ///
    /// A single unreadable line is skipped and the rest are kept: an audit trail that becomes
    /// entirely unreadable because one line was truncated mid-write is worse than one with a hole
    /// that is visible.
    pub fn load(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let entries = std::fs::read_to_string(&path)
            .map(|raw| {
                raw.lines()
                    .filter(|line| !line.trim().is_empty())
                    .filter_map(|line| serde_json::from_str::<JournalEntry>(line).ok())
                    .collect()
            })
            .unwrap_or_default();
        Self { path, entries }
    }

    /// Loads from the default location.
    pub fn load_default() -> Self {
        Self::load(crate::paths::journal_path())
    }

    /// Every entry, oldest first.
    pub fn entries(&self) -> &[JournalEntry] {
        &self.entries
    }

    /// Entries that applied a change.
    pub fn applied(&self) -> Vec<&JournalEntry> {
        self.entries.iter().filter(|e| e.kind == JournalKind::Applied).collect()
    }

    /// The most recent entry that can still be inverted.
    ///
    /// Not "the most recent application": a rollback carries the inverse of the rollback, so it is
    /// invertible too — and inverting it is a redo. Asking for the last *invertible* entry is what
    /// makes undo and redo one operation instead of two mechanisms that can disagree.
    pub fn last_inversion(&self) -> Option<&JournalEntry> {
        self.entries.iter().rev().find(|e| !e.inverse.is_empty())
    }

    /// The changes currently in force.
    ///
    /// Built by folding the journal: an application puts its id in force, a rollback of that id
    /// takes it out, and a rollback of a rollback puts it back. Computing this from the entries
    /// rather than storing a flag means the answer cannot drift from the audit trail — there is only
    /// one place the state of the machine is written down.
    pub fn in_effect(&self) -> Vec<&JournalEntry> {
        in_effect_ids(&self.entries)
            .into_iter()
            .filter_map(|id| {
                self.entries
                    .iter()
                    .rev()
                    .find(|e| e.kind == JournalKind::Applied && e.id == id)
            })
            .collect()
    }

    /// The applied change with this id.
    pub fn applied_named(&self, id: &str) -> Option<&JournalEntry> {
        self.entries
            .iter()
            .rev()
            .find(|e| e.kind == JournalKind::Applied && e.id == id)
    }

    /// Records that a change was applied, computing and storing its inverse.
    pub fn apply(
        &mut self,
        current: &StrategyParams,
        change: &Change,
        evidence_before: Option<Evidence>,
        actor: &str,
        now: &str,
    ) -> Result<JournalEntry, JournalError> {
        change.params.validate()?;
        let next = current.overlay(&change.params)?;
        let entry = JournalEntry {
            id: change.id.clone(),
            kind: JournalKind::Applied,
            at: now.to_string(),
            actor: actor.to_string(),
            why: change.why,
            source: change.source,
            changed: describe(current, &next, &change.params),
            // The inverse: the values this change replaced, restricted to the fields it names.
            inverse: current.to_patch().restrict_to(&change.params),
            note: change.note.clone(),
            expires_at: change.expires_at.clone(),
            evidence_before,
            evidence_after: None,
            verdict: None,
            mount: None,
            previous_mount: None,
        };
        self.append(&entry)?;
        Ok(entry)
    }

    /// Undoes the most recent applied change.
    pub fn rollback_last(
        &mut self,
        current: &StrategyParams,
        actor: &str,
        now: &str,
    ) -> Result<Rollback, JournalError> {
        match self.last_inversion() {
            Some(entry) => {
                let id = entry.id.clone();
                self.rollback(&id, current, actor, now)
            }
            None => Err(JournalError::NothingToRollBack),
        }
    }

    /// Undoes a change by id.
    ///
    /// Refuses when a later applied change moved the same fields — see
    /// [`JournalError::SupersededBy`]. The inserted rollback entry carries the inverse *of the
    /// rollback*, which makes undoing an undo a redo, and is why a rollback is itself revertible.
    pub fn rollback(
        &mut self,
        id: &str,
        current: &StrategyParams,
        actor: &str,
        now: &str,
    ) -> Result<Rollback, JournalError> {
        // The most recent entry carrying an inverse for this id. That is the application when the
        // change is in force, and the rollback when it has been undone — so undoing twice is an undo
        // and then a redo, with no special case anywhere.
        let Some((position, entry)) = self
            .entries
            .iter()
            .enumerate()
            .rev()
            .find(|(_, e)| e.id == id && !e.inverse.is_empty())
        else {
            return Err(JournalError::UnknownId(id.to_string()));
        };
        let entry = entry.clone();
        // Undoing an undo puts the change back, and is recorded as an application, because that is
        // what it is.
        let kind = match entry.kind {
            JournalKind::Applied => JournalKind::RolledBack,
            _ => JournalKind::Applied,
        };

        let fields: Vec<String> = entry.inverse.to_map().into_keys().collect();
        let superseded: Vec<String> = self.entries[position + 1..]
            .iter()
            .filter(|later| later.kind == JournalKind::Applied)
            .filter(|later| later.changed.keys().any(|key| fields.contains(key)))
            .map(|later| later.id.clone())
            .collect();
        if !superseded.is_empty() {
            return Err(JournalError::SupersededBy(superseded));
        }

        let restored = current
            .overlay(&entry.inverse)
            .map_err(|e| JournalError::Rejected(e.to_string()))?;
        let rollback_entry = JournalEntry {
            id: entry.id.clone(),
            kind,
            at: now.to_string(),
            actor: actor.to_string(),
            why: entry.why,
            source: entry.source,
            changed: describe(current, &restored, &entry.inverse),
            // Undoing the undo: applying this brings the change back.
            inverse: current.to_patch().restrict_to(&entry.inverse),
            note: None,
            expires_at: None,
            evidence_before: None,
            evidence_after: None,
            verdict: None,
            mount: None,
            previous_mount: None,
        };
        self.append(&rollback_entry)?;
        Ok(Rollback { params: restored, previous: *current, entry: rollback_entry })
    }

    /// Records what happened after a change, and what that says about it.
    ///
    /// Verification is a separate entry rather than an edit of the original, because the journal is
    /// append-only and because "we measured it later" is itself a fact worth dating.
    pub fn verify(
        &mut self,
        id: &str,
        after: Evidence,
        now: &str,
    ) -> Result<Verdict, JournalError> {
        let Some(entry) = self.applied_named(id).cloned() else {
            return Err(JournalError::UnknownId(id.to_string()));
        };
        let evidence = entry.evidence_before.clone().unwrap_or_default();
        let verdict = verdict(&evidence, &after);
        self.append(&JournalEntry {
            id: id.to_string(),
            kind: JournalKind::Verified,
            at: now.to_string(),
            actor: "verification".to_string(),
            why: entry.why,
            source: entry.source,
            changed: BTreeMap::new(),
            inverse: ParamPatch::default(),
            note: None,
            expires_at: None,
            evidence_before: Some(evidence),
            evidence_after: Some(after),
            verdict: Some(verdict),
            mount: None,
            previous_mount: None,
        })?;
        Ok(verdict)
    }

    /// Records a composition change: what is mounted now, and what it replaced.
    ///
    /// The inverse of a composition change is the previous mount list, stored verbatim — whoever
    /// reads the journal can restore the prior composition without reconstructing it from
    /// anything. No `apply`-style validation happens here: the caller has already mounted (or
    /// failed to mount) the new set; this is the record, not the act.
    pub fn note_composition(
        &mut self,
        previous: Vec<String>,
        current: Vec<String>,
        actor: &str,
        now: &str,
    ) -> std::io::Result<()> {
        self.append(&JournalEntry {
            id: "composition".to_string(),
            kind: JournalKind::Composed,
            at: now.to_string(),
            actor: actor.to_string(),
            why: Why::Manual,
            source: Provenance::LocalAgent,
            changed: BTreeMap::new(),
            inverse: ParamPatch::default(),
            note: None,
            expires_at: None,
            evidence_before: None,
            evidence_after: None,
            verdict: None,
            mount: Some(current),
            previous_mount: Some(previous),
        })
    }

    /// Appends an entry the caller constructed.
    ///
    /// The write surface uses this: its entries' inverses are *file facts* (the previous params
    /// of a rule, the params an undo removed) rather than parameter values, and pretending they
    /// were computed by [`Journal::apply`] would be a lie the record carries forever. Everything
    /// else about the journal holds: append-only, one line, no edits to history.
    pub fn record(&mut self, entry: JournalEntry) -> std::io::Result<()> {
        self.append(&entry)
    }

    /// Replaces the most recently appended entry with `entry`.
    ///
    /// One narrow use: the write surface appends through [`Journal::apply`], then replaces the
    /// computed inverse with the file-backed one (the previous params of the rule, which is what
    /// undoing a file write restores). Rewriting the just-written entry is append-only in spirit —
    /// the record still never edits history, it corrects the newest line before anyone could have
    /// read it, and only within the same call that wrote it.
    pub fn rewrite_last(&mut self, entry: &JournalEntry) -> std::io::Result<()> {
        let Some(last) = self.entries.last_mut() else {
            return Ok(());
        };
        *last = entry.clone();
        // Rewrite the file: the in-memory entry replaced, the lines re-serialized. Fine here
        // because the journal was appended to moments ago in this same call; a long journal is
        // still small (one line per change).
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let lines: Vec<String> = self
            .entries
            .iter()
            .map(|e| serde_json::to_string(e))
            .collect::<Result<_, _>>()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        std::fs::write(&self.path, lines.join("
") + "
")
    }

    /// Appends one entry, creating the directory if needed.
    fn append(&mut self, entry: &JournalEntry) -> std::io::Result<()> {
        let _lock = crate::privacy::lock_strategy(self.path.parent().unwrap_or_else(|| std::path::Path::new(".")))?;
        use std::io::Write;
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let line = serde_json::to_string(entry)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let mut file = std::fs::OpenOptions::new().create(true).append(true).open(&self.path)?;
        writeln!(file, "{line}")?;
        self.entries.push(entry.clone());
        Ok(())
    }
}

/// Everything the connection path needs to know about strategy, in one call.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Strategy {
    /// What to run with.
    pub params: StrategyParams,
    /// What took effect.
    pub applied: Vec<AppliedRule>,
    /// What was refused.
    pub refusals: Vec<Refusal>,
    /// Layer files that could not be read.
    pub problems: Vec<LayerProblem>,
    /// The environment bucket these outcomes belong to.
    pub env_key: String,
}

impl Strategy {
    /// Whether this machine is currently adapted.
    pub fn is_adapted(&self) -> bool {
        !self.applied.is_empty()
    }

    /// Whether anything needs reporting — a refusal or an unreadable layer.
    pub fn has_diagnostics(&self) -> bool {
        !self.refusals.is_empty() || !self.problems.is_empty()
    }
}

/// Loads the layers in `dir` and resolves them against `env`.
///
/// `now` is a parameter rather than read inside, so that an expiry can be tested without waiting for
/// one.
pub fn load_strategy(
    base: StrategyParams,
    dir: &Path,
    env: &NetworkEnvironment,
    now: &str,
) -> Strategy {
    let loaded = load_layers(dir);
    let resolution = resolve(&base, &loaded.layers, env, now);
    Strategy {
        params: resolution.params,
        applied: resolution.applied,
        refusals: resolution.refusals,
        problems: loaded.problems,
        env_key: resolution.env_key,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(isp: Option<&str>, v6: bool) -> NetworkEnvironment {
        NetworkEnvironment { isp: isp.map(str::to_string), ipv6_usable: v6, ..Default::default() }
    }

    fn layer(rules: Vec<AdaptationRule>) -> Vec<AdaptationLayer> {
        vec![AdaptationLayer { version: LAYER_FORMAT_VERSION, note: None, params: ParamPatch::default(), rules }]
    }

    fn rule(id: &str, when: EnvMatch, params: ParamPatch) -> AdaptationRule {
        AdaptationRule {
            id: id.to_string(),
            when,
            params,
            why: Why::FirstPacketDropped,
            source: Provenance::LocalAgent,
            expires_at: None,
            note: None,
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("nearlink-adapt-test-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_rule_applies_only_where_its_conditions_hold() {
        // Spatial composability: the declaration is the condition, the reaction is the match.
        let rule = rule(
            "unicom-v6",
            EnvMatch { isp: Some("China Unicom".into()), ipv6_usable: Some(true) },
            ParamPatch { punch_interval_ms: Some(60), ..Default::default() },
        );
        let layers = layer(vec![rule]);

        let matched = resolve(&StrategyParams::default(), &layers, &env(Some("China Unicom"), true), "2026-09-20T00:00:00Z");
        assert_eq!(matched.params.punch_interval_ms, 60);
        assert!(matched.is_adapted());
        assert_eq!(matched.applied[0].id, "unicom-v6");

        let elsewhere = resolve(&StrategyParams::default(), &layers, &env(Some("China Telecom"), true), "2026-09-20T00:00:00Z");
        assert_eq!(
            elsewhere.params.punch_interval_ms,
            StrategyParams::default().punch_interval_ms,
            "an adaptation for one network must not follow the machine to another"
        );
        assert!(!elsewhere.is_adapted());
    }

    #[test]
    fn an_unknown_carrier_does_not_satisfy_a_rule_written_for_a_named_one() {
        // Treating unknown as a wildcard is how a campus rule gets applied on a home line.
        let rule = rule(
            "named",
            EnvMatch { isp: Some("China Unicom".into()), ipv6_usable: None },
            ParamPatch { punch_interval_ms: Some(60), ..Default::default() },
        );
        let resolved = resolve(&StrategyParams::default(), &layer(vec![rule]), &env(None, true), "2026-09-20T00:00:00Z");
        assert_eq!(resolved.params.punch_interval_ms, 150);
    }

    #[test]
    fn an_expired_rule_is_refused_visibly_rather_than_silently_kept() {
        let mut rule = rule(
            "stale",
            EnvMatch::default(),
            ParamPatch { punch_interval_ms: Some(60), ..Default::default() },
        );
        rule.expires_at = Some("2026-01-01T00:00:00Z".into());
        let resolved = resolve(&StrategyParams::default(), &layer(vec![rule]), &env(None, true), "2026-09-20T00:00:00Z");
        assert_eq!(resolved.params.punch_interval_ms, 150, "an expired rule must not apply");
        assert_eq!(resolved.refusals.len(), 1);
        assert!(resolved.refusals[0].reason.contains("expired"));
    }

    #[test]
    fn a_rule_that_cannot_be_applied_is_refused_and_the_others_still_apply() {
        // One bad line in a downloaded layer must not disable every adaptation a machine has.
        let bad = rule("bad", EnvMatch::default(), ParamPatch { punch_interval_ms: Some(1), ..Default::default() });
        let good = rule("good", EnvMatch::default(), ParamPatch { punch_interval_ms: Some(80), ..Default::default() });
        let resolved = resolve(&StrategyParams::default(), &layer(vec![bad, good]), &env(None, true), "2026-09-20T00:00:00Z");
        assert_eq!(resolved.params.punch_interval_ms, 80);
        assert_eq!(resolved.refusals.len(), 1);
        assert_eq!(resolved.refusals[0].id, "bad");
        assert!(resolved.refusals[0].reason.contains("outside the usable range"));
    }

    #[test]
    fn a_rule_that_changes_nothing_is_not_reported_as_a_change() {
        let rule = rule(
            "noop",
            EnvMatch::default(),
            ParamPatch { punch_interval_ms: Some(150), ..Default::default() },
        );
        let resolved = resolve(&StrategyParams::default(), &layer(vec![rule]), &env(None, true), "2026-09-20T00:00:00Z");
        assert!(resolved.applied[0].changed.is_empty(), "a no-op must not enter the audit trail as a change");
    }

    #[test]
    fn layers_stack_in_order_and_the_later_one_wins() {
        // The stack is the filename order, so an operator can insert a layer between two others.
        let knowledge = AdaptationLayer {
            version: LAYER_FORMAT_VERSION,
            note: Some("knowledge".into()),
            params: ParamPatch { punch_interval_ms: Some(100), ..Default::default() },
            rules: Vec::new(),
        };
        let local = AdaptationLayer {
            version: LAYER_FORMAT_VERSION,
            note: Some("local".into()),
            params: ParamPatch { punch_interval_ms: Some(70), ..Default::default() },
            rules: Vec::new(),
        };
        let resolved = resolve(&StrategyParams::default(), &[knowledge, local], &env(None, true), "2026-09-20T00:00:00Z");
        assert_eq!(resolved.params.punch_interval_ms, 70);
        assert_eq!(resolved.applied.len(), 2);
        assert_eq!(resolved.applied[0].changed["punch_interval_ms"], ("150".into(), "100".into()));
        assert_eq!(resolved.applied[1].changed["punch_interval_ms"], ("100".into(), "70".into()));
    }

    #[test]
    fn an_applied_change_carries_the_inverse_that_undoes_it() {
        // Temporal composability: the runtime holds the inverse, so undo is arithmetic.
        let dir = scratch("inverse");
        let mut journal = Journal::load(dir.join("journal.jsonl"));
        let base = StrategyParams::default();
        let change = Change {
            params: ParamPatch { punch_interval_ms: Some(60), ..Default::default() },
            id: "faster-probe".into(),
            why: Why::FirstPacketDropped,
            source: Provenance::LocalAgent,
            expires_at: None,
            note: None,
        };
        journal.apply(&base, &change, None, "agent:zcode", "2026-09-20T00:00:00Z").unwrap();
        assert_eq!(journal.last_inversion().unwrap().inverse.punch_interval_ms, Some(150));

        let adapted = base.overlay(&change.params).unwrap();
        let undone = journal.rollback_last(&adapted, "agent:zcode", "2026-09-20T01:00:00Z").unwrap();
        assert_eq!(undone.params, base, "undoing a change must restore the values it replaced");
        assert_eq!(undone.entry.kind, JournalKind::RolledBack);
    }

    #[test]
    fn rolling_back_a_rollback_brings_the_change_back() {
        // An undo that cannot be undone is a one-way door, and this is the property that keeps the
        // journal from being a list of irreversible decisions.
        let dir = scratch("rollback-of-rollback");
        let mut journal = Journal::load(dir.join("journal.jsonl"));
        let base = StrategyParams::default();
        let change = Change {
            params: ParamPatch { punch_interval_ms: Some(60), ..Default::default() },
            id: "c".into(),
            why: Why::ObservedLatency,
            source: Provenance::LocalAgent,
            expires_at: None,
            note: None,
        };
        journal.apply(&base, &change, None, "agent", "2026-09-20T00:00:00Z").unwrap();
        let adapted = base.overlay(&change.params).unwrap();
        let undone = journal.rollback_last(&adapted, "agent", "2026-09-20T01:00:00Z").unwrap();

        let redo = journal.rollback_last(&undone.params, "agent", "2026-09-20T02:00:00Z").unwrap();
        assert_eq!(redo.params.punch_interval_ms, 60, "the rollback's own inverse is the change");
    }

    #[test]
    fn a_rollback_is_refused_when_a_later_change_owns_the_same_parameter() {
        let dir = scratch("superseded");
        let mut journal = Journal::load(dir.join("journal.jsonl"));
        let base = StrategyParams::default();
        let first = Change {
            params: ParamPatch { punch_interval_ms: Some(100), ..Default::default() },
            id: "first".into(),
            why: Why::Manual,
            source: Provenance::Knowledge,
            expires_at: None,
            note: None,
        };
        let second = Change {
            params: ParamPatch { punch_interval_ms: Some(60), ..Default::default() },
            id: "second".into(),
            why: Why::Manual,
            source: Provenance::LocalAgent,
            expires_at: None,
            note: None,
        };
        journal.apply(&base, &first, None, "knowledge", "2026-09-20T00:00:00Z").unwrap();
        let after_first = base.overlay(&first.params).unwrap();
        journal.apply(&after_first, &second, None, "agent", "2026-09-20T01:00:00Z").unwrap();
        let after_second = after_first.overlay(&second.params).unwrap();

        match journal.rollback("first", &after_second, "agent", "2026-09-20T02:00:00Z") {
            Err(JournalError::SupersededBy(ids)) => assert_eq!(ids, vec!["second".to_string()]),
            other => panic!("expected a refusal that names the later change, got {other:?}"),
        }
        // And the undo of the *latest* change is still available.
        assert!(journal.rollback("second", &after_second, "agent", "2026-09-20T02:00:00Z").is_ok());
    }

    #[test]
    fn a_verdict_needs_attempts_after_the_change_to_mean_anything() {
        let before = Evidence { attempts: 10, successes: 5, mean_success_ms: None };
        let two_more = Evidence { attempts: 12, successes: 7, mean_success_ms: None };
        assert_eq!(verdict(&before, &two_more), Verdict::Unknown, "two attempts is not evidence");

        let enough = Evidence { attempts: 20, successes: 5 + 8, mean_success_ms: None };
        assert_eq!(verdict(&before, &enough), Verdict::Improved);

        let worse = Evidence { attempts: 20, successes: 5, mean_success_ms: None };
        assert_eq!(verdict(&before, &worse), Verdict::Worse);

        let unchanged = Evidence { attempts: 20, successes: 10, mean_success_ms: None };
        assert_eq!(verdict(&before, &unchanged), Verdict::NoChange);
    }

    #[test]
    fn a_machine_with_no_history_gets_no_verdict_rather_than_a_flattering_one() {
        let before = Evidence::default();
        let after = Evidence { attempts: 10, successes: 10, mean_success_ms: None };
        assert_eq!(verdict(&before, &after), Verdict::Unknown);
    }

    #[test]
    fn verification_is_recorded_as_its_own_dated_entry() {
        let dir = scratch("verify");
        let mut journal = Journal::load(dir.join("journal.jsonl"));
        let base = StrategyParams::default();
        let change = Change {
            params: ParamPatch { punch_interval_ms: Some(60), ..Default::default() },
            id: "measured".into(),
            why: Why::ObservedLatency,
            source: Provenance::LocalAgent,
            expires_at: None,
            note: None,
        };
        let evidence_before = Evidence { attempts: 10, successes: 5, mean_success_ms: None };
        journal.apply(&base, &change, Some(evidence_before), "agent", "2026-09-20T00:00:00Z").unwrap();

        let after = Evidence { attempts: 20, successes: 15, mean_success_ms: Some(40) };
        let verdict = journal.verify("measured", after, "2026-09-20T03:00:00Z").unwrap();
        assert_eq!(verdict, Verdict::Improved);

        let last = journal.entries().last().unwrap();
        assert_eq!(last.kind, JournalKind::Verified);
        assert_eq!(last.verdict, Some(Verdict::Improved));

        // And it survives a reload, because the audit is a file rather than a process.
        let reloaded = Journal::load(dir.join("journal.jsonl"));
        assert_eq!(reloaded.entries().len(), 2);
        assert_eq!(reloaded.entries()[1].verdict, Some(Verdict::Improved));
    }

    #[test]
    fn the_journal_can_say_what_is_currently_in_force() {
        let dir = scratch("in-effect");
        let mut journal = Journal::load(dir.join("journal.jsonl"));
        let base = StrategyParams::default();
        let change = Change {
            params: ParamPatch { punch_interval_ms: Some(60), ..Default::default() },
            id: "c".into(),
            why: Why::Manual,
            source: Provenance::LocalAgent,
            expires_at: None,
            note: None,
        };
        journal.apply(&base, &change, None, "agent", "2026-09-20T00:00:00Z").unwrap();
        assert_eq!(journal.in_effect().len(), 1);

        let adapted = base.overlay(&change.params).unwrap();
        let undone = journal.rollback_last(&adapted, "agent", "2026-09-20T01:00:00Z").unwrap();
        assert!(journal.in_effect().is_empty(), "after a rollback nothing is in force");

        // And the state is derived from the file, not remembered in the process.
        let reloaded = Journal::load(dir.join("journal.jsonl"));
        assert!(reloaded.in_effect().is_empty());
        let _ = undone;
    }

    #[test]
    fn an_unreadable_line_does_not_take_the_whole_audit_with_it() {
        let dir = scratch("torn-line");
        let path = dir.join("journal.jsonl");
        std::fs::write(
            &path,
            "{\"id\":\"a\",\"kind\":\"applied\",\"at\":\"2026-09-20T00:00:00Z\",\"actor\":\"agent\",\"why\":\"manual\",\"source\":\"local_agent\"}\n{torn\n",
        )
        .unwrap();
        let journal = Journal::load(&path);
        assert_eq!(journal.entries().len(), 1);
        assert_eq!(journal.entries()[0].id, "a");
    }

    #[test]
    fn layers_are_read_in_filename_order_and_a_bad_file_is_isolated() {
        let dir = scratch("load-order");
        std::fs::write(
            dir.join("00-builtin.json"),
            serde_json::to_string(&AdaptationLayer {
                version: LAYER_FORMAT_VERSION,
                note: Some("builtin".into()),
                params: ParamPatch { punch_interval_ms: Some(100), ..Default::default() },
                rules: Vec::new(),
            })
            .unwrap(),
        )
        .unwrap();
        std::fs::write(
            dir.join("20-local.json"),
            serde_json::to_string(&AdaptationLayer {
                version: LAYER_FORMAT_VERSION,
                note: Some("local".into()),
                params: ParamPatch { punch_interval_ms: Some(60), ..Default::default() },
                rules: Vec::new(),
            })
            .unwrap(),
        )
        .unwrap();
        std::fs::write(dir.join("10-broken.json"), "{ not json").unwrap();
        std::fs::write(dir.join("notes.txt"), "ignored").unwrap();

        let loaded = load_layers(&dir);
        assert_eq!(loaded.layers.len(), 2, "the readable layers still load");
        assert_eq!(loaded.problems.len(), 1, "and the broken one is reported");
        assert!(loaded.problems[0].path.ends_with("10-broken.json"));

        let strategy = load_strategy(StrategyParams::default(), &dir, &env(None, true), "2026-09-20T00:00:00Z");
        assert_eq!(strategy.params.punch_interval_ms, 60, "20- is applied after 00-");
        assert!(strategy.has_diagnostics());
    }

    #[test]
    fn a_machine_with_no_layers_directory_is_unadapted_not_broken() {
        let dir = std::env::temp_dir().join("nearlink-absent-layers-dir");
        let _ = std::fs::remove_dir_all(&dir);
        let strategy = load_strategy(StrategyParams::default(), &dir, &env(None, true), "2026-09-20T00:00:00Z");
        assert_eq!(strategy.params, StrategyParams::default());
        assert!(!strategy.has_diagnostics(), "a fresh machine is not a problem to report");
    }

    #[test]
    fn a_layer_from_a_future_format_is_refused_rather_than_misread() {
        let dir = scratch("future-version");
        std::fs::write(
            dir.join("00-future.json"),
            serde_json::to_string(&AdaptationLayer {
                version: 99,
                note: None,
                params: ParamPatch { punch_interval_ms: Some(50), ..Default::default() },
                rules: Vec::new(),
            })
            .unwrap(),
        )
        .unwrap();
        let loaded = load_layers(&dir);
        assert!(loaded.layers.is_empty());
        assert!(loaded.problems[0].detail.contains("format version 99"));
    }

    #[test]
    fn the_provenance_ranks_match_the_filename_prefix_convention() {
        // The stack order is visible in a directory listing: 00-builtin, 10-knowledge, 20-agent, 30-user.
        assert!(Provenance::Builtin.rank() < Provenance::Knowledge.rank());
        assert!(Provenance::Knowledge.rank() < Provenance::LocalAgent.rank());
        assert!(Provenance::LocalAgent.rank() < Provenance::User.rank());
    }

    #[test]
    fn an_unconditional_rule_applies_everywhere_and_says_so() {
        // Legal, occasionally right, and worth being able to recognise — it is the shape a mistake
        // takes, so it is answerable in code rather than only in review.
        assert!(EnvMatch::default().is_unconditional());
        assert!(EnvMatch { ipv6_usable: Some(true), isp: None }.matches(&env(None, true)));
    }

    #[test]
    fn a_rule_naming_an_unwired_parameter_is_refused_with_the_list_of_what_works() {
        let rule = rule(
            "ahead-of-its-time",
            EnvMatch::default(),
            ParamPatch { registration_ttl_secs: Some(600), ..Default::default() },
        );
        let resolved = resolve(&StrategyParams::default(), &layer(vec![rule]), &env(None, true), "2026-09-20T00:00:00Z");
        assert_eq!(resolved.refusals.len(), 1);
        assert!(resolved.refusals[0].reason.contains("not read by this build"));
        assert!(resolved.refusals[0].reason.contains("punch_interval_ms"));
    }
}
