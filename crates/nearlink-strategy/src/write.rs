//! Writing adaptations through the API: the "living program" surface, with the file as the
//! interface and the journal as the record.
//!
//! ## Why an endpoint at all, when the file is right there
//!
//! The layer files are plain JSON in the user's own configuration directory; a local agent could
//! edit them directly. The endpoint exists because **editing a file and having a change that is
//! valid, journalled and reversible are different things**: a direct edit can name an unwired
//! parameter (silently refused at resolve time — the layer loads, the parameter does nothing
//! until someone reads the refusals), can overwrite a rule without recording what it replaced,
//! and cannot be rolled back from data because no data was kept.
//!
//! So the write path is: validate (the same [`ParamPatch::ensure_wired`] the resolver runs),
//! merge (a rule with an existing id replaces that rule; a new id is appended), journal (the
//! previous params of that rule as the inverse), save atomically. The file remains the
//! interface — an edit made directly still works, it just doesn't get the record.
//!
//! ## Why no authorization token
//!
//! The OS-level actions (`auth.rs`) need one because they change the machine — a firewall rule
//! outlives the process and affects everything on it. A strategy write changes **this product's
//! own configuration file in the user's own directory** — a thing the local user can already do
//! with a text editor, which is exactly the permission class "the agent may do what the user
//! can". The boundary is the loopback-only bind: nothing off this machine can reach the endpoint.
//! What the write path **cannot** reach is the point: parameters and mount lists, never the
//! upload set, the authorization list or the plugin sandbox — there is no code here that writes
//! anything else, which is the structural guarantee the trust boundary requires.
//!
//! ## Rollback
//!
//! Undoing a rule restores the params it replaced — `inverse` in the journal entry, populated
//! from the rule that was there before (an empty inverse means the rule is new, and undoing it
//! removes it). Composition changes undo by writing the previous mount list back. Both are
//! ordinary file writes followed by a journal entry, so undoing an undo is a redo with no
//! special case anywhere.

use crate::adapt::{
    load_layers, AdaptationLayer, AdaptationRule, Journal, JournalEntry, JournalError,
    JournalKind, LAYER_FORMAT_VERSION,
};
use crate::params::{ParamPatch, StrategyParams};
use crate::paths::LAYERS_DIR_NAME;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The layer file this surface writes to.
///
/// The stack order is the filename order, and `20-` is the local agent's seat: above the shipped
/// defaults (`00-`) and the aggregated knowledge (`10-`), below a person (`30-`). An agent's rule
/// losing to a person's is the intended precedence.
const AGENT_LAYER_FILE: &str = "20-local-agent.json";

/// Why a write was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteError {
    /// The params name something this build does not read, or a value outside its range.
    InvalidParams(String),
    /// The file could not be written.
    Io(String),
    /// The journal could not record the change. Reported, not swallowed: a change without a
    /// record breaks the audit promise, so the caller must know the write half-happened.
    Journal(String),
}

impl std::fmt::Display for WriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidParams(detail) => write!(f, "the adaptation is not applicable: {detail}"),
            Self::Io(detail) => write!(f, "the layer file could not be written: {detail}"),
            Self::Journal(detail) => write!(f, "the change could not be journalled: {detail}"),
        }
    }
}

impl std::error::Error for WriteError {}

/// What one write did.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Written {
    /// The rule id.
    pub id: String,
    /// Whether an existing rule with this id was replaced.
    pub replaced: bool,
    /// The journal entry the write produced.
    pub entry: JournalEntry,
}

/// Writes or replaces one adaptation rule in the local agent's layer.
///
/// The `before` params are the caller's current resolved set (the diagnosis carries them), used
/// to compute what the change actually moved for the record. Validation happens before any file
/// is touched: an invalid rule must not leave a half-written layer behind.
pub fn write_adaptation(
    root: &Path,
    rule: AdaptationRule,
    before: &StrategyParams,
    actor: &str,
    now: &str,
) -> Result<Written, WriteError> {
    rule.params.ensure_wired().map_err(|e| WriteError::InvalidParams(e.to_string()))?;
    rule.params.validate().map_err(|e| WriteError::InvalidParams(e.to_string()))?;

    let file = root.join(LAYERS_DIR_NAME).join(AGENT_LAYER_FILE);
    let loaded = load_layers(&root.join(LAYERS_DIR_NAME));
    let mut layer = loaded
        .layers
        .into_iter()
        .find(|l| l.note.as_deref() == Some(AGENT_LAYER_NOTE))
        .unwrap_or_else(|| AdaptationLayer {
            version: LAYER_FORMAT_VERSION,
            note: Some(AGENT_LAYER_NOTE.to_string()),
            params: ParamPatch::default(),
            rules: Vec::new(),
        });

    let replaced = layer.rules.iter().any(|existing| existing.id == rule.id);
    // The inverse of this write is what the rule used to say — nothing, if it is new, in which
    // case undoing removes it entirely.
    let inverse = layer
        .rules
        .iter()
        .find(|existing| existing.id == rule.id)
        .map(|existing| existing.params.clone())
        .unwrap_or_default();

    layer.rules.retain(|existing| existing.id != rule.id);
    layer.rules.push(rule.clone());
    save_layer(&file, &layer)?;

    let mut journal = Journal::load(root.join(crate::paths::JOURNAL_FILE_NAME));
    let entry = journal
        .apply(
            before,
            &crate::adapt::Change {
                params: rule.params.clone(),
                id: rule.id.clone(),
                why: rule.why,
                source: rule.source,
                expires_at: rule.expires_at.clone(),
                note: rule.note.clone(),
            },
            None,
            actor,
            now,
        )
        .map_err(|e| WriteError::Journal(e.to_string()))?;
    // The file-backed inverse replaces the computed one: restoring the *rule's* previous values
    // is what undoing a file write means, and the two can differ when other layers also moved the
    // same fields.
    let entry = JournalEntry { inverse, ..entry };
    journal.rewrite_last(&entry).map_err(|e| WriteError::Journal(e.to_string()))?;

    Ok(Written { id: rule.id, replaced, entry })
}

/// The note marking the agent's layer file, so writes find their own file rather than guessing
/// by name and colliding with a person's `30-`.
const AGENT_LAYER_NOTE: &str = "local-agent";

/// Undoes the most recent adaptation write, or a named one.
///
/// The undo is a file edit like the write was, and the record it leaves is built for files:
///
/// - undoing an **Applied** entry sets the rule's params to the entry's `inverse` (the previous
///   params of the rule — empty means the rule was new, and undoing removes it);
/// - undoing a **RolledBack** entry is a *redo*: the rollback entry's `inverse` holds the params
///   the undo took away, and they go back.
///
/// Both directions append an entry, so the record always says what happened and undoing twice is
/// a redo with no special case anywhere.
pub fn rollback_adaptation(
    root: &Path,
    id: Option<String>,
    actor: &str,
    now: &str,
) -> Result<Option<JournalEntry>, JournalError> {
    let mut journal = Journal::load(root.join(crate::paths::JOURNAL_FILE_NAME));
    let entry = match &id {
        Some(id) => journal
            .entries()
            .iter()
            .rev()
            .find(|e| e.id == *id && matches!(e.kind, JournalKind::Applied | JournalKind::RolledBack))
            .cloned(),
        None => journal
            .entries()
            .iter()
            .rev()
            .find(|e| matches!(e.kind, JournalKind::Applied | JournalKind::RolledBack))
            .cloned(),
    };
    let Some(entry) = entry else {
        return match id {
            Some(id) => Err(JournalError::UnknownId(id)),
            None => Err(JournalError::NothingToRollBack),
        };
    };

    let file = root.join(LAYERS_DIR_NAME).join(AGENT_LAYER_FILE);
    let loaded = load_layers(&root.join(LAYERS_DIR_NAME));
    let mut layer = loaded
        .layers
        .into_iter()
        .find(|l| l.note.as_deref() == Some(AGENT_LAYER_NOTE))
        .unwrap_or_else(|| AdaptationLayer {
            version: LAYER_FORMAT_VERSION,
            note: Some(AGENT_LAYER_NOTE.to_string()),
            params: ParamPatch::default(),
            rules: Vec::new(),
        });

    let rule_id = entry.id.clone();
    let (new_params, undone_patch) = match entry.kind {
        // Undo: the entry's inverse is what the rule used to say. The rollback entry's inverse is
        // what the undo is taking away — the redo patch.
        JournalKind::Applied => {
            let undone = entry_patch(&entry);
            (entry.inverse.clone(), undone)
        }
        // Redo: the rollback's inverse is the patch to put back, and undoing the redo takes
        // the same patch away again — the same values, opposite direction.
        JournalKind::RolledBack => {
            let redone = entry.inverse.clone();
            (redone.clone(), redone)
        }
        _ => return Err(JournalError::UnknownId(rule_id)),
    };

    if new_params.is_empty() && entry.kind == JournalKind::Applied {
        layer.rules.retain(|rule| rule.id != rule_id);
    } else {
        match layer.rules.iter_mut().find(|rule| rule.id == rule_id) {
            Some(rule) => rule.params = new_params,
            None => {
                // The rule is gone (removed by hand, or this is a redo of a removal): rebuild it
                // from the patch being restored, so a redo after an external delete still lands.
                layer.rules.push(AdaptationRule {
                    id: rule_id.clone(),
                    when: crate::adapt::EnvMatch::default(),
                    params: new_params,
                    why: entry.why,
                    source: entry.source,
                    expires_at: None,
                    note: None,
                });
            }
        }
    }
    save_layer(&file, &layer).map_err(|e| JournalError::Write(e.to_string()))?;

    let recorded = JournalEntry {
        id: rule_id.clone(),
        kind: match entry.kind {
            JournalKind::Applied => JournalKind::RolledBack,
            _ => JournalKind::Applied,
        },
        at: now.to_string(),
        actor: actor.to_string(),
        why: entry.why,
        source: entry.source,
        changed: entry.changed.clone(),
        inverse: undone_patch,
        note: None,
        expires_at: None,
        evidence_before: None,
        evidence_after: None,
        verdict: None,
        mount: None,
        previous_mount: None,
    };
    journal.record(recorded.clone())?;
    Ok(Some(recorded))
}

/// The params an entry changed, as a patch. For an Applied entry that is what the write set.
fn entry_patch(entry: &JournalEntry) -> ParamPatch {
    let mut patch = ParamPatch::default();
    for key in entry.changed.keys() {
        // `changed` maps key → (before, after); the patch the write applied is the after values,
        // which the entry also carries directly in its own fields when it came from `apply`. For
        // entries built by this surface the changed map is authoritative either way.
        let after = entry
            .changed
            .get(key)
            .map(|(_, after)| after.parse::<i64>())
            .and_then(Result::ok);
        if let Some(value) = after {
            let _ = patch.set(key, value);
        }
    }
    patch
}

/// Undoes the most recent composition change by writing the previous mount list back.
pub fn rollback_composition(root: &Path, actor: &str, now: &str) -> Result<Option<JournalEntry>, JournalError> {
    let mut journal = Journal::load(root.join(crate::paths::JOURNAL_FILE_NAME));
    let Some(entry) = journal
        .entries()
        .iter()
        .rev()
        .find(|entry| entry.kind == JournalKind::Composed)
        .cloned()
    else {
        return Err(JournalError::NothingToRollBack);
    };
    let previous = entry
        .previous_mount
        .clone()
        .ok_or_else(|| JournalError::Rejected("the entry records no previous mount list".into()))?;

    let composition = crate::compose::Composition {
        version: crate::compose::COMPOSITION_FORMAT_VERSION,
        note: None,
        mount: Some(previous.clone()),
    };
    let path = root.join(crate::paths::COMPOSITION_FILE_NAME);
    let json = serde_json::to_string_pretty(&composition)
        .map_err(|e| JournalError::Write(e.to_string()))?;
    std::fs::write(&path, json).map_err(|e| JournalError::Write(e.to_string()))?;

    journal.note_composition(
        entry.mount.clone().unwrap_or_default(),
        previous.clone(),
        actor,
        now,
    )?;
    Ok(journal.entries().last().cloned())
}

/// Writes a layer file atomically: temp then rename, so a torn write cannot leave a layer that
/// parses as nothing and silently drops every rule it held.
fn save_layer(path: &Path, layer: &AdaptationLayer) -> Result<(), WriteError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| WriteError::Io(e.to_string()))?;
    }
    let json = serde_json::to_string_pretty(layer).map_err(|e| WriteError::Io(e.to_string()))?;
    let temp = path.with_extension("json.tmp");
    std::fs::write(&temp, json).map_err(|e| WriteError::Io(e.to_string()))?;
    std::fs::rename(&temp, path).map_err(|e| WriteError::Io(e.to_string()))?;
    Ok(())
}

/// Where the write surface's files live, for callers that report paths.
pub fn agent_layer_path(root: &Path) -> PathBuf {
    root.join(LAYERS_DIR_NAME).join(AGENT_LAYER_FILE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapt::{EnvMatch, Provenance, Why};

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("nearlink-write-test-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(LAYERS_DIR_NAME)).unwrap();
        dir
    }

    fn rule(id: &str, params: ParamPatch) -> AdaptationRule {
        AdaptationRule {
            id: id.to_string(),
            when: EnvMatch::default(),
            params,
            why: Why::ObservedLatency,
            source: Provenance::LocalAgent,
            expires_at: None,
            note: None,
        }
    }

    #[test]
    fn a_write_lands_in_the_layer_and_the_journal_names_what_it_replaced() {
        let root = scratch("write");
        let before = StrategyParams::default();

        let written = write_adaptation(
            &root,
            rule("cadence", ParamPatch { punch_interval_ms: Some(60), ..Default::default() }),
            &before,
            "agent:test",
            "2026-09-20T00:00:00Z",
        )
        .unwrap();
        assert!(!written.replaced, "the first write replaced nothing");
        assert!(written.entry.inverse.is_empty(), "a new rule's inverse is empty: undo removes it");

        // And a second write to the same id is a replacement with a real inverse.
        let replaced = write_adaptation(
            &root,
            rule("cadence", ParamPatch { punch_interval_ms: Some(80), ..Default::default() }),
            &before,
            "agent:test",
            "2026-09-20T01:00:00Z",
        )
        .unwrap();
        assert!(replaced.replaced);
        assert_eq!(replaced.entry.inverse.punch_interval_ms, Some(60));
    }

    #[test]
    fn an_unwired_parameter_is_refused_before_any_file_is_touched() {
        let root = scratch("refused");
        let err = write_adaptation(
            &root,
            rule("server-side", ParamPatch { registration_ttl_secs: Some(600), ..Default::default() }),
            &StrategyParams::default(),
            "agent:test",
            "2026-09-20T00:00:00Z",
        )
        .unwrap_err();
        assert!(matches!(err, WriteError::InvalidParams(_)));
        assert!(
            !agent_layer_path(&root).exists(),
            "a refused write must not create or touch the layer file"
        );
    }

    #[test]
    fn rollback_restores_what_was_replaced_and_its_inverse_is_a_redo() {
        // The file surface follows the kernel journal's documented semantic: undoing an undo is
        // a redo. To walk further back, a caller names the rule and accepts the alternation —
        // "one command to the previous working configuration" is the first undo; the second
        // says "no, put it back".
        let root = scratch("rollback");
        let before = StrategyParams::default();
        write_adaptation(
            &root,
            rule("cadence", ParamPatch { punch_interval_ms: Some(60), ..Default::default() }),
            &before,
            "agent:test",
            "2026-09-20T00:00:00Z",
        )
        .unwrap();
        write_adaptation(
            &root,
            rule("cadence", ParamPatch { punch_interval_ms: Some(80), ..Default::default() }),
            &before,
            "agent:test",
            "2026-09-20T01:00:00Z",
        )
        .unwrap();

        // First undo: the replacement goes back to 60.
        rollback_adaptation(&root, None, "agent:test", "2026-09-20T02:00:00Z").unwrap();
        let loaded = load_layers(&root.join(LAYERS_DIR_NAME));
        assert_eq!(loaded.layers[0].rules[0].params.punch_interval_ms, Some(60));

        // Second undo: a redo — 80 is back. Alternation, not a walk.
        rollback_adaptation(&root, None, "agent:test", "2026-09-20T03:00:00Z").unwrap();
        let loaded = load_layers(&root.join(LAYERS_DIR_NAME));
        assert_eq!(loaded.layers[0].rules[0].params.punch_interval_ms, Some(80));
    }

    #[test]
    fn undoing_a_rule_that_was_new_removes_it() {
        let root = scratch("rollback-new");
        write_adaptation(
            &root,
            rule("fresh", ParamPatch { punch_interval_ms: Some(60), ..Default::default() }),
            &StrategyParams::default(),
            "agent:test",
            "2026-09-20T00:00:00Z",
        )
        .unwrap();

        rollback_adaptation(&root, None, "agent:test", "2026-09-20T01:00:00Z").unwrap();
        let loaded = load_layers(&root.join(LAYERS_DIR_NAME));
        assert!(
            loaded.layers[0].rules.is_empty(),
            "the rule was new; its inverse is empty; undo removes it"
        );
    }

    #[test]
    fn a_composition_rollback_writes_the_previous_mount_list_back() {
        let root = scratch("composition-rollback");
        // Seed a composition change to undo.
        let mut journal = Journal::load(root.join(crate::paths::JOURNAL_FILE_NAME));
        journal
            .note_composition(
                vec!["techniques".into(), "udp-punch".into()],
                vec!["techniques".into()],
                "composition-file",
                "2026-09-20T00:00:00Z",
            )
            .unwrap();

        rollback_composition(&root, "agent:test", "2026-09-20T01:00:00Z").unwrap();
        let (composition, _) = crate::compose::load_composition(&root);
        assert_eq!(
            composition.mount,
            Some(vec!["techniques".to_string(), "udp-punch".to_string()]),
            "the previous list is back in the file"
        );
    }

    #[test]
    fn the_written_layer_parses_as_a_layer() {
        // Belt and braces: what `save_layer` writes is what `load_layers` reads.
        let root = scratch("round-trip");
        write_adaptation(
            &root,
            rule("cadence", ParamPatch { punch_interval_ms: Some(60), ..Default::default() }),
            &StrategyParams::default(),
            "agent:test",
            "2026-09-20T00:00:00Z",
        )
        .unwrap();
        let loaded = load_layers(&root.join(LAYERS_DIR_NAME));
        assert_eq!(loaded.layers.len(), 1);
        assert!(loaded.problems.is_empty());
        assert_eq!(loaded.layers[0].rules[0].id, "cadence");
    }
}
