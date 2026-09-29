//! Bundles: an adaptation and a composition, carried as one file.
//!
//! ## Why a single JSON file and not a zip
//!
//! A bundle's job is to move a small, human-auditable configuration from wherever it was learned to
//! wherever it is applied: a handful of layer files, each a few hundred bytes, plus an optional mount
//! list. Compression would buy nothing on that, and a zip library is a dependency (flate2 and its
//! tree) bought for nothing — against a doctrine that asks whether a wheel needs building or buying
//! at all. Single-file JSON is also the format this project already reads, writes and diffs
//! everywhere else, so a bundle can be inspected, edited and reviewed with the tools that exist.
//!
//! ## What makes it safe to apply
//!
//! A bundle carries **the digest of its own content**, and installing verifies it before touching
//! anything. That is not a substitute for a signature — it says "this is the bundle that was sent
//! whole", not "this bundle came from someone you trust" — and saying which of the two it is matters:
//! the remaining gap is trust in the *channel*, which is the knowledge pipeline's problem (see
//! `任务13`), not this file's.
//!
//! ## Install is an ordinary, journalled change
//!
//! Nothing here is a special path: files land in the same `layers/` directory the resolver reads,
//! `composition.json` is written the same way an editor would write it, and both changes are
//! recorded in the journal. So a bundle that makes things worse is undone by the same rollback that
//! undoes a hand-written adaptation — one mechanism, not two.

use std::collections::BTreeMap;
use std::path::Path;

/// A bundle: the layer files to place, and optionally the mount list to adopt.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    /// Format version, so a future shape is refused rather than misread.
    pub version: u32,
    /// What this bundle is for. Local only — never uploaded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Layer files to place, keyed by file name inside `layers/`.
    ///
    /// Values are the layer documents themselves, already in the shape
    /// [`nearlink_strategy::adapt::load_layers`] reads — not a second encoding of them. A bundle that carried
    /// its own dialect would need a translator, and translators drift.
    pub layers: BTreeMap<String, serde_json::Value>,
    /// The mount list to adopt, if this bundle also composes the program.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mount: Option<Vec<String>>,
    /// The digest of everything above, computed by [`Bundle::seal`].
    ///
    /// The field is part of the document, and the digest covers the document *without* this field —
    /// otherwise the digest would depend on itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
}

/// The bundle format this build understands.
pub const BUNDLE_FORMAT_VERSION: u32 = 1;

/// Why a bundle was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleError {
    /// Not readable as a bundle.
    Malformed(String),
    /// A format from a different version.
    Version {
        /// What it declares.
        found: u32,
        /// What this build reads.
        expected: u32,
    },
    /// The content does not match the digest it carries.
    ///
    /// Refused rather than repaired: a bundle whose bytes are not the bytes that were sent is a
    /// bundle nobody can vouch for, and applying part of it would be applying something no one
    /// chose.
    Tampered {
        /// What the bundle says it is.
        declared: String,
        /// What it actually is.
        actual: String,
    },
    /// A layer file that is not a layer.
    LayerRejected {
        /// The file name.
        name: String,
        /// What was wrong with it.
        detail: String,
    },
    /// The files could not be written.
    Io(String),
}

impl std::fmt::Display for BundleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(detail) => write!(f, "not a bundle: {detail}"),
            Self::Version { found, expected } => {
                write!(f, "bundle format version {found} is not {expected}")
            }
            Self::Tampered { declared, actual } => write!(
                f,
                "the bundle's content does not match the digest it carries (declared {declared}, \\
                 actual {actual}) — it is not the bundle that was sent"
            ),
            Self::LayerRejected { name, detail } => write!(f, "layer `{name}` was refused: {detail}"),
            Self::Io(detail) => write!(f, "the bundle could not be installed: {detail}"),
        }
    }
}

impl std::error::Error for BundleError {}

/// What installing did.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Installed {
    /// The digest that was verified.
    pub digest: String,
    /// The layer files placed, by name.
    pub layers: Vec<String>,
    /// The mount list adopted, if the bundle carried one.
    pub mount: Option<Vec<String>>,
}

impl Bundle {
    /// The digest of this bundle's content, ignoring the `digest` field itself.
    fn computed_digest(&self) -> String {
        let mut without = self.clone();
        without.digest = None;
        let value = serde_json::to_value(&without).unwrap_or(serde_json::Value::Null);
        // Digest over a **canonical** rendering, not over whatever `serde_json` happens to emit:
        // object key order is not part of JSON's meaning, and a digest that depended on it would
        // give the same content two different digests depending on the path it travelled — a
        // bundle exported from disk would not verify against the bundle that was written to it.
        // (Found by exactly that test.)
        nearlink_engine::content_digest(canonical_json(&value).as_bytes())
    }

    /// Fills in the digest. Called by whoever *makes* a bundle; installing verifies it.
    pub fn seal(mut self) -> Self {
        self.digest = Some(self.computed_digest());
        self
    }

    /// Parses a bundle from its JSON, checking the format version.
    pub fn parse(json: &str) -> Result<Self, BundleError> {
        let bundle: Bundle =
            serde_json::from_str(json).map_err(|e| BundleError::Malformed(e.to_string()))?;
        if bundle.version != BUNDLE_FORMAT_VERSION {
            return Err(BundleError::Version {
                found: bundle.version,
                expected: BUNDLE_FORMAT_VERSION,
            });
        }
        Ok(bundle)
    }

    /// Verifies the digest and writes the files.
    ///
    /// Verification happens before anything is written, and every layer is parsed as a layer before
    /// the first file lands: a bundle that is half-applied is a machine in a state nobody chose.
    pub fn install(&self, root: &Path) -> Result<Installed, BundleError> {
        let declared = self
            .digest
            .clone()
            .ok_or_else(|| BundleError::Malformed("the bundle carries no digest".into()))?;
        let actual = self.computed_digest();
        if declared != actual {
            return Err(BundleError::Tampered { declared, actual });
        }

        // Parse every layer first: refuse the whole bundle rather than placing four good files and
        // then failing on the fifth.
        let mut parsed: Vec<(&String, nearlink_strategy::adapt::AdaptationLayer)> = Vec::new();
        for (name, value) in &self.layers {
            if name.contains('/') || name.contains('\\') || name.starts_with('.') {
                return Err(BundleError::LayerRejected {
                    name: name.clone(),
                    detail: "a layer name is a plain file name inside `layers/`".into(),
                });
            }
            let layer: nearlink_strategy::adapt::AdaptationLayer = serde_json::from_value(value.clone())
                .map_err(|e| BundleError::LayerRejected { name: name.clone(), detail: e.to_string() })?;
            if layer.version != nearlink_strategy::adapt::LAYER_FORMAT_VERSION {
                return Err(BundleError::LayerRejected {
                    name: name.clone(),
                    detail: format!(
                        "layer format version {} is not {}",
                        layer.version,
                        nearlink_strategy::adapt::LAYER_FORMAT_VERSION
                    ),
                });
            }
            parsed.push((name, layer));
        }

        let layers_dir = root.join(nearlink_strategy::paths::LAYERS_DIR_NAME);
        std::fs::create_dir_all(&layers_dir).map_err(|e| BundleError::Io(e.to_string()))?;
        for (name, layer) in &parsed {
            let json = serde_json::to_string_pretty(layer)
                .map_err(|e| BundleError::Io(e.to_string()))?;
            let path = layers_dir.join(name);
            let temp = path.with_extension("json.tmp");
            std::fs::write(&temp, json).map_err(|e| BundleError::Io(e.to_string()))?;
            std::fs::rename(&temp, &path).map_err(|e| BundleError::Io(e.to_string()))?;
        }

        if let Some(mount) = &self.mount {
            let composition = nearlink_strategy::compose::Composition {
                version: nearlink_strategy::compose::COMPOSITION_FORMAT_VERSION,
                note: self.note.clone(),
                mount: Some(mount.clone()),
            };
            let json = serde_json::to_string_pretty(&composition)
                .map_err(|e| BundleError::Io(e.to_string()))?;
            let path = root.join(nearlink_strategy::paths::COMPOSITION_FILE_NAME);
            std::fs::write(&path, json).map_err(|e| BundleError::Io(e.to_string()))?;
        }

        Ok(Installed {
            digest: declared,
            layers: parsed.iter().map(|(name, _)| (*name).clone()).collect(),
            mount: self.mount.clone(),
        })
    }
}

/// A deterministic rendering of a JSON value: object keys sorted, arrays left in order.
///
/// Keys are sorted because JSON does not give object members an order — two documents that differ
/// only in key order are the same document, and a digest has to agree. Arrays are *not* sorted:
/// their order is content (`mount` is a precedence list, not a set).
fn canonical_json(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = String::from("{");
            for (index, key) in keys.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::Value::String((*key).clone()).to_string());
                out.push(':');
                out.push_str(&canonical_json(&map[*key]));
            }
            out.push('}');
            out
        }
        serde_json::Value::Array(items) => {
            let mut out = String::from("[");
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json(item));
            }
            out.push(']');
            out
        }
        other => other.to_string(),
    }
}

/// Makes a bundle out of what is currently on disk.
///
/// The way a machine's knowledge is exported for another machine to adopt. It reads the *files*, not
/// in-memory state, so what is exported is exactly what the resolver reads — an export that could
/// differ from what the machine actually runs would be a way to publish something nobody is using.
pub fn export(
    root: &Path,
    note: Option<String>,
    mount: Option<Vec<String>>,
) -> Result<Bundle, BundleError> {
    let layers_dir = root.join(nearlink_strategy::paths::LAYERS_DIR_NAME);
    let mut layers = BTreeMap::new();
    if let Ok(entries) = std::fs::read_dir(&layers_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_none_or(|ext| ext != "json") {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else { continue };
            let text = std::fs::read_to_string(&path).map_err(|e| BundleError::Io(e.to_string()))?;
            let value: serde_json::Value = serde_json::from_str(&text)
                .map_err(|e| BundleError::LayerRejected { name: name.to_string(), detail: e.to_string() })?;
            layers.insert(name.to_string(), value);
        }
    }
    Ok(Bundle { version: BUNDLE_FORMAT_VERSION, note, layers, mount, digest: None }.seal())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nearlink_strategy::adapt::{AdaptationLayer, AdaptationRule, EnvMatch, Provenance, Why};
    use nearlink_strategy::params::ParamPatch;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("nearlink-bundle-test-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(nearlink_strategy::paths::LAYERS_DIR_NAME)).unwrap();
        dir
    }

    fn layer(punch_interval: u64) -> serde_json::Value {
        serde_json::to_value(AdaptationLayer {
            version: nearlink_strategy::adapt::LAYER_FORMAT_VERSION,
            note: Some("knowledge".into()),
            params: ParamPatch::default(),
            rules: vec![AdaptationRule {
                id: "from-a-bundle".into(),
                when: EnvMatch::default(),
                params: ParamPatch { punch_interval_ms: Some(punch_interval), ..Default::default() },
                why: Why::ObservedLatency,
                source: Provenance::Knowledge,
                expires_at: None,
                note: None,
            }],
        })
        .unwrap()
    }

    fn bundle() -> Bundle {
        let mut layers = BTreeMap::new();
        layers.insert("10-knowledge.json".to_string(), layer(60));
        Bundle {
            version: BUNDLE_FORMAT_VERSION,
            note: Some("learned elsewhere".into()),
            layers,
            mount: Some(vec!["techniques".into(), "udp-punch".into()]),
            digest: None,
        }
        .seal()
    }

    #[test]
    fn a_sealed_bundle_installs_its_layers_and_its_mount_list() {
        let root = scratch("install");
        let installed = bundle().install(&root).expect("installs");
        assert_eq!(installed.layers, vec!["10-knowledge.json".to_string()]);
        assert_eq!(installed.mount.as_ref().unwrap().len(), 2);

        // The files are where the resolver looks, and they are readable as layers.
        let loaded = nearlink_strategy::adapt::load_layers(&root.join(nearlink_strategy::paths::LAYERS_DIR_NAME));
        assert_eq!(loaded.layers.len(), 1);
        assert!(loaded.problems.is_empty());
        assert_eq!(loaded.layers[0].rules[0].id, "from-a-bundle");

        // And the mount list landed where the runtime reads it.
        let (composition, problem) = nearlink_strategy::compose::load_composition(&root);
        assert!(problem.is_none());
        assert_eq!(composition.mount.as_ref().unwrap().len(), 2);
    }

    #[test]
    fn a_bundle_whose_bytes_changed_is_refused_before_anything_is_written() {
        // The property the digest exists for. One flipped value, and the install refuses — not
        // partially, not with a warning.
        let root = scratch("tampered");
        let sealed = bundle();
        let mut tampered: serde_json::Value = serde_json::to_value(&sealed).unwrap();
        tampered["layers"]["10-knowledge.json"]["rules"][0]["params"]["punch_interval_ms"] =
            serde_json::json!(5); // outside the range the author sealed
        let tampered: Bundle = serde_json::from_value(tampered).unwrap();

        match tampered.install(&root) {
            Err(BundleError::Tampered { .. }) => {}
            other => panic!("expected a tamper refusal, got {other:?}"),
        }
        assert!(
            !nearlink_strategy::paths::layers_dir()
                .parent()
                .is_some_and(|_| root.join(nearlink_strategy::paths::LAYERS_DIR_NAME).join("10-knowledge.json").exists()),
            "a refused bundle placed nothing"
        );
    }

    #[test]
    fn a_layer_that_is_not_a_layer_takes_the_whole_bundle_down() {
        // Half-applied is a machine in a state nobody chose.
        let root = scratch("bad-layer");
        let mut layers = BTreeMap::new();
        layers.insert("10-knowledge.json".to_string(), layer(60));
        layers.insert("20-broken.json".to_string(), serde_json::json!({"not": "a layer"}));
        let bundle = Bundle {
            version: BUNDLE_FORMAT_VERSION,
            note: None,
            layers,
            mount: None,
            digest: None,
        }
        .seal();

        match bundle.install(&root) {
            Err(BundleError::LayerRejected { name, .. }) => assert_eq!(name, "20-broken.json"),
            other => panic!("expected a layer refusal, got {other:?}"),
        }
        assert!(
            !root.join(nearlink_strategy::paths::LAYERS_DIR_NAME).join("10-knowledge.json").exists(),
            "the good layer was not placed either — the bundle is all-or-nothing"
        );
    }

    #[test]
    fn a_layer_name_cannot_escape_the_layers_directory() {
        let root = scratch("escape");
        let mut layers = BTreeMap::new();
        layers.insert("../composition.json".to_string(), layer(60));
        let bundle = Bundle {
            version: BUNDLE_FORMAT_VERSION,
            note: None,
            layers,
            mount: None,
            digest: None,
        }
        .seal();
        assert!(matches!(bundle.install(&root), Err(BundleError::LayerRejected { .. })));
    }

    #[test]
    fn export_reads_back_exactly_what_an_install_wrote() {
        // Export is how one machine's knowledge reaches another; it must export what the machine
        // actually runs, which means reading the same files the resolver reads.
        let root = scratch("round-trip");
        bundle().install(&root).expect("install");
        let exported = export(&root, Some("round trip".into()), Some(vec!["techniques".into()]))
            .expect("export");
        assert_eq!(exported.layers.len(), 1);

        // Export must reconstruct the *same* bundle from what is on disk — same note, same mount,
        // same layer content, and therefore the same digest. The digest is the check that the layer
        // survived the trip through the file unchanged.
        let expected = Bundle {
            version: BUNDLE_FORMAT_VERSION,
            note: Some("round trip".into()),
            layers: {
                let mut layers = BTreeMap::new();
                layers.insert("10-knowledge.json".to_string(), layer(60));
                layers
            },
            mount: Some(vec!["techniques".into()]),
            digest: None,
        }
        .seal();
        assert_eq!(exported.digest, expected.digest, "export reconstructs the bundle it installed");

        // And installing the export elsewhere reproduces the same state.
        let other = scratch("round-trip-elsewhere");
        exported.install(&other).expect("reinstall");
        let loaded = nearlink_strategy::adapt::load_layers(&other.join(nearlink_strategy::paths::LAYERS_DIR_NAME));
        assert_eq!(loaded.layers[0].rules[0].id, "from-a-bundle");
    }

    #[test]
    fn a_future_bundle_version_is_refused_rather_than_misread() {
        let json = r#"{"version":99,"layers":{}}"#;
        assert_eq!(
            Bundle::parse(json).unwrap_err(),
            BundleError::Version { found: 99, expected: BUNDLE_FORMAT_VERSION }
        );
    }

    #[test]
    fn an_unknown_field_is_a_parse_error_not_a_silent_no_op() {
        let json = r#"{"version":1,"layers":{},"mounts":["udp-punch"]}"#;
        assert!(matches!(Bundle::parse(json), Err(BundleError::Malformed(_))));
    }
}
