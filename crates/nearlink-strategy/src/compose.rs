//! What the program is made of, as a file.
//!
//! ## Why this is a separate file from the adaptation layers
//!
//! Two different questions, and conflating them is how either becomes unanswerable:
//!
//! - **Composition** — *which* capabilities exist here. Changing it mounts and unmounts plugins, and
//!   a plugin that is not mounted contributes nothing.
//! - **Adaptation** (see [`crate::adapt`]) — *with what parameters* they run. That is tuning; the
//!   capability is there either way.
//!
//! Cordis and `dsh` draw the same line (`profile`/`bundle` composition versus config patches), and
//! the reason is practical: "the technique that stopped working on my carrier was pulled out" and
//! "the probe cadence was raised" are different events that a person needs to be able to tell apart
//! in the record afterwards.
//!
//! ## The default is the built-in set, and a broken file is not a silent fallback
//!
//! No file at all means the built-in composition — a fresh machine is not a misconfigured one.
//! A file that cannot be read is a different case, and it is reported as a fault *and* the built-in
//! set is used: refusing to connect because a JSON file has a trailing comma would trade a
//! diagnostic for an outage, and silently ignoring the file would leave its author believing it took
//! effect. Both facts are said: the file was not used, and why.
//!
//! ```json
//! {
//!   "version": 1,
//!   "note": "this carrier's middlebox answers nothing on the route-probe addresses",
//!   "mount": ["techniques", "records", "udp-punch"]
//! }
//! ```

use serde::{Deserialize, Serialize};
use std::path::Path;

/// The format version this build understands.
pub const COMPOSITION_FORMAT_VERSION: u32 = 1;

/// A composition file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Composition {
    /// Format version, so a future shape can be refused rather than misread.
    pub version: u32,
    /// What this composition is for. Local only — never uploaded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// The plugins to mount, by name.
    ///
    /// `None` (the field absent) means the built-in composition. An empty list means *nothing*, which
    /// is legal and deliberately distinct from absent: it is how a build is composed with no
    /// techniques at all, and a program that cannot tell "mount nothing" from "did not say" could not
    /// express that.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mount: Option<Vec<String>>,
}

impl Composition {
    /// The built-in composition: whatever the build mounts when nothing is said.
    pub fn builtin() -> Self {
        Self { version: COMPOSITION_FORMAT_VERSION, note: None, mount: None }
    }

    /// Whether this composition names anything, as opposed to deferring to the built-ins.
    pub fn is_builtin(&self) -> bool {
        self.mount.is_none()
    }
}

/// Why a composition file was not used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompositionProblem {
    /// The file exists and could not be read.
    Unreadable {
        /// What the filesystem said.
        detail: String,
    },
    /// The file exists and is not a composition this build understands.
    Malformed {
        /// What the parser said.
        detail: String,
    },
    /// The file is a format from a different version.
    Version {
        /// What it declares.
        found: u32,
        /// What this build reads.
        expected: u32,
    },
}

impl std::fmt::Display for CompositionProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreadable { detail } => write!(f, "the composition file could not be read: {detail}"),
            Self::Malformed { detail } => write!(f, "the composition file is not readable as JSON: {detail}"),
            Self::Version { found, expected } => {
                write!(f, "the composition file declares format version {found}, not {expected}")
            }
        }
    }
}

impl std::error::Error for CompositionProblem {}

/// Reads `composition.json` from `dir`.
///
/// Returns the built-in composition when there is no file, and a problem — separately from the
/// composition — when there is a file that cannot be used. The caller decides what to do; the one
/// thing it must not do is treat the two cases the same, because "this machine runs the defaults"
/// and "this machine was told to do something else, and that instruction was ignored" are different
/// facts about the machine.
pub fn load_composition(dir: &Path) -> (Composition, Option<CompositionProblem>) {
    let path = dir.join(crate::paths::COMPOSITION_FILE_NAME);
    let raw = match std::fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return (Composition::builtin(), None)
        }
        Err(e) => {
            return (
                Composition::builtin(),
                Some(CompositionProblem::Unreadable { detail: e.to_string() }),
            )
        }
    };
    match serde_json::from_str::<Composition>(&raw) {
        Ok(composition) if composition.version != COMPOSITION_FORMAT_VERSION => (
            Composition::builtin(),
            Some(CompositionProblem::Version {
                found: composition.version,
                expected: COMPOSITION_FORMAT_VERSION,
            }),
        ),
        Ok(composition) => (composition, None),
        Err(e) => (Composition::builtin(), Some(CompositionProblem::Malformed { detail: e.to_string() })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("nearlink-compose-test-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn no_file_is_the_built_in_composition_and_not_a_problem() {
        // A fresh machine is not a misconfigured one.
        let dir = scratch("absent");
        let (composition, problem) = load_composition(&dir);
        assert!(composition.is_builtin());
        assert!(problem.is_none());
    }

    #[test]
    fn a_composition_is_read_as_written() {
        let dir = scratch("written");
        std::fs::write(
            dir.join(crate::paths::COMPOSITION_FILE_NAME),
            r#"{"version":1,"note":"why","mount":["techniques","udp-punch"]}"#,
        )
        .unwrap();
        let (composition, problem) = load_composition(&dir);
        assert!(problem.is_none());
        assert_eq!(composition.mount.as_deref(), Some(&["techniques".to_string(), "udp-punch".to_string()][..]));
        assert!(!composition.is_builtin());
    }

    #[test]
    fn mounting_nothing_is_expressible_and_is_not_the_same_as_saying_nothing() {
        // A build with no techniques is a configuration someone may want to state; a program that
        // cannot tell it apart from "did not say" would silently substitute the built-ins.
        let dir = scratch("empty");
        std::fs::write(dir.join(crate::paths::COMPOSITION_FILE_NAME), r#"{"version":1,"mount":[]}"#).unwrap();
        let (composition, problem) = load_composition(&dir);
        assert!(problem.is_none());
        assert_eq!(composition.mount.as_deref(), Some(&[][..]));
        assert!(!composition.is_builtin());
    }

    #[test]
    fn a_broken_file_is_reported_and_does_not_silently_become_the_defaults() {
        let dir = scratch("broken");
        std::fs::write(dir.join(crate::paths::COMPOSITION_FILE_NAME), "{ not json").unwrap();
        let (composition, problem) = load_composition(&dir);
        assert!(matches!(problem, Some(CompositionProblem::Malformed { .. })));
        // The composition returned is the built-in one *and* the problem says so — the caller can
        // then say both "we are running the defaults" and "your file was not used".
        assert!(composition.is_builtin());
    }

    #[test]
    fn a_future_format_is_refused_rather_than_misread() {
        let dir = scratch("future");
        std::fs::write(
            dir.join(crate::paths::COMPOSITION_FILE_NAME),
            r#"{"version":99,"mount":["udp-punch"]}"#,
        )
        .unwrap();
        let (_, problem) = load_composition(&dir);
        assert_eq!(problem, Some(CompositionProblem::Version { found: 99, expected: 1 }));
    }

    #[test]
    fn an_unknown_field_is_a_parse_error_not_a_silent_no_op() {
        // A typo in a key must not become a setting that nothing reads.
        let dir = scratch("typo");
        std::fs::write(
            dir.join(crate::paths::COMPOSITION_FILE_NAME),
            r#"{"version":1,"mounts":["udp-punch"]}"#,
        )
        .unwrap();
        let (_, problem) = load_composition(&dir);
        assert!(matches!(problem, Some(CompositionProblem::Malformed { .. })));
    }
}
