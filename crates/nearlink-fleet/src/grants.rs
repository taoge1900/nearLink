//! What a remote host permits — and, structurally, what it is even able to do.
//!
//! ## Default deny is a shape of the program, not a check
//!
//! The executor is built *from* a [`Policy`]. A domain whose config is `None` produces no
//! [`crate::backend::Backend`] object at all, so there is no code path from a request to that
//! capability: the request fails at the registry lookup, before any operation-specific logic
//! runs. This is how the project's rule — "an un-granted action must be impossible, not
//! merely refused" — is satisfied. A runtime `if !granted` check would be one refactor away
//! from being bypassed; a missing object is not.
//!
//! An empty policy (`{}`) grants nothing. A host that starts with the default policy can be
//! connected to and will answer, and every operation is denied — which is the honest state of
//! a machine nobody has decided to trust yet.
//!
//! ## Unknown keys are refused
//!
//! `deny_unknown_fields` is on every type here. A typo (`"root"` for `"roots"`) or a capability
//! this build does not implement (`"device"`) must fail loudly at configuration time, not be
//! silently dropped into a policy that looks narrower than the user believes it is.
//!
//! ## The device domain
//!
//! [`Domain::Device`] is a known name in the protocol (so a caller can say "that domain exists
//! but this host does not grant it", rather than "unknown domain"), but there is no config type
//! for it yet: requirement 08's board support is a later slice. Writing `"device"` into a policy
//! is refused by `deny_unknown_fields` — the configuration cannot pretend to grant something the
//! process does not implement.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// A capability family a remote host may grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Domain {
    /// Read-only machine facts.
    Sys,
    /// Filesystem access inside configured roots.
    Fs,
    /// Program execution from an allowlist.
    Term,
    /// Board/serial/device access. Known, not yet implemented.
    Device,
}

impl Domain {
    /// Every domain name this protocol version knows.
    pub const ALL: &'static [Domain] = &[Domain::Sys, Domain::Fs, Domain::Term, Domain::Device];

    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Domain::Sys => "sys",
            Domain::Fs => "fs",
            Domain::Term => "term",
            Domain::Device => "device",
        }
    }

    /// Parses a wire name. `None` means "not part of this protocol version".
    pub fn parse(name: &str) -> Option<Domain> {
        Domain::ALL.iter().copied().find(|d| d.as_str() == name)
    }
}

/// Read-only machine facts. No options: the information is not sensitive by policy.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SysConfig {}

/// Filesystem access confined to `roots`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FsConfig {
    /// Directories the host allows access under. Empty means the domain is granted but every
    /// path is outside — a legal, and useful, way to stage a rollout.
    pub roots: Vec<PathBuf>,
    /// Largest single read.
    pub max_read_bytes: u64,
}

impl Default for FsConfig {
    fn default() -> Self {
        Self {
            roots: Vec::new(),
            max_read_bytes: 1024 * 1024,
        }
    }
}

/// Program execution from an explicit allowlist.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TermConfig {
    /// Programs that may be run. Exact match against the `program` argument. Empty = every
    /// execution is refused, which is the default even when the domain is granted.
    pub allow_programs: Vec<String>,
    /// Directories a working directory must be inside. Empty = only an absent `cwd` is allowed.
    pub cwd_roots: Vec<PathBuf>,
    /// Default deadline when the request does not carry one.
    pub default_timeout_ms: u64,
    /// Ceiling on captured stdout/stderr per stream (bytes kept; the rest is drained and
    /// discarded so the child cannot block on a full pipe).
    pub max_output_bytes: usize,
    /// How many `term.submit` jobs this host keeps at once. Finished jobs are evicted
    /// oldest-first; when every slot is running, a new submit is refused rather than queued.
    pub max_jobs: usize,
    /// Runtime a job gets when the request does not carry `timeout_ms`.
    pub default_job_timeout_ms: u64,
    /// Hard ceiling on a submitted job's runtime.
    pub max_job_runtime_ms: u64,
}

impl Default for TermConfig {
    fn default() -> Self {
        Self {
            allow_programs: Vec::new(),
            cwd_roots: Vec::new(),
            default_timeout_ms: 30_000,
            max_output_bytes: 64 * 1024,
            max_jobs: 16,
            default_job_timeout_ms: 10 * 60 * 1000,
            max_job_runtime_ms: 60 * 60 * 1000,
        }
    }
}

/// A host's grant set.
///
/// Serializable so a host can be configured by a file the user (or their agent) can read and
/// review. There is deliberately no "all" or "default" switch: every domain is named or absent.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Policy {
    /// Read-only system facts; `Some(())`-like presence is the grant.
    pub sys: Option<SysConfig>,
    /// Filesystem domain.
    pub fs: Option<FsConfig>,
    /// Terminal domain.
    pub term: Option<TermConfig>,
}

impl Policy {
    /// A policy that grants nothing.
    pub fn deny_all() -> Self {
        Self::default()
    }

    /// Whether a domain is granted.
    pub fn granted(&self, domain: Domain) -> bool {
        match domain {
            Domain::Sys => self.sys.is_some(),
            Domain::Fs => self.fs.is_some(),
            Domain::Term => self.term.is_some(),
            Domain::Device => false,
        }
    }

    /// Parses a policy document.
    pub fn from_json_str(text: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(text)
    }

    /// Reads a policy document from disk.
    pub fn from_file(path: impl AsRef<std::path::Path>) -> Result<Self, PolicyFileError> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path).map_err(|e| PolicyFileError(format!("{}: {e}", path.display())))?;
        Self::from_json_str(&text).map_err(|e| PolicyFileError(format!("{}: {e}", path.display())))
    }
}

/// A policy file that could not be read or parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyFileError(
    /// Human-readable detail, including the path.
    pub String,
);

impl std::fmt::Display for PolicyFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for PolicyFileError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_policy_grants_nothing() {
        let policy = Policy::deny_all();
        for domain in Domain::ALL {
            assert!(!policy.granted(*domain), "{} should be denied", domain.as_str());
        }
    }

    #[test]
    fn domains_are_granted_only_by_presence() {
        let policy: Policy = serde_json::from_str(r#"{"sys":{},"fs":{"roots":["/tmp"]}}"#).unwrap();
        assert!(policy.granted(Domain::Sys));
        assert!(policy.granted(Domain::Fs));
        assert!(!policy.granted(Domain::Term));
        assert!(!policy.granted(Domain::Device));
        assert_eq!(policy.fs.unwrap().roots, vec![PathBuf::from("/tmp")]);
    }

    #[test]
    fn a_typo_is_refused_instead_of_widening_silently() {
        assert!(Policy::from_json_str(r#"{"term":{"allow_program":["x"]}}"#).is_err());
    }

    #[test]
    fn the_device_domain_cannot_be_configured_yet() {
        // Known as a name (so a refusal can explain itself), not grantable (no implementation).
        assert_eq!(Domain::parse("device"), Some(Domain::Device));
        assert!(Policy::from_json_str(r#"{"device":{}}"#).is_err());
    }

    #[test]
    fn term_defaults_deny_every_program() {
        let policy: Policy = serde_json::from_str(r#"{"term":{}}"#).unwrap();
        let term = policy.term.unwrap();
        assert!(term.allow_programs.is_empty());
        assert_eq!(term.default_timeout_ms, 30_000);
    }

    #[test]
    fn domain_names_round_trip() {
        for domain in Domain::ALL {
            assert_eq!(Domain::parse(domain.as_str()), Some(*domain));
        }
        assert_eq!(Domain::parse("nope"), None);
    }
}
