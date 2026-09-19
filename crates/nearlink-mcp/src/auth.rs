//! The one-time authorization model.
//!
//! Product rule (`需求/需求05-干净与AI友好.md` §二): the user authorizes **once**, with the purpose
//! and scope stated plainly; after that, repairs proceed silently. If the user declines, the
//! request is not repeated.
//!
//! The mechanism is deliberately boring: a token file written only after an interactive consent
//! step that this crate does not perform on its own. Nothing here can grant itself authority —
//! [`Authorization::grant`] is called by the CLI's explicit consent path, not by the API surface.
//! An assistant calling `POST /api/v1/actions` without a token gets a refusal, and that refusal
//! is the intended behaviour rather than an error to be worked around.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Actions that change the machine. The whitelist is closed: anything not listed is refused.
pub const PRIVILEGED_ACTIONS: &[&str] = &["add_firewall_rule", "enable_upnp_client", "restart_network_service"];

/// Operations that only observe — whether exposed as an MCP tool or as an HTTP action.
/// Never require authorization.
pub const READ_ONLY_ACTIONS: &[&str] = &[
    "test_connection",
    "diagnose_network",
    "get_network_stats",
];

/// A stored user authorization.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Authorization {
    /// Opaque token presented with each privileged call.
    pub token: String,
    /// When consent was given (RFC 3339, seconds precision).
    pub granted_at: String,
    /// Which of [`PRIVILEGED_ACTIONS`] this authorization covers.
    pub actions: Vec<String>,
}

/// Where the authorization lives.
///
/// A user-scoped file rather than a registry key or a system service: an authorization the user
/// cannot find is an authorization the user cannot revoke, and revocability is the point.
pub fn store_path() -> PathBuf {
    let base = if cfg!(windows) {
        std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .unwrap_or_else(std::env::temp_dir)
    };
    base.join("NearLink").join("authorization.json")
}

impl Authorization {
    /// Records consent. Called only from the interactive consent path.
    ///
    /// `actions` is filtered against [`PRIVILEGED_ACTIONS`]: consent to one class of change is not
    /// consent to every class, and a caller that passes an unknown action gets it dropped rather
    /// than stored.
    pub fn grant(actions: &[&str]) -> std::io::Result<Self> {
        let allowed: Vec<String> = actions
            .iter()
            .filter(|a| PRIVILEGED_ACTIONS.contains(a))
            .map(|a| (*a).to_string())
            .collect();
        let auth = Self {
            token: new_token(),
            granted_at: crate::diagnosis::now_iso8601(),
            actions: allowed,
        };
        let path = store_path();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&path, serde_json::to_vec_pretty(&auth)?)?;
        Ok(auth)
    }

    /// Loads a stored authorization, if any.
    ///
    /// A malformed or unreadable file is treated as *no authorization* rather than an error:
    /// failing closed is the only safe direction here.
    pub fn load() -> Option<Self> {
        let raw = std::fs::read(store_path()).ok()?;
        serde_json::from_slice(&raw).ok()
    }

    /// Removes the stored authorization.
    pub fn revoke() -> std::io::Result<()> {
        match std::fs::remove_file(store_path()) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Whether this authorization covers `action`.
    ///
    /// Read-only actions are always permitted; privileged ones must be listed explicitly.
    pub fn permits(&self, action: &str) -> bool {
        if READ_ONLY_ACTIONS.contains(&action) {
            return true;
        }
        self.actions.iter().any(|a| a == action)
    }
}

/// Checks a presented token against stored consent.
///
/// `None` — no authorization stored — is a refusal, not a prompt to ask the user to create one.
pub fn check(action: &str, presented: Option<&str>) -> bool {
    if READ_ONLY_ACTIONS.contains(&action) {
        return true;
    }
    let Some(stored) = Authorization::load() else {
        return false;
    };
    match presented {
        Some(t) => constant_time_eq(t.as_bytes(), stored.token.as_bytes()) && stored.permits(action),
        None => false,
    }
}

/// Compares without an early exit, so that a token cannot be recovered by timing a rejection.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Generates an unguessable token without adding a dependency.
///
/// Entropy comes from the OS via `RandomState` (which is seeded from the system RNG), mixed with
/// wall-clock nanoseconds and the process id. This is not a cryptographic primitive and is not
/// used as one — it gates a local, user-authorized action, and the threat model is "another local
/// process guessing it", not "an attacker with the file".
fn new_token() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};

    let mut parts = Vec::new();
    for _ in 0..4 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0),
        );
        h.write_u32(std::process::id());
        parts.push(format!("{:016x}", h.finish()));
    }
    parts.join("")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_actions_never_need_authorization() {
        assert!(check("test_connection", None));
    }

    #[test]
    fn privileged_action_without_token_is_refused() {
        // Deliberately does not create an authorization: the refusal path is the behaviour under
        // test, and it must not depend on the state of the developer's own machine.
        assert!(!check("add_firewall_rule", None));
        assert!(!check("add_firewall_rule", Some("not-the-token")));
    }

    #[test]
    fn permits_only_lists_granted_actions() {
        let auth = Authorization {
            token: "t".into(),
            granted_at: "2026-01-01T00:00:00Z".into(),
            actions: vec!["enable_upnp_client".into()],
        };
        assert!(auth.permits("enable_upnp_client"));
        assert!(!auth.permits("add_firewall_rule"), "consent is per-action, not blanket");
        assert!(auth.permits("test_connection"));
    }

    #[test]
    fn tokens_are_not_repeated() {
        let a = new_token();
        let b = new_token();
        assert_ne!(a, b);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn constant_time_eq_matches_normal_equality() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }
}
