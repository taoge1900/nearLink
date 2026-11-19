//! The remote side's dispatch table.
//!
//! A registry, not a `match` on a constant list: the set of capabilities a host has is decided
//! by its [`Policy`], and a host with no terminal grant must not merely refuse terminal
//! requests — it must have no terminal object to route them to. [`Backends::from_policy`] is
//! therefore the only constructor a production host uses; [`Backends::insert`] exists for tests
//! and for a future host that composes capabilities differently.
//!
//! The registry also makes the two failure modes distinguishable, which matters to an agent:
//! a domain name this protocol does not know (`unsupported_domain`) is a caller bug, while a
//! known domain the host did not grant (`denied`) is a deployment fact. Both are refusals, and
//! they call for different next actions.

use crate::grants::{Domain, Policy};
use crate::protocol::{code, RemoteError};
use serde_json::Value;
use std::collections::BTreeMap;

/// One capability domain's implementation.
///
/// Implementations must be safe to call from several threads at once (the executor may serve
/// several peers), which is why the trait is `Send + Sync` and `handle` takes `&self`.
pub trait Backend: Send + Sync {
    /// Performs `op` with `args`, or returns a structured refusal.
    fn handle(&self, op: &str, args: &Value) -> Result<Value, RemoteError>;
}

/// The set of domains this host can dispatch.
#[derive(Default)]
pub struct Backends {
    map: BTreeMap<&'static str, Box<dyn Backend>>,
}

impl Backends {
    /// An empty registry: every request is denied.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Builds a registry from a policy.
    ///
    /// Fails when a granted domain's own configuration is unusable (a filesystem root that
    /// does not exist, for example). That is deliberately fatal: a host configured to serve a
    /// path that is not there should refuse to start serving, not silently serve nothing.
    pub fn from_policy(policy: &Policy) -> Result<Self, String> {
        let mut registry = Self::empty();
        if let Some(_sys) = &policy.sys {
            registry.insert(Domain::Sys, Box::new(crate::backends::sys::SysBackend::new()));
        }
        if let Some(fs) = &policy.fs {
            let backend = crate::backends::fs::FsBackend::new(fs.clone())?;
            registry.insert(Domain::Fs, Box::new(backend));
        }
        if let Some(term) = &policy.term {
            let backend = crate::backends::term::TermBackend::new(term.clone())?;
            registry.insert(Domain::Term, Box::new(backend));
        }
        Ok(registry)
    }

    /// Adds or replaces a domain implementation.
    pub fn insert(&mut self, domain: Domain, backend: Box<dyn Backend>) {
        self.map.insert(domain.as_str(), backend);
    }

    /// Whether a domain is present.
    pub fn contains(&self, domain: Domain) -> bool {
        self.map.contains_key(domain.as_str())
    }

    /// Domain names present, sorted.
    pub fn domains(&self) -> Vec<&'static str> {
        self.map.keys().copied().collect()
    }

    /// Routes a request. This is the only entry point the executor uses.
    pub fn dispatch(&self, domain: &str, op: &str, args: &Value) -> Result<Value, RemoteError> {
        let Some(known) = Domain::parse(domain) else {
            return Err(RemoteError::new(
                code::UNSUPPORTED_DOMAIN,
                format!(
                    "domain {domain:?} is not part of this protocol version (known: sys, fs, term, device)"
                ),
            ));
        };
        let Some(backend) = self.map.get(known.as_str()) else {
            return Err(RemoteError::new(
                code::DENIED,
                format!("domain {domain:?} is not granted on this host"),
            ));
        };
        backend.handle(op, args)
    }
}

/// Builds the "unknown operation" refusal every backend returns for a name it does not serve.
pub(crate) fn unsupported_op(domain: &str, op: &str, known: &[&str]) -> RemoteError {
    RemoteError::new(
        code::UNSUPPORTED_OP,
        format!("{domain} does not implement {op:?} (known: {})", known.join(", ")),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn unknown_and_ungranted_domains_are_distinguishable() {
        let registry = Backends::from_policy(&Policy::deny_all()).unwrap();
        let unknown = registry.dispatch("nope", "x", &Value::Null).unwrap_err();
        assert_eq!(unknown.code, code::UNSUPPORTED_DOMAIN);
        let denied = registry.dispatch("term", "exec", &Value::Null).unwrap_err();
        assert_eq!(denied.code, code::DENIED);
    }

    #[test]
    fn a_granted_domain_with_no_matching_op_says_so() {
        let policy: Policy = serde_json::from_str(r#"{"sys":{}}"#).unwrap();
        let registry = Backends::from_policy(&policy).unwrap();
        let info = registry.dispatch("sys", "info", &json!({})).unwrap();
        assert!(info.get("os").is_some());
        let wrong = registry.dispatch("sys", "launch", &json!({})).unwrap_err();
        assert_eq!(wrong.code, code::UNSUPPORTED_OP);
    }
}
