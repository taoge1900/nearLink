//! Request and response bodies — what an agent asks for, and what it gets back.
//!
//! The body is JSON. That is a deliberate exception to this workspace's rule about
//! hand-rolling formats, and it is the narrow one the rule allows: the body is an *interface
//! format* exchanged with an agent and with tools written in other languages, and a hand-rolled
//! binary body would buy nothing here (bodies are small; the envelope already carries the
//! framing and the version).
//!
//! ## Errors are a taxonomy, not a sentence
//!
//! [`RemoteError::code`] is a stable identifier from [`code`]. An agent that reads a failed
//! result must be able to branch on it — "not granted on this host" and "the command exited
//! non-zero" call for completely different next actions, and neither is recoverable from a
//! prose message. The prose is for the human reading the log.
//!
//! ## Responses are bounded
//!
//! [`MAX_RESPONSE_BYTES`] is enforced by the executor. A response that would exceed it is
//! replaced with a `payload_too_large` error rather than truncated: a truncated JSON document is
//! not a partial answer, it is an unparseable one, and silently delivering it teaches the agent
//! that the capability is broken. Bulk results belong to the file domain.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Largest serialized response the executor will return.
///
/// Sized for "a page of log lines or a directory listing", not for artifacts. The file domain
/// carries artifacts.
pub const MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// Stable error identifiers. Agents branch on these; do not rename without a wire-version bump.
pub mod code {
    /// The host does not grant this capability at all. There is no backend for it here.
    pub const DENIED: &str = "denied";
    /// The capability exists but the operation name is not one it implements.
    pub const UNSUPPORTED_OP: &str = "unsupported_op";
    /// The domain name is not part of this protocol version.
    pub const UNSUPPORTED_DOMAIN: &str = "unsupported_domain";
    /// The request body was not valid JSON, or was missing required fields.
    pub const BAD_REQUEST: &str = "bad_request";
    /// Arguments were well-formed JSON but not acceptable (missing, wrong type, out of range).
    pub const BAD_ARGS: &str = "bad_args";
    /// A path, peer or other named thing does not exist.
    pub const NOT_FOUND: &str = "not_found";
    /// The operation was refused by the host's own constraints (path outside roots, program not
    /// allowlisted, execution not permitted).
    pub const FORBIDDEN: &str = "forbidden";
    /// The operation ran and failed at the OS/IO level.
    pub const IO: &str = "io";
    /// The operation did not finish within its deadline.
    pub const TIMEOUT: &str = "timeout";
    /// The result would exceed [`super::MAX_RESPONSE_BYTES`].
    pub const PAYLOAD_TOO_LARGE: &str = "payload_too_large";
    /// A bounded host resource is full (for example, every job slot is running).
    pub const RESOURCE_EXHAUSTED: &str = "resource_exhausted";
    /// The host hit an internal inconsistency. Not an agent-recoverable condition.
    pub const INTERNAL: &str = "internal";
}

/// A unit of work an agent asks a remote machine to perform.
///
/// `domain` and `op` are plain strings rather than an enum in the body: the domain set is the
/// *host's* grant set, not the protocol's, and a host must be able to say "I know that domain,
/// and you were not granted it" (see [`crate::grants`]). Encoding the domains as an enum here
/// would make an unknown domain indistinguishable from a denied one at the wire level.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Capability domain, e.g. `sys`, `fs`, `term`.
    pub domain: String,
    /// Operation within the domain, e.g. `info`, `list`, `exec`.
    pub op: String,
    /// Operation arguments. `null`/absent for operations that take none.
    #[serde(default)]
    pub args: Value,
}

impl Request {
    /// Convenience constructor.
    pub fn new(domain: impl Into<String>, op: impl Into<String>, args: Value) -> Self {
        Self {
            domain: domain.into(),
            op: op.into(),
            args,
        }
    }
}

/// The answer to one [`Request`].
///
/// Exactly one of `data` and `error` is `Some` on a well-formed response; both are optional on
/// the wire so a minimal ack costs nothing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Response {
    /// Whether the operation succeeded.
    pub ok: bool,
    /// Result payload on success.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    /// Failure description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RemoteError>,
}

impl Response {
    /// A successful response.
    pub fn success(data: Value) -> Self {
        Self {
            ok: true,
            data: Some(data),
            error: None,
        }
    }

    /// A failed response.
    pub fn failure(error: RemoteError) -> Self {
        Self {
            ok: false,
            data: None,
            error: Some(error),
        }
    }

    /// A failed response from its parts.
    pub fn error(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::failure(RemoteError::new(code, message))
    }
}

/// A structured failure.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemoteError {
    /// One of [`code`].
    pub code: String,
    /// Human-readable detail. Never the only thing an agent can act on.
    pub message: String,
}

impl RemoteError {
    /// Constructor.
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl std::fmt::Display for RemoteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trips_and_defaults_args_to_null() {
        let request: Request = serde_json::from_str(r#"{"domain":"sys","op":"info"}"#).unwrap();
        assert_eq!(request.args, Value::Null);
        let encoded = serde_json::to_string(&request).unwrap();
        assert_eq!(encoded, r#"{"domain":"sys","op":"info","args":null}"#);
        let back: Request = serde_json::from_str(&encoded).unwrap();
        assert_eq!(back, request);
    }

    #[test]
    fn unknown_request_fields_are_refused() {
        assert!(serde_json::from_str::<Request>(r#"{"domain":"sys","op":"info","x":1}"#).is_err());
    }

    #[test]
    fn failed_response_omits_data_and_keeps_the_code() {
        let response = Response::error(code::DENIED, "term is not granted on this host");
        let encoded = serde_json::to_string(&response).unwrap();
        assert!(!encoded.contains("\"data\""));
        let back: Response = serde_json::from_str(&encoded).unwrap();
        assert!(!back.ok);
        assert_eq!(back.error.unwrap().code, code::DENIED);
    }
}
