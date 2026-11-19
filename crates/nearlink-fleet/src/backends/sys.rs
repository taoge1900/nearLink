//! `sys` — read-only machine facts.
//!
//! This is the cheapest useful domain: it is what lets an agent decide *which* machine of a
//! group should receive a given artifact (the one with the right OS, the right core count) and
//! what a snapshot of the fleet looks like. Nothing here is user content.
//!
//! Deliberately absent: environment variables and executable paths. An environment dump is how
//! a "harmless machine facts" capability becomes a credential exfiltration path, and it is not
//! needed to make a deployment decision.

use crate::backend::unsupported_op;
use crate::protocol::RemoteError;
use serde_json::{json, Value};

/// The `sys` domain.
pub struct SysBackend;

impl SysBackend {
    /// Constructor.
    pub fn new() -> Self {
        Self
    }
}

impl Default for SysBackend {
    fn default() -> Self {
        Self::new()
    }
}

fn hostname() -> String {
    if cfg!(windows) {
        std::env::var("COMPUTERNAME")
    } else {
        std::env::var("HOSTNAME")
    }
    .unwrap_or_else(|_| "unknown".to_string())
}

impl crate::backend::Backend for SysBackend {
    fn handle(&self, op: &str, _args: &Value) -> Result<Value, RemoteError> {
        match op {
            "info" => Ok(json!({
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "family": std::env::consts::FAMILY,
                "hostname": hostname(),
                "parallelism": std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(1),
            })),
            "now" => Ok(json!({
                "unix_ms": std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0),
            })),
            other => Err(unsupported_op("sys", other, &["info", "now"])),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Backend;
    use crate::protocol::code;

    #[test]
    fn info_has_the_documented_shape() {
        let info = SysBackend::new().handle("info", &Value::Null).unwrap();
        for key in ["os", "arch", "family", "hostname", "parallelism"] {
            assert!(info.get(key).is_some(), "sys.info is missing {key:?}");
        }
        assert_eq!(info["os"], std::env::consts::OS);
        assert!(info["parallelism"].as_u64().unwrap() >= 1);
    }

    #[test]
    fn unknown_op_is_a_typed_refusal() {
        let err = SysBackend::new().handle("env", &Value::Null).unwrap_err();
        assert_eq!(err.code, code::UNSUPPORTED_OP);
    }
}
