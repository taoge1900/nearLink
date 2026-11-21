//! The one privileged action this version actually performs.
//!
//! Everything else in the privileged set is a placeholder that answers `performed:false`, and
//! saying so in the manifest is part of the contract (task 23 ④'s "do not keep an empty
//! implementation on the whitelist"). `add_firewall_rule` is here because it is the smallest
//! change that measurably improves a direct connection on Windows, and because it is exactly the
//! kind of change a user can grant once and revoke.

use serde::Serialize;
use std::process::Command;

/// Longest accepted rule name; long enough to describe a product, short enough to stay readable
/// in the Windows Firewall UI.
const MAX_NAME: usize = 64;

/// What an authorized action did on this machine.
#[derive(Debug, Serialize)]
pub struct Performed {
    /// Whether the change was made.
    pub performed: bool,
    /// Stable class when it was not: `needs-elevation`, `netsh-failed`, `spawn-failed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<&'static str>,
    /// Human-readable detail for the model to translate; never the only signal.
    pub detail: String,
}

/// A validated firewall rule request.
#[derive(Debug, PartialEq, Eq)]
pub struct FirewallRule {
    /// Rule name as it will appear in Windows Firewall (prefixed with the product name).
    pub name: String,
    /// The local TCP port to allow inbound.
    pub port: u16,
}

/// Validate before touching the system.
///
/// The rule name ends up in a UI the user reads, and netsh treats some punctuation specially, so
/// the name is restricted rather than escaped; the port is bounded by the protocol.
pub fn validate_firewall_rule(name: &str, port: u64) -> Result<FirewallRule, String> {
    let name = name.trim();
    if name.is_empty() || name.len() > MAX_NAME {
        return Err(format!("name must be 1..={MAX_NAME} characters"));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
    {
        return Err("name may contain letters, digits, spaces, '-', '_' and '.'".into());
    }
    if !(1..=65535).contains(&port) {
        return Err("port must be 1..=65535".into());
    }
    Ok(FirewallRule {
        name: name.to_string(),
        port: port as u16,
    })
}

/// Add one inbound TCP allow rule for a port.
///
/// A non-elevated process reports that it needs elevation instead of trying to obtain it: this
/// surface runs as the user who started the product, and silently self-elevating would be a
/// different capability than the one the user granted.
pub fn add_firewall_rule(rule: &FirewallRule) -> Performed {
    let output = Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name=NearLink {}", rule.name),
            "dir=in",
            "action=allow",
            "protocol=TCP",
            &format!("localport={}", rule.port),
        ])
        .output();
    match output {
        Ok(output) => classify(
            output.status.success(),
            &String::from_utf8_lossy(&output.stdout),
            &String::from_utf8_lossy(&output.stderr),
        ),
        Err(error) => Performed {
            performed: false,
            error: Some("spawn-failed"),
            detail: error.to_string(),
        },
    }
}

fn classify(success: bool, stdout: &str, stderr: &str) -> Performed {
    let text = format!("{stdout}\n{stderr}");
    let lowered = text.to_lowercase();
    // Windows localizes netsh; both the English and the Chinese refusals are matched because the
    // two are what this product actually meets on the machines it ships to.
    let needs_elevation = lowered.contains("requires elevation")
        || lowered.contains("access is denied")
        || text.contains("请求的操作需要提升")
        || text.contains("拒绝访问");
    if needs_elevation {
        return Performed {
            performed: false,
            error: Some("needs-elevation"),
            detail: "the firewall change needs administrator rights; run the product as                      administrator once and try again"
                .into(),
        };
    }
    if success {
        return Performed {
            performed: true,
            error: None,
            detail: text.trim().to_string(),
        };
    }
    Performed {
        performed: false,
        error: Some("netsh-failed"),
        detail: text.trim().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::{classify, validate_firewall_rule};

    #[test]
    fn the_name_and_port_are_validated_before_anything_runs() {
        assert!(validate_firewall_rule("NearDesk agent", 9876).is_ok());
        assert!(validate_firewall_rule("", 9876).is_err());
        assert!(validate_firewall_rule("a".repeat(65).as_str(), 9876).is_err());
        assert!(validate_firewall_rule("bad; name", 9876).is_err());
        assert!(validate_firewall_rule("ok", 0).is_err());
        assert!(validate_firewall_rule("ok", 65536).is_err());
    }

    #[test]
    fn an_elevation_refusal_is_not_dressed_up_as_a_failure() {
        for output in [
            "The requested operation requires elevation.
",
            "Access is denied.
",
            "请求的操作需要提升。
",
            "拒绝访问。
",
        ] {
            let performed = classify(false, "", output);
            assert!(!performed.performed);
            assert_eq!(performed.error, Some("needs-elevation"), "{output}");
        }
    }

    #[test]
    fn a_successful_rule_is_reported_as_performed() {
        let performed = classify(true, "Ok.
", "");
        assert!(performed.performed);
        assert_eq!(performed.error, None);
    }

    #[test]
    fn an_unexpected_failure_keeps_the_output() {
        let performed = classify(false, "", "some other error");
        assert!(!performed.performed);
        assert_eq!(performed.error, Some("netsh-failed"));
        assert!(performed.detail.contains("some other error"));
    }
}
