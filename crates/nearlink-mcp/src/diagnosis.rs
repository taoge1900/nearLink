//! Diagnosis model and collection.
//!
//! The distinction this module exists to preserve: **what was measured** versus **what was
//! assumed**. Every failure path here reports `unknown` or a specific blocker class rather than
//! collapsing into "IPv6 is broken" — a single missed probe does not prove a carrier is
//! filtering, and an assistant that reports it as such will send a user on a pointless errand.
//!
//! See `需求/规格书-办公远控产品v1.1.md` §5.5 for the product specification and
//! `docs/tasks/remaining-work-r18.md` P2 for the boundary this version deliberately stops at:
//! **read-only triage**. Repair is a separate, explicitly-authorized action (see [`crate::auth`]).

use serde::{Deserialize, Serialize};
use std::process::Command;

/// Current link state, as reported to a caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Nothing detected wrong, but no session is running either.
    Ok,
    /// A direct peer-to-peer path is in use.
    Direct,
    /// Connected through a fallback path. Degraded, not broken — never surface as an error.
    Relayed,
    /// No direct path could be established.
    NoDirectPath,
    /// The connection engine is not available on this machine.
    EngineUnavailable,
}

/// A class of obstacle. Mirrors the `blockers[].type` enum in `openapi.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockerType {
    /// Inbound traffic is being dropped by a local firewall rule.
    FirewallBlocked,
    /// UPnP is unavailable, so no mapping can be requested.
    UpnpDisabled,
    /// The operating system's IPv6 binding is disabled on one or more adapters.
    AdapterBindingDisabled,
    /// No globally routable address is configured.
    NoUsableAddress,
    /// A check could not be completed. **This is an unknown, not a diagnosis.**
    ProbeUnverified,
    /// The path to a specific peer failed.
    PeerPathFailed,
}

/// One detected obstacle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Blocker {
    /// The class of obstacle.
    #[serde(rename = "type")]
    pub kind: BlockerType,
    /// Specifics: which adapter, which port, which direction.
    pub detail: String,
    /// What would resolve it, phrased for a model to translate into user language.
    pub solution_hint: String,
    /// Whether resolving it needs an authorized action. If true, ask once; on refusal, stop.
    pub requires_privilege: bool,
    /// The action id that addresses this blocker, when one exists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggested_action: Option<String>,
}

/// Anonymised description of the network environment.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkEnvironment {
    /// Carrier, if resolvable. `None` when it could not be determined (never guessed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isp: Option<String>,
    /// NAT behaviour class, or `unknown`.
    #[serde(default = "unknown_nat")]
    pub nat_type: String,
    /// Whether a *usable* global IPv6 address exists — after the gate check, not merely present.
    pub has_public_ipv6: bool,
    /// Address family currently in use, if a session is live.
    #[serde(default = "unknown_family")]
    pub address_family_in_use: String,
}

fn unknown_nat() -> String {
    "unknown".to_string()
}

fn unknown_family() -> String {
    "unknown".to_string()
}

/// A complete diagnosis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Diagnosis {
    /// Current link state.
    pub status: Status,
    /// Obstacles found. Empty means none detected — not that the network is optimal.
    pub blockers: Vec<Blocker>,
    /// Anonymised environment description.
    pub network_environment: NetworkEnvironment,
    /// When this was measured. Measurements age; callers must not present stale numbers as live.
    pub sampled_at: String,
}

/// One adapter's IPv6 binding state, as read from the system.
#[derive(Debug, Clone, Deserialize)]
pub struct AdapterBinding {
    /// Adapter name as the OS reports it.
    #[serde(rename = "Name")]
    pub name: String,
    /// Whether the IPv6 component is bound to this adapter.
    #[serde(rename = "Enabled")]
    pub enabled: bool,
}

/// Reads system state. A trait so that tests can inject fixed states instead of needing a
/// machine in a particular condition — the acceptance cases for triage are all *unusual*
/// machines, which is precisely what a test environment does not have.
pub trait DiagnosisSource {
    /// IPv6 binding state per adapter.
    fn adapter_bindings(&self) -> Result<Vec<AdapterBinding>, String>;
    /// Global IPv6 addresses currently assigned.
    fn global_ipv6_addresses(&self) -> Result<Vec<String>, String>;
    /// Whether an outbound UDP probe reached the network. `None` = could not be determined.
    fn outbound_udp_probe(&self) -> Option<bool>;
}

/// Reads real system state on Windows via `Get-NetAdapterBinding` / `Get-NetIPAddress`.
///
/// PowerShell is used rather than the Win32 IP Helper API because it returns *structured* JSON
/// whose property names are stable across locales, whereas `netsh` output is localized and would
/// need a different parser per display language. The ~200ms cost is acceptable for an on-demand
/// diagnosis.
#[derive(Debug, Default)]
pub struct WindowsSource;

impl WindowsSource {
    fn powershell_json(script: &str) -> Result<String, String> {
        let out = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .output()
            .map_err(|e| format!("could not run powershell: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "powershell exited with {}",
                out.status.code().unwrap_or(-1)
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

impl DiagnosisSource for WindowsSource {
    fn adapter_bindings(&self) -> Result<Vec<AdapterBinding>, String> {
        let script = "Get-NetAdapterBinding -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue \
                      | Select-Object Name,Enabled | ConvertTo-Json -Compress";
        let raw = Self::powershell_json(script)?;
        let raw = raw.trim();
        if raw.is_empty() {
            return Ok(vec![]);
        }
        // ConvertTo-Json emits a bare object instead of a one-element array; normalize.
        if raw.starts_with('{') {
            let one: AdapterBinding =
                serde_json::from_str(raw).map_err(|e| format!("parse bindings: {e}"))?;
            return Ok(vec![one]);
        }
        serde_json::from_str(raw).map_err(|e| format!("parse bindings: {e}"))
    }

    fn global_ipv6_addresses(&self) -> Result<Vec<String>, String> {
        let script = "Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue \
                      | Where-Object { $_.PrefixOrigin -ne 'WellKnown' } \
                      | Select-Object -ExpandProperty IPAddress";
        let raw = Self::powershell_json(script)?;
        Ok(raw
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .filter(|l| is_global_ipv6(l))
            .map(str::to_string)
            .collect())
    }

    fn outbound_udp_probe(&self) -> Option<bool> {
        // A UDP send to a documentation-range address (RFC 5737 TEST-NET-1) succeeds as soon as a
        // route exists, without disturbing any real host. Failure to reach the socket layer is
        // the signal; we are not waiting for a reply, because none is expected.
        let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
        match sock.send_to(b"nearlink-probe", "192.0.2.1:9") {
            Ok(_) => Some(true),
            Err(_) => Some(false),
        }
    }
}

/// Whether an address literal is a globally routable IPv6 address (`2000::/3`, minus
/// documentation and other special ranges).
///
/// Kept deliberately conservative: reporting "no usable address" when one exists costs the user
/// nothing, while reporting a usable address that is not usable sends them chasing a
/// non-problem.
pub fn is_global_ipv6(addr: &str) -> bool {
    let addr = addr.split('%').next().unwrap_or(addr); // strip zone id
    let Ok(ip) = addr.parse::<std::net::Ipv6Addr>() else {
        return false;
    };
    let seg = ip.segments()[0];
    if seg & 0xe000 != 0x2000 {
        return false; // not in 2000::/3
    }
    match seg {
        0x2001 if ip.segments()[1] == 0x0db8 => false, // documentation
        0x3fff => false,
        _ => true,
    }
}

/// Runs the read-only triage.
///
/// Never fails: an unreadable source becomes a [`BlockerType::ProbeUnverified`] blocker (an
/// honest "could not determine") rather than an error, because a diagnosis that gives up tells
/// the user nothing.
pub fn diagnose(source: &dyn DiagnosisSource) -> Diagnosis {
    let mut blockers = Vec::new();

    let bindings = source.adapter_bindings();
    let addresses = source.global_ipv6_addresses();
    let probe = source.outbound_udp_probe();

    let disabled: Vec<String> = match &bindings {
        Ok(list) => list.iter().filter(|b| !b.enabled).map(|b| b.name.clone()).collect(),
        Err(e) => {
            blockers.push(Blocker {
                kind: BlockerType::ProbeUnverified,
                detail: format!("could not read adapter bindings: {e}"),
                solution_hint: "Adapter binding state is unknown. Do not tell the user IPv6 is \
                                blocked — say the check could not be completed."
                    .to_string(),
                requires_privilege: false,
                suggested_action: None,
            });
            vec![]
        }
    };

    if !disabled.is_empty() {
        blockers.push(Blocker {
            kind: BlockerType::AdapterBindingDisabled,
            detail: format!("IPv6 is unbound on: {}", disabled.join(", ")),
            solution_hint: "Enable the IPv6 binding on the named adapters. This changes system \
                            network settings and therefore needs the user's explicit approval."
                .to_string(),
            requires_privilege: true,
            suggested_action: None, // binding repair is not in the v0.1 action whitelist
        });
    }

    let has_global = match &addresses {
        Ok(list) => !list.is_empty(),
        Err(e) => {
            blockers.push(Blocker {
                kind: BlockerType::ProbeUnverified,
                detail: format!("could not enumerate IPv6 addresses: {e}"),
                solution_hint: "Address state is unknown; do not report it as absent."
                    .to_string(),
                requires_privilege: false,
                suggested_action: None,
            });
            false
        }
    };

    if bindings.is_ok() && addresses.is_ok() && !has_global && disabled.is_empty() {
        blockers.push(Blocker {
            kind: BlockerType::NoUsableAddress,
            detail: "no globally routable IPv6 address is configured".to_string(),
            solution_hint: "The machine is reachable only over IPv4. This is not something to fix \
                            on this machine alone — router or carrier configuration is involved, \
                            so describe the situation rather than proposing a local change."
                .to_string(),
            requires_privilege: false,
            suggested_action: None,
        });
    }

    if probe == Some(false) {
        blockers.push(Blocker {
            kind: BlockerType::ProbeUnverified,
            detail: "an outbound UDP probe could not be sent".to_string(),
            solution_hint: "Outbound UDP appears blocked. Redirected or restricted egress is a \
                            common cause; ask the user about their network context instead of \
                            stating a cause."
                .to_string(),
            requires_privilege: false,
            suggested_action: Some("test_connection".to_string()),
        });
    }

    Diagnosis {
        status: if blockers.is_empty() { Status::Ok } else { Status::NoDirectPath },
        blockers,
        network_environment: NetworkEnvironment {
            isp: None, // not resolved in v0.1; reported absent rather than guessed
            nat_type: unknown_nat(),
            has_public_ipv6: has_global,
            address_family_in_use: unknown_family(),
        },
        sampled_at: now_iso8601(),
    }
}

/// RFC 3339-ish UTC timestamp, seconds precision, without pulling in a date library.
pub fn now_iso8601() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Days-since-epoch to civil date (Howard Hinnant's algorithm, shortened).
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed {
        bindings: Result<Vec<AdapterBinding>, String>,
        addrs: Result<Vec<String>, String>,
        probe: Option<bool>,
    }

    impl DiagnosisSource for Fixed {
        fn adapter_bindings(&self) -> Result<Vec<AdapterBinding>, String> {
            self.bindings.clone()
        }
        fn global_ipv6_addresses(&self) -> Result<Vec<String>, String> {
            self.addrs.clone()
        }
        fn outbound_udp_probe(&self) -> Option<bool> {
            self.probe
        }
    }

    fn binding(name: &str, enabled: bool) -> AdapterBinding {
        AdapterBinding { name: name.into(), enabled }
    }

    #[test]
    fn healthy_machine_has_no_blockers() {
        let src = Fixed {
            bindings: Ok(vec![binding("Ethernet", true)]),
            addrs: Ok(vec!["2408:823c::1".into()]),
            probe: Some(true),
        };
        let d = diagnose(&src);
        assert!(d.blockers.is_empty(), "unexpected blockers: {:?}", d.blockers);
        assert!(d.network_environment.has_public_ipv6);
    }

    #[test]
    fn disabled_binding_is_reported_as_such_not_as_carrier_blocking() {
        let src = Fixed {
            bindings: Ok(vec![binding("Ethernet", false)]),
            addrs: Ok(vec![]),
            probe: Some(true),
        };
        let d = diagnose(&src);
        let kinds: Vec<_> = d.blockers.iter().map(|b| b.kind).collect();
        assert!(kinds.contains(&BlockerType::AdapterBindingDisabled));
        // A disabled binding must NOT also be reported as "no usable address" — one cause, one
        // blocker, so the user is not sent chasing two problems.
        assert!(!kinds.contains(&BlockerType::NoUsableAddress));
    }

    #[test]
    fn unreadable_source_yields_unknown_not_a_diagnosis() {
        let src = Fixed {
            bindings: Err("poweshell missing".into()),
            addrs: Err("powershell missing".into()),
            probe: None,
        };
        let d = diagnose(&src);
        assert!(d
            .blockers
            .iter()
            .all(|b| b.kind == BlockerType::ProbeUnverified));
        assert!(!d.network_environment.has_public_ipv6);
        assert!(d.blockers.len() >= 2, "each failed read should be reported");
    }

    #[test]
    fn link_local_only_is_not_global() {
        assert!(!is_global_ipv6("fe80::1"));
        assert!(!is_global_ipv6("fd00::1"));
        assert!(!is_global_ipv6("2001:db8::1"));
        assert!(is_global_ipv6("2408:823c:1234::5"));
        assert!(is_global_ipv6("2408:823c:1234::5%12")); // zone id stripped
    }

    #[test]
    fn timestamp_is_well_formed() {
        let ts = now_iso8601();
        assert_eq!(ts.len(), 20, "unexpected timestamp: {ts}");
        assert!(ts.ends_with('Z'));
        assert_eq!(&ts[4..5], "-");
    }
}
