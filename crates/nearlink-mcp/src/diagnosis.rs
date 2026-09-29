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
    /// What the strategy layer is tuned to, what it has learned, and what it has been told.
    ///
    /// Absent when the source has no strategy files to read, which is a legitimate state — a fresh
    /// machine, or a source that is a test double.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strategy: Option<StrategyReport>,
    /// When this was measured. Measurements age; callers must not present stale numbers as live.
    pub sampled_at: String,
}

/// What the strategy layer is tuned to on this machine, and what it has learned.
///
/// This is how an agent **sees the effect of what it wrote**: the layers, the journal and the records
/// are plain files an agent may edit, and this section is the read-back. Nothing here is an action —
/// the action whitelist in `auth.rs` did not move, and this report cannot change anything.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StrategyReport {
    /// Where these files live, so the reader can go and look.
    pub data_dir: String,
    /// The parameters a connection attempt runs with, after the layers are resolved for this
    /// environment.
    pub params: nearlink_strategy::StrategyParams,
    /// The parameter keys this build actually reads. A layer naming anything else is refused rather
    /// than accepted and ignored.
    pub wired: Vec<String>,
    /// Adaptations currently in force, in the order they were applied.
    pub applied: Vec<nearlink_strategy::AppliedRule>,
    /// Adaptations that did not take effect, with the reason. Worth reading first when the tuned
    /// parameters are not the ones the layers appear to ask for.
    pub refusals: Vec<nearlink_strategy::Refusal>,
    /// Layer files that could not be read at all.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub layer_problems: Vec<nearlink_strategy::LayerProblem>,
    /// The ids of the changes the journal says are in force — after rollbacks are folded in, which
    /// is the answer to "what has actually been done to this machine".
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub in_effect: Vec<String>,
    /// The most recent changes, oldest first, as recorded and dated.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub recent_changes: Vec<nearlink_strategy::JournalEntry>,
    /// Durable outcomes, per environment. This is the machine's own evidence about what works here.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub records: Vec<EnvironmentRecords>,
    /// Set when the record file existed but could not be read — "started fresh" and "there was
    /// nothing to start from" are different facts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub records_problem: Option<String>,
    /// What this machine is made of: the composition file, its refusals, and its recent changes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub composition: Option<CompositionState>,
}

/// The composition as the files state it.
///
/// File-based on purpose: the diagnosis may run in a different process from the one that
/// composed itself, and the files are the shared truth between them. What a composition *means*
/// (which names this build can mount) lives in the engine's catalogue, which this report does
/// not link — a name the file asks for that the build cannot mount shows up in `refusals` when
/// the composing process reports, and here as a name with no annotation, which is honest about
/// what a file alone can say.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompositionState {
    /// Whether the file deferred to the built-in composition (`mount` absent) — different from
    /// an empty list, which asks for *nothing*.
    pub builtin: bool,
    /// The plugins asked for, in file order.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mount: Option<Vec<String>>,
    /// Set when a composition file exists but could not be used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    /// The composition changes the journal records, newest last. The previous list in each is
    /// the inverse: what to restore to undo it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub changes: Vec<CompositionChange>,
}

/// One recorded composition change.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompositionChange {
    /// When.
    pub at: String,
    /// Who — `composition-file` for a file edit, or an agent's name.
    pub actor: String,
    /// What is mounted now.
    pub mount: Vec<String>,
    /// What it replaced — the inverse.
    pub previous_mount: Vec<String>,
}

/// What one environment's outcomes look like.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvironmentRecords {
    /// The bucket: which kind of network these outcomes belong to. Carrier and IPv6 usability only —
    /// never an address.
    pub environment: String,
    /// The techniques tried here, most successful first.
    pub techniques: Vec<TechniqueRow>,
}

/// One technique's record in one environment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TechniqueRow {
    /// The technique, `name@version`.
    pub technique: String,
    /// Attempts that opened a path.
    pub successes: u64,
    /// Attempts that did not.
    pub failures: u64,
    /// Consecutive failures — what the retirement rule counts.
    pub consecutive_failures: u32,
    /// Success rate, absent when the technique has never been tried here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub success_rate: Option<f64>,
    /// Mean duration of a successful attempt, in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mean_success_ms: Option<u64>,
    /// When this environment was last seen.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<String>,
}

/// How many journal entries the report carries. Enough to see the recent history without turning a
/// diagnosis into a log dump.
const RECENT_CHANGES: usize = 20;

impl StrategyReport {
    /// Reads the strategy layer from `dir`. Never fails: an unreadable piece is reported inside the
    /// report, because a diagnosis that gives up tells the reader nothing.
    pub fn read(
        dir: &std::path::Path,
        env: &nearlink_strategy::NetworkEnvironment,
        now: &str,
    ) -> Self {
        let strategy = nearlink_strategy::load_strategy(
            nearlink_strategy::StrategyParams::default(),
            &dir.join(nearlink_strategy::LAYERS_DIR_NAME),
            env,
            now,
        );
        let journal =
            nearlink_strategy::Journal::load(dir.join(nearlink_strategy::JOURNAL_FILE_NAME));
        let records =
            nearlink_strategy::RecordStore::load(dir.join(nearlink_strategy::RECORDS_FILE_NAME));

        let (composition_file, composition_problem) =
            nearlink_strategy::load_composition(&dir);
        let changes: Vec<CompositionChange> = journal
            .entries()
            .iter()
            .filter(|entry| entry.kind == nearlink_strategy::JournalKind::Composed)
            .map(|entry| CompositionChange {
                at: entry.at.clone(),
                actor: entry.actor.clone(),
                mount: entry.mount.clone().unwrap_or_default(),
                previous_mount: entry.previous_mount.clone().unwrap_or_default(),
            })
            .collect();
        let composition = CompositionState {
            builtin: composition_file.is_builtin(),
            mount: composition_file.mount.clone(),
            problem: composition_problem.map(|p| p.to_string()),
            changes,
        };

        let entries = journal.entries();
        let recent_changes =
            entries[entries.len().saturating_sub(RECENT_CHANGES)..].to_vec();

        let mut per_environment = Vec::new();
        for environment in records.environments() {
            let techniques = records
                .for_environment(&environment)
                .into_iter()
                .map(|(technique, record)| TechniqueRow {
                    technique,
                    successes: record.successes,
                    failures: record.failures,
                    consecutive_failures: record.consecutive_failures,
                    success_rate: record.success_rate(),
                    mean_success_ms: record.mean_success_ms,
                    last_seen_at: record.last_seen_at,
                })
                .collect();
            per_environment.push(EnvironmentRecords { environment, techniques });
        }

        Self {
            data_dir: dir.display().to_string(),
            params: strategy.params,
            wired: nearlink_strategy::StrategyParams::WIRED.iter().map(|k| (*k).to_string()).collect(),
            applied: strategy.applied,
            refusals: strategy.refusals,
            layer_problems: strategy.problems,
            in_effect: journal.in_effect().into_iter().map(|e| e.id.clone()).collect(),
            recent_changes,
            records: per_environment,
            records_problem: records.load_problem().map(str::to_string),
            composition: Some(composition),
        }
    }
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
    /// What the strategy layer is tuned to and has learned on this machine.
    ///
    /// Defaulted to "nothing to report" so that a test double does not have to own a data directory:
    /// a source with no product files on disk is a legitimate source, not a broken one.
    fn strategy_report(&self) -> Option<StrategyReport> {
        None
    }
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

    fn strategy_report(&self) -> Option<StrategyReport> {
        // The same environment the connection path resolves against, so that a rule shown as in
        // force here is a rule that is actually being applied. Local addresses are left empty
        // because they do not participate in adaptation matching — only the carrier and IPv6
        // usability do — and inventing them would make the report describe a machine that is not
        // this one.
        let env = nearlink_strategy::environment(Vec::new(), false, None);
        Some(StrategyReport::read(
            &nearlink_strategy::strategy_dir(),
            &env,
            &now_iso8601(),
        ))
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
        strategy: source.strategy_report(),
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
    fn the_report_shows_what_the_layers_ask_for_and_what_the_records_say() {
        // The read-back an agent needs: it writes a layer, and this is how it sees that the layer
        // took effect — and that it did not, when it did not.
        use nearlink_strategy as st;
        let dir = std::env::temp_dir().join("nearlink-mcp-strategy-report-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(st::LAYERS_DIR_NAME)).unwrap();

        let layer = st::AdaptationLayer {
            version: st::LAYER_FORMAT_VERSION,
            note: Some("test".into()),
            params: st::ParamPatch::default(),
            rules: vec![st::AdaptationRule {
                id: "tighter-cadence".into(),
                when: st::EnvMatch { ipv6_usable: Some(false), isp: None },
                params: st::ParamPatch { punch_interval_ms: Some(60), ..Default::default() },
                why: st::Why::ObservedLatency,
                source: st::Provenance::LocalAgent,
                expires_at: None,
                note: None,
            }],
        };
        std::fs::write(
            dir.join(st::LAYERS_DIR_NAME).join("20-local.json"),
            serde_json::to_string(&layer).unwrap(),
        )
        .unwrap();

        let env = st::environment(Vec::new(), false, None);
        let mut records = st::RecordStore::load(dir.join(st::RECORDS_FILE_NAME));
        records.note(
            &env,
            &st::PluginId::new("udp-punch", "1.0.0"),
            st::Outcome::Success,
            Some(std::time::Duration::from_millis(30)),
            "2026-09-20T00:00:00Z",
        );

        let report = StrategyReport::read(&dir, &env, "2026-09-20T01:00:00Z");
        assert_eq!(report.params.punch_interval_ms, 60, "the rule matched this environment");
        assert_eq!(report.applied.len(), 1);
        assert_eq!(report.applied[0].changed["punch_interval_ms"], ("150".into(), "60".into()));
        assert_eq!(report.records.len(), 1, "one environment has been seen");
        assert_eq!(report.records[0].techniques[0].technique, "udp-punch@1.0.0");
        assert_eq!(report.records[0].techniques[0].mean_success_ms, Some(30));
        assert!(report.records[0].environment.contains("v6=unusable"));
        assert_eq!(report.records_problem, None);

        // And what the reader is told this build can actually tune, so a layer naming anything else
        // is understood as refused rather than silently ignored. `stun_timeout_ms` is wired (the
        // engine's binding carries it); the server-side pair never is — a client machine's file
        // has no business tuning the shared signalling service.
        assert!(report.wired.contains(&"punch_interval_ms".to_string()));
        assert!(report.wired.contains(&"stun_timeout_ms".to_string()));
        assert!(!report.wired.contains(&"registration_ttl_secs".to_string()));
    }

    #[test]
    fn a_rule_written_for_another_network_is_not_shown_as_in_force() {
        // The report must agree with the connection path about which machine this is, or the reader
        // goes looking for a behaviour that was never there.
        use nearlink_strategy as st;
        let dir = std::env::temp_dir().join("nearlink-mcp-strategy-mismatch-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(st::LAYERS_DIR_NAME)).unwrap();
        let layer = st::AdaptationLayer {
            version: st::LAYER_FORMAT_VERSION,
            note: None,
            params: st::ParamPatch::default(),
            rules: vec![st::AdaptationRule {
                id: "for-a-named-carrier".into(),
                when: st::EnvMatch { ipv6_usable: None, isp: Some("China Unicom".into()) },
                params: st::ParamPatch { punch_interval_ms: Some(60), ..Default::default() },
                why: st::Why::ObservedLatency,
                source: st::Provenance::Knowledge,
                expires_at: None,
                note: None,
            }],
        };
        std::fs::write(
            dir.join(st::LAYERS_DIR_NAME).join("10-knowledge.json"),
            serde_json::to_string(&layer).unwrap(),
        )
        .unwrap();

        let env = st::environment(Vec::new(), false, None); // no carrier resolved here
        let report = StrategyReport::read(&dir, &env, "2026-09-20T01:00:00Z");
        assert_eq!(
            report.params.punch_interval_ms,
            nearlink_strategy::StrategyParams::default().punch_interval_ms
        );
        assert!(report.applied.is_empty());
    }

    #[test]
    fn a_machine_with_no_strategy_files_reports_the_defaults_not_an_error() {
        let dir = std::env::temp_dir().join("nearlink-mcp-strategy-empty-test");
        let _ = std::fs::remove_dir_all(&dir);
        let env = nearlink_strategy::environment(Vec::new(), false, None);
        let report = StrategyReport::read(&dir, &env, "2026-09-20T01:00:00Z");
        assert_eq!(report.params, nearlink_strategy::StrategyParams::default());
        assert!(report.applied.is_empty() && report.layer_problems.is_empty());
        assert!(report.records.is_empty());
        assert!(report.records_problem.is_none(), "a fresh machine is not a problem to report");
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
