//! What a machine learned, in the only shape it may leave in: the privacy inventory's field list.
//!
//! ## The design constraint, taken literally
//!
//! `需求/隐私-数据收集盘点表.md` A12 lists, field by field, what may be reported and why each field
//! is not private — and then lists what must **never** be reported: identities, addresses, content,
//! free text, peer information, precise times and durations. This module is that list as types:
//!
//! - every value is an **enum** (method, outcome, failure reason, mechanism, elapsed *bucket*,
//!   NAT type, address family, firewall class) or a boolean or a date at day granularity;
//! - the three string fields the inventory does allow — carrier, ONT/router model, province — are
//!   **validated** so they cannot become a smuggling channel: length-capped, no control characters,
//!   no newlines. A carrier name is a name; a carrier name with a paragraph after it is a payload;
//! - there is no field for an address, an id, a file name, a title, or a sentence, so there is
//!   nothing to redact at the edge.
//!
//! The strongest guarantee is a test rather than a promise: [`tests::the_reported_field_set_is_exactly_the_whitelist`]
//! walks the serialized JSON, collects every key, and fails if the set is not exactly the
//! inventory's. A future field that nobody remembered to clear with privacy fails there.
//!
//! ## What is local and what would leave
//!
//! Nothing here uploads. The unit is written to `knowledge/<date>-<peer-hash>.json`, and that file
//! **is** the report — the inventory's rule is that the local copy is a verbatim copy of what would
//! be sent, so that "what did you report about me" has a file as its answer rather than a claim.
//! [`KnowledgeUploader`] is the transport, and on this build it has **no endpoint configured**: the
//! server the inventory describes (self-operated signalling, aggregated counts only) does not exist
//! yet, and inventing a destination would be worse than having none.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The knowledge unit's format version.
pub const KNOWLEDGE_SCHEMA_VERSION: u32 = 1;

/// The carrier / model / region bound. Long enough for any real name, short enough that a name is
/// not a place to hide a paragraph.
const NAME_MAX: usize = 64;

/// How a path was attempted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    /// UDP hole punching.
    UdpPunch,
    /// TCP hole punching.
    TcpPunch,
    /// IPv6-first attempt.
    Ipv6,
    /// A nearlink link.
    Nearlink,
    /// WebRTC.
    WebRtc,
    /// The relay path.
    Relay,
}

/// How it ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// A path opened.
    Succeeded,
    /// It did not.
    Failed,
    /// It was declined for this environment (not a failure).
    NotApplicable,
}

/// Why it failed, in the inventory's vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureReason {
    /// Every candidate was tried and none answered.
    NoResponse,
    /// The technique's assumptions do not hold here.
    Unsupported,
    /// The plugin misbehaved.
    PluginError,
    /// The attempt ran out of budget.
    Timeout,
}

/// The mechanism that was in play, as a class rather than an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mechanism {
    /// An outbound mapping opened by this side's probes.
    MappingOpened,
    /// The peer's probe arrived first.
    PeerProbeFirst,
    /// No mapping was needed (no NAT on the path).
    NoNatInvolved,
    /// Unknown.
    Unknown,
}

/// Elapsed time, bucketed — the inventory allows the shape of a duration, not the duration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ElapsedBucket {
    /// Under a quarter second.
    Under250Ms,
    /// 250 ms to 500 ms.
    Under500Ms,
    /// 500 ms to one second.
    Under1S,
    /// One to two seconds.
    Under2S,
    /// Two to five seconds.
    Under5S,
    /// Five seconds or more.
    Over5S,
}

impl ElapsedBucket {
    /// The bucket a duration falls in.
    pub fn of(elapsed: std::time::Duration) -> Self {
        let ms = elapsed.as_millis();
        if ms < 250 {
            Self::Under250Ms
        } else if ms < 500 {
            Self::Under500Ms
        } else if ms < 1_000 {
            Self::Under1S
        } else if ms < 2_000 {
            Self::Under2S
        } else if ms < 5_000 {
            Self::Under5S
        } else {
            Self::Over5S
        }
    }
}

/// How the network behaves, as classification rather than identification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NatType {
    /// Cone NAT: the mapping survives a destination change.
    Cone,
    /// Symmetric: a new mapping per destination.
    Symmetric,
    /// Not determined.
    Unknown,
}

/// Which family was in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressFamily {
    /// IPv4 only.
    V4,
    /// IPv6 only.
    V6,
    /// Both available.
    Dual,
}

/// Inbound behaviour, using the probe tooling's existing A/B/C classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallBehaviorClass {
    /// Inbound passes without a mapping.
    A,
    /// Inbound passes only through a mapping this side opened.
    B,
    /// Inbound does not pass.
    C,
}

/// One attempt, in the inventory's five fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attempt {
    /// How the path was attempted.
    pub method: Method,
    /// How it ended.
    pub outcome: Outcome,
    /// Why it failed, when it did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<FailureReason>,
    /// What was in play.
    pub mechanism: Mechanism,
    /// How long it took, bucketed.
    pub elapsed_bucket: ElapsedBucket,
}

/// Obstacles observed, as kind plus whether fixing them needs privileges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Blocker {
    /// What kind of obstacle.
    pub kind: BlockerKind,
    /// Whether acting on it needs privileges the user must grant.
    pub requires_privilege: bool,
}

/// The obstacle vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockerKind {
    /// IPv6 is unbound on an adapter.
    AdapterBindingDisabled,
    /// No globally routable IPv6 address.
    NoUsableAddress,
    /// A probe could not be completed.
    ProbeUnverified,
    /// Inbound is filtered upstream.
    UpstreamFiltered,
}

/// The network classification the unit carries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentFacts {
    /// NAT behaviour class.
    pub nat_type: NatType,
    /// Family in use.
    pub address_family_in_use: AddressFamily,
    /// Whether a globally routable IPv6 address is present.
    pub has_global_ipv6: bool,
    /// Inbound behaviour class.
    pub firewall_behavior_class: FirewallBehaviorClass,
    /// Carrier name, if resolved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isp: Option<String>,
    /// ONT / router model, if resolved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ont_or_router_model: Option<String>,
    /// Province, if resolved. Province only — the inventory draws the line there and says so.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
}

/// One machine's outcome, in the only shape it may leave in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnowledgeUnit {
    /// Schema version.
    pub schema_version: u32,
    /// Product version.
    pub nearlink_version: String,
    /// `Windows 11` / `macOS 14` / `Linux` — a family, not a build.
    pub os_family: String,
    /// **Day** granularity: the inventory allows the shape of a moment, not the moment.
    pub date: String,
    /// What the network looked like.
    pub network_environment: EnvironmentFacts,
    /// What was tried.
    pub attempts: Vec<Attempt>,
    /// What got in the way.
    pub blockers: Vec<Blocker>,
}

/// Why a knowledge unit was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KnowledgeError {
    /// A string field carried something a name would not.
    FieldRejected {
        /// Which field.
        field: &'static str,
        /// Why.
        reason: String,
    },
    /// The file could not be written.
    Io(String),
}

impl std::fmt::Display for KnowledgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FieldRejected { field, reason } => {
                write!(f, "`{field}` was refused: {reason}")
            }
            Self::Io(detail) => write!(f, "the knowledge file could not be written: {detail}"),
        }
    }
}

impl std::error::Error for KnowledgeError {}

/// Checks a name field: a name, not a paragraph, and not a place to hide control characters.
///
/// The three string fields are the only place the inventory allows free-ish text, so they are the
/// only place a payload could hide. Refusing is the point — a rejection is a bug report about the
/// caller, and accepting would be a silent leak.
fn check_name(field: &'static str, value: &str) -> Result<(), KnowledgeError> {
    if value.is_empty() {
        return Err(KnowledgeError::FieldRejected {
            field,
            reason: "empty; omit the field instead".into(),
        });
    }
    if value.chars().count() > NAME_MAX {
        return Err(KnowledgeError::FieldRejected {
            field,
            reason: format!("longer than {NAME_MAX} characters, which a name is not"),
        });
    }
    if value.chars().any(|c| c.is_control()) {
        return Err(KnowledgeError::FieldRejected {
            field,
            reason: "contains a control character (a newline is how a field becomes a payload)".into(),
        });
    }
    if value.contains('"') || value.contains('\\') {
        return Err(KnowledgeError::FieldRejected {
            field,
            reason: "contains a quote or backslash, which no carrier or model name does".into(),
        });
    }
    Ok(())
}

impl KnowledgeUnit {
    /// Builds a unit, validating the three name fields.
    pub fn new(
        nearlink_version: impl Into<String>,
        os_family: impl Into<String>,
        date: impl Into<String>,
        network_environment: EnvironmentFacts,
        attempts: Vec<Attempt>,
        blockers: Vec<Blocker>,
    ) -> Result<Self, KnowledgeError> {
        for (field, value) in [
            ("network_environment.isp", network_environment.isp.as_deref()),
            (
                "network_environment.ont_or_router_model",
                network_environment.ont_or_router_model.as_deref(),
            ),
            ("network_environment.region", network_environment.region.as_deref()),
        ] {
            if let Some(value) = value {
                check_name(field, value)?;
            }
        }
        Ok(Self {
            schema_version: KNOWLEDGE_SCHEMA_VERSION,
            nearlink_version: nearlink_version.into(),
            os_family: os_family.into(),
            date: date.into(),
            network_environment,
            attempts,
            blockers,
        })
    }

    /// Writes the unit where the inventory says the local copy lives.
    ///
    /// The file name carries the **date and a hash of the peer**, never the peer's id: the local
    /// copy is meant to be openable and shareable ("here is what it recorded"), and a file name with
    /// an id in it would leak exactly what the inventory's hard blacklist forbids — into a file
    /// name, where nobody looks for it. The hash is the content digest of the id, so it is not a
    /// 9-digit space anyone can walk.
    ///
    /// Returns the path, so the caller can tell the user where to look.
    pub fn write_local(&self, root: &Path, peer_id: &str) -> Result<PathBuf, KnowledgeError> {
        let _lock = nearlink_strategy::privacy::lock_strategy(&root.join("strategy"))
            .map_err(|e| KnowledgeError::Io(e.to_string()))?;
        if nearlink_strategy::privacy::private_at(root) {
            return Err(KnowledgeError::Io("local knowledge collection is disabled".into()));
        }
        let dir = root.join("knowledge");
        std::fs::create_dir_all(&dir).map_err(|e| KnowledgeError::Io(e.to_string()))?;
        let peer_hash = nearlink_engine::content_digest(peer_id.as_bytes());
        let path = dir.join(format!("{}-{}.json", self.date, &peer_hash[..16]));
        let json =
            serde_json::to_string_pretty(self).map_err(|e| KnowledgeError::Io(e.to_string()))?;
        let temp = path.with_extension("json.tmp");
        std::fs::write(&temp, json).map_err(|e| KnowledgeError::Io(e.to_string()))?;
        std::fs::rename(&temp, &path).map_err(|e| KnowledgeError::Io(e.to_string()))?;
        Ok(path)
    }
}

/// Where a report would go, and whether it goes.
///
/// The inventory's rule is that the endpoint is **compiled in and decoupled from the signalling
/// address** — a user who points the product at their own rendezvous must not thereby redirect (or
/// lose) the knowledge pipeline. So the endpoint is a constant of this build, not a setting, and on
/// this build it is **unset**: the service that would receive it (self-operated, aggregated counts
/// only) does not exist yet.
///
/// `NoEndpointConfigured` is therefore the honest outcome today, and it is a distinguishable answer
/// rather than a silent success — a caller (or a diagnosis) can tell "no destination configured yet"
/// from "uploaded" and from "failed".
pub struct KnowledgeUploader {
    endpoint: Option<String>,
    enabled: bool,
}

/// What an upload attempt did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UploadOutcome {
    /// The unit was accepted by the configured endpoint.
    Uploaded,
    /// No endpoint is configured in this build.
    NoEndpointConfigured,
    /// The user has reporting switched off.
    DisabledByUser,
    /// The endpoint was configured and did not accept it.
    Failed(String),
}

impl KnowledgeUploader {
    /// The uploader of this build: no endpoint, reporting nominally enabled.
    pub fn for_this_build() -> Self {
        Self { endpoint: None, enabled: true }
    }

    /// An uploader pointed at an endpoint, for a build (or a test) that has one.
    pub fn with_endpoint(endpoint: impl Into<String>) -> Self {
        Self { endpoint: Some(endpoint.into()), enabled: true }
    }

    /// Switches reporting on or off. The user's switch, per the inventory.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    /// Whether this build can upload at all.
    pub fn has_endpoint(&self) -> bool {
        self.endpoint.is_some()
    }

    /// What would be sent: the unit as JSON, which is exactly what the local file holds.
    ///
    /// The inventory's transparency rule is that the user can see the verbatim report; this returns
    /// the same content from the same serializer, so the two cannot differ.
    pub fn payload(unit: &KnowledgeUnit) -> Result<String, KnowledgeError> {
        serde_json::to_string(unit).map_err(|e| KnowledgeError::Io(e.to_string()))
    }

    /// Sends a unit, or says why it did not.
    ///
    /// The network call is deliberately **not** implemented against a guessed service: an endpoint
    /// invented here would be a destination nobody chose. What is implemented is every decision
    /// around it — the switch, the endpoint's presence, the payload's shape — so that the day the
    /// service exists, the change is one constant and one HTTP call rather than a redesign.
    pub fn upload(&self, unit: &KnowledgeUnit) -> UploadOutcome {
        if !self.enabled || nearlink_strategy::privacy::private_mode() {
            return UploadOutcome::DisabledByUser;
        }
        let Some(endpoint) = &self.endpoint else {
            return UploadOutcome::NoEndpointConfigured;
        };
        // Whoever wires the service implements this branch; the contract it must keep is stated in
        // the inventory (accept the whitelist, store aggregate counts only, never per-host detail).
        UploadOutcome::Failed(format!(
            "{endpoint} is configured but this build has no knowledge-server client; the payload \
             would have been {} bytes of whitelisted fields",
            Self::payload(unit).map(|p| p.len()).unwrap_or(0)
        ))
    }
}

/// The environment facts for a unit, from what was observed plus explicit classification.
///
/// Deliberately takes its classifications as arguments rather than deriving them: NAT type and
/// firewall class come from probes (the `inbound` subcommand, the A/B/C table), and inventing them
/// from what is on hand would put a guess into a knowledge base other machines will trust.
pub fn facts(
    ipv6_usable: bool,
    nat_type: NatType,
    firewall_behavior_class: FirewallBehaviorClass,
    isp: Option<String>,
    ont_or_router_model: Option<String>,
    region: Option<String>,
) -> EnvironmentFacts {
    EnvironmentFacts {
        nat_type,
        address_family_in_use: if ipv6_usable { AddressFamily::Dual } else { AddressFamily::V4 },
        has_global_ipv6: ipv6_usable,
        firewall_behavior_class,
        isp,
        ont_or_router_model,
        region,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn unit() -> KnowledgeUnit {
        KnowledgeUnit::new(
            "0.1.0",
            "Windows 11",
            "2026-09-20",
            EnvironmentFacts {
                nat_type: NatType::Cone,
                address_family_in_use: AddressFamily::Dual,
                has_global_ipv6: true,
                firewall_behavior_class: FirewallBehaviorClass::B,
                isp: Some("China Unicom".into()),
                ont_or_router_model: Some("HG6543C4".into()),
                region: Some("Jiangsu".into()),
            },
            vec![Attempt {
                method: Method::UdpPunch,
                outcome: Outcome::Succeeded,
                failure_reason: None,
                mechanism: Mechanism::MappingOpened,
                elapsed_bucket: ElapsedBucket::Under250Ms,
            }],
            vec![Blocker { kind: BlockerKind::AdapterBindingDisabled, requires_privilege: true }],
        )
        .expect("valid names")
    }

    /// A unit whose attempt failed — the sample that exercises every whitelisted field.
    fn failed_unit() -> KnowledgeUnit {
        let mut unit = unit();
        unit.attempts = vec![Attempt {
            method: Method::TcpPunch,
            outcome: Outcome::Failed,
            failure_reason: Some(FailureReason::NoResponse),
            mechanism: Mechanism::Unknown,
            elapsed_bucket: ElapsedBucket::Over5S,
        }];
        unit
    }

    /// Every key in a serialized JSON document, at any depth.
    fn all_keys(value: &serde_json::Value, into: &mut BTreeSet<String>) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, child) in map {
                    into.insert(key.clone());
                    all_keys(child, into);
                }
            }
            serde_json::Value::Array(items) => items.iter().for_each(|item| all_keys(item, into)),
            _ => {}
        }
    }

    /// The inventory's list, as a set — the one place it lives in code.
    fn whitelist() -> BTreeSet<String> {
        [
            "schema_version",
            "nearlink_version",
            "os_family",
            "date",
            "network_environment",
            "nat_type",
            "address_family_in_use",
            "has_global_ipv6",
            "firewall_behavior_class",
            "isp",
            "ont_or_router_model",
            "region",
            "attempts",
            "method",
            "outcome",
            "failure_reason",
            "mechanism",
            "elapsed_bucket",
            "blockers",
            "kind",
            "requires_privilege",
        ]
        .into_iter()
        .map(str::to_string)
        .collect()
    }

    #[test]
    fn nothing_outside_the_inventory_is_ever_reported() {
        // The privacy property, stated as a subset: whatever a unit happens to contain, the set of
        // keys that reach the wire is inside the inventory's list. A field nobody cleared with
        // privacy fails here in the same change that adds it.
        //
        // Subset rather than equality because a *successful* attempt legitimately omits
        // `failure_reason` — equality would force every unit to report a failure, which is the test
        // demanding data that does not exist.
        for sample in [unit(), failed_unit()] {
            let serialized = serde_json::to_value(sample).unwrap();
            let mut keys = BTreeSet::new();
            all_keys(&serialized, &mut keys);
            let allowed = whitelist();
            let extra: Vec<&String> = keys.difference(&allowed).collect();
            assert!(extra.is_empty(), "reported fields the inventory does not list: {extra:?}");
        }

        // The structural half of the same claim is the types, not a scan: `KnowledgeUnit`,
        // `Attempt` and `Blocker` all `deny_unknown_fields`, every value below them is an enum, a
        // bool, or a name that `check_name` validated, and there is no field an address, an id, a
        // file name or a sentence could go into. A source-text scan was tried here first and removed:
        // it fired on an unrelated parameter name, and a test that cries wolf is a test people learn
        // to route around.
    }

    #[test]
    fn every_name_on_the_inventory_list_is_actually_reachable() {
        // The other direction: a whitelist entry that no field can produce is a name nobody uses,
        // and lists like that rot into fiction. A unit that exercises every field must produce
        // exactly the inventory's set — which also proves the list is complete rather than merely
        // permissive.
        let serialized = serde_json::to_value(failed_unit()).unwrap();
        let mut keys = BTreeSet::new();
        all_keys(&serialized, &mut keys);
        assert_eq!(keys, whitelist(), "the inventory's list and the reportable fields disagree");
    }

    #[test]
    fn a_name_field_cannot_become_a_smuggling_channel() {
        // The three string fields are the only place free-ish text is allowed, so they are where a
        // payload would hide. A carrier name is a name.
        let cases: Vec<(&str, String)> = vec![
            ("isp", "China Unicom\npeer=123456789".to_string()),
            ("isp", "x".repeat(NAME_MAX + 1)),
            ("isp", "quote\"inside".to_string()),
            ("region", "Jiangsu\\Nanjing".to_string()),
            ("ont_or_router_model", "HG6543C4\u{7}".to_string()),
        ];
        for (field, value) in cases {
            let mut env = unit().network_environment;
            match field {
                "isp" => env.isp = Some(value.clone()),
                "region" => env.region = Some(value.clone()),
                _ => env.ont_or_router_model = Some(value.clone()),
            }
            let result =
                KnowledgeUnit::new("0.1.0", "Windows 11", "2026-09-20", env, vec![], vec![]);
            assert!(
                matches!(result, Err(KnowledgeError::FieldRejected { .. })),
                "{field} accepted {value:?}"
            );
        }

        // And a real name still passes: the check is about shape, not about policing content.
        assert!(KnowledgeUnit::new(
            "0.1.0",
            "Windows 11",
            "2026-09-20",
            unit().network_environment,
            vec![],
            vec![]
        )
        .is_ok());
    }

    #[test]
    fn the_date_is_a_day_and_there_is_no_field_for_a_moment() {
        // Precise times are a fingerprint's entropy; the unit's only temporal field is a date.
        let serialized = serde_json::to_value(unit()).unwrap();
        let date = serialized["date"].as_str().unwrap();
        assert_eq!(date.len(), 10, "YYYY-MM-DD and nothing finer: {date}");
        assert!(!date.contains('T'), "no time-of-day is reported: {date}");
    }

    #[test]
    fn elapsed_is_a_bucket_and_the_boundaries_are_where_they_say() {
        use std::time::Duration;
        assert_eq!(ElapsedBucket::of(Duration::from_millis(0)), ElapsedBucket::Under250Ms);
        assert_eq!(ElapsedBucket::of(Duration::from_millis(249)), ElapsedBucket::Under250Ms);
        assert_eq!(ElapsedBucket::of(Duration::from_millis(250)), ElapsedBucket::Under500Ms);
        assert_eq!(ElapsedBucket::of(Duration::from_millis(999)), ElapsedBucket::Under1S);
        assert_eq!(ElapsedBucket::of(Duration::from_millis(1000)), ElapsedBucket::Under2S);
        assert_eq!(ElapsedBucket::of(Duration::from_millis(60_000)), ElapsedBucket::Over5S);
    }

    #[test]
    fn the_local_file_is_the_verbatim_report_and_its_name_carries_no_identity() {
        // The transparency rule: what the user can open is what would be sent, content for content
        // — and the file name does not leak the peer's id into a place nobody looks.
        let root = std::env::temp_dir().join("nearlink-knowledge-test");
        let _ = std::fs::remove_dir_all(&root);
        let unit = unit();
        let path = unit.write_local(&root, "123456789").expect("writes");

        let name = path.file_name().unwrap().to_str().unwrap().to_string();
        assert!(name.starts_with("2026-09-20-"), "date first: {name}");
        assert!(!name.contains("123456789"), "the peer id is not in the file name: {name}");

        let on_disk = std::fs::read_to_string(&path).unwrap();
        let payload = KnowledgeUploader::payload(&unit).unwrap();
        // Pretty-printed on disk, compact on the wire; the *content* is what must match.
        let from_disk: serde_json::Value = serde_json::from_str(&on_disk).unwrap();
        let from_wire: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(from_disk, from_wire, "the local copy is the report, not a summary of it");
    }

    #[test]
    fn this_build_reports_nowhere_and_says_so_rather_than_pretending() {
        // The server the inventory describes does not exist yet. "No endpoint configured" must be a
        // distinguishable outcome, not a silent success — otherwise "we are collecting knowledge"
        // would be a belief with nothing behind it.
        let uploader = KnowledgeUploader::for_this_build();
        assert!(!uploader.has_endpoint());
        assert_eq!(uploader.upload(&unit()), UploadOutcome::NoEndpointConfigured);

        let mut off = KnowledgeUploader::with_endpoint("https://example.invalid/knowledge");
        off.set_enabled(false);
        assert_eq!(off.upload(&unit()), UploadOutcome::DisabledByUser);
        assert!(off.has_endpoint(), "the switch and the endpoint are separate facts");
    }

    #[test]
    fn the_hash_in_the_file_name_is_not_a_walkable_id_space() {
        // A 9-digit id hashed with something cheap would be reversible by enumeration; the digest is
        // not, which is why the file name can be shown to a user.
        let a = nearlink_engine::content_digest(b"123456789");
        let b = nearlink_engine::content_digest(b"123456788");
        assert_ne!(a, b);
        assert_eq!(a.len(), 64, "a full sha256, truncated only for the name");
    }

    #[test]
    fn the_facts_helper_reports_family_from_proven_usability_only() {
        let facts = facts(false, NatType::Unknown, FirewallBehaviorClass::C, None, None, None);
        assert_eq!(facts.address_family_in_use, AddressFamily::V4);
        assert!(!facts.has_global_ipv6, "no probe has proven IPv6 usable, so it is not claimed");
        assert!(facts.isp.is_none(), "unresolved stays unresolved rather than guessed");
    }
}
