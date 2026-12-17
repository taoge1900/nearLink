//! # NearLink SDK
//!
//! The **open shell** around the NearLink connection engine: a thin, stable API that lets an
//! application ask for a direct link between two peers without knowing anything about how that
//! link is established.
//!
//! ## What lives here, and what does not
//!
//! This crate is deliberately hollow — but no longer empty. Per the project's open-core split
//! (`NearLink战略蓝图.md` §6), the punching core ships as a **closed-source binary**
//! (`nearLink-core`). This crate defines the shape of the API and the semantics a caller can rely
//! on; the engine is plugged in behind it (`nearlink-engine` today; a binary later).
//!
//! The rule that keeps that extraction cheap: **nothing from the engine appears in this crate's
//! public API.** No engine type is re-exported, no engine error is surfaced verbatim. A caller
//! compiles against this file and nothing else.
//!
//! ## The three calls
//!
//! ```no_run
//! use nearlink_sdk::{ConnectOptions, Connection, LinkState};
//! use std::net::SocketAddr;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // Where the peer might be. In the finished product this comes from the signalling service;
//! // the engine is handed addresses and asks no questions about their origin.
//! let candidates: Vec<SocketAddr> = vec!["203.0.113.7:21118".parse()?];
//!
//! // 1. Ask for a link. Returns as soon as the attempt starts, not when it succeeds:
//! //    a caller that blocks here would freeze its UI on every slow network.
//! let conn = Connection::connect("123456789", &candidates, ConnectOptions::default())?;
//!
//! // 2. Observe state transitions (punching / direct / disconnected).
//! conn.on_state_change(|state: LinkState| println!("link is now {state:?}"));
//!
//! // 3. Read live metrics. Cheap, non-blocking, safe to poll from a UI timer.
//! let _ = conn.metrics();
//! # Ok(())
//! # }
//! ```
//!
//! ## Semantics a caller may depend on
//!
//! - **`connect` is asynchronous and never blocks on the network.** It returns a [`Connection`]
//!   whose state starts at [`LinkState::Punching`]. Progress arrives through
//!   [`Connection::on_state_change`], and a failed attempt ends at [`LinkState::Disconnected`]
//!   rather than panicking or hanging.
//! - **A relayed link is a degraded outcome, not a failure.** Callers should surface
//!   [`LinkState::Relay`] to the user as a quality note, never as an error dialog. (The engine in
//!   this build does not implement relaying, so this state is currently unreachable — the API
//!   keeps it so that adding it later is not a breaking change.)
//! - **Candidate addresses are the caller's responsibility to validate before trusting.** The
//!   engine punches toward what it is given; it cannot know whether an address belongs to the peer
//!   the user asked for. That check belongs to the signalling layer and to device identity.
//! - **State changes are edge-triggered.** The observer fires on transitions, not on a timer; a
//!   caller that needs a heartbeat should poll [`Connection::metrics`] instead.
//! - **No data is sent anywhere but the peer.** Diagnostics exist (see `nearlink-mcp`), but they
//!   describe *network conditions*, never user content — see `PRIVACY.md`.

#![deny(missing_docs)]

use std::fmt;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The strategy layer: what this machine has been tuned to, and the record of what worked.
///
/// Re-exported as a module rather than as individual names because the integration that embeds this
/// SDK owns the files this layer reads and writes — attaching the record store, reading the journal
/// to show a user what was changed, writing an adaptation — and it needs the vocabulary to do any
/// of that. Unlike the engine, which is deliberately invisible here (see the note at the top of this
/// file), the strategy layer is *meant* to be part of this API: it is the open side of the split.
pub use nearlink_strategy as strategy;

/// The introduction service as a mountable capability: no service, LAN-only operation.
pub mod signalling_service;

/// Bundles: an adaptation and a composition, carried as one self-verifying file.
pub mod bundle;

/// Code plugins: the trust gate, with the signature scheme deliberately unset (fail closed).
pub mod plugin_loader;

/// What a machine learned, in the only shape the privacy inventory allows it to leave in.
pub mod knowledge;
pub use signalling_service::{Signalling, SignallingPlugin, SIGNALLING};

/// A peer identity: the 9-digit decimal ID the signalling service assigns.
///
/// Kept as a newtype rather than a bare `String` so that "which string is a peer ID" is not a
/// question each caller answers for itself.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PeerId(String);

impl PeerId {
    /// Wraps an already-validated peer ID.
    ///
    /// Format validation belongs to the signalling layer, not here: this crate must not be the
    /// reason a legitimate ID from a future server revision is rejected.
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// The ID as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The program's composition: one context, and the plugins a composition file asked for.
///
/// Built once, because a context is a program's identity rather than a value: services registered
/// into it are what other parts of the process depend on, and building a second one would give two
/// answers to "what is this build made of".
pub struct Runtime {
    context: nearlink_context::Context,
    /// Kept alive on purpose: unmounting happens by disposing one of these, and a dropped handle
    /// would leave the composition intact while looking like it had been cleaned up.
    mounted: Vec<nearlink_context::Mounted>,
    composition: CompositionReport,
    /// When the composition file last changed, as seen at compose time. The cheap heartbeat of
    /// the hot reload: one `stat` per `runtime()` call against this.
    composition_mtime: Option<std::time::SystemTime>,
}

/// What the composition asked for, and what happened to it.
///
/// Reported rather than logged and forgotten: a composition is a file somebody wrote expecting it to
/// matter, and "your file was ignored, here is why" has to reach whoever can fix it.
#[derive(Debug, Clone)]
pub struct CompositionReport {
    /// Whether this machine runs the built-in composition, because no file said otherwise.
    pub builtin: bool,
    /// The plugin names that were mounted.
    pub mounted: Vec<String>,
    /// The names that were not, and why.
    pub refusals: Vec<(
        String,
        String,
    )>,
    /// Set when a composition file exists but could not be used.
    pub problem: Option<String>,
}

impl CompositionReport {
    /// Whether anything about the composition needs explaining.
    pub fn has_diagnostics(&self) -> bool {
        !self.refusals.is_empty() || self.problem.is_some()
    }
}

impl Runtime {
    /// The context everything contributes to.
    pub fn context(&self) -> &nearlink_context::Context {
        &self.context
    }

    /// Re-reads the composition file and turns the difference into mounts and unmounts.
    ///
    /// Unchanged names keep their plugins — state, records and failures survive a rewrite of the
    /// file, which a rebuild-everything approach would throw away on every edit. The change is
    /// journaled with the previous mount list, so "what was this machine made of before someone
    /// edited it" has an answer that is data.
    fn recompose(&self) -> Arc<Runtime> {
        let dir = nearlink_strategy::strategy_dir();
        let (composition, problem) = nearlink_strategy::load_composition(&dir);

        let previous: Vec<String> = self.mounted.iter().map(|m| m.name()).collect();
        let wanted: Vec<String> = match &composition.mount {
            None => nearlink_engine::catalogue_names()
                .into_iter()
                .map(str::to_string)
                .collect(),
            Some(names) => names.clone(),
        };

        // Unmount what left, keep what stayed, mount what joined — in that order, so a plugin
        // that depended on a removed one deactivates through the kernel rather than through an
        // ordering accident.
        let mut mounted: Vec<nearlink_context::Mounted> = Vec::new();
        for handle in &self.mounted {
            if wanted.iter().any(|name| name == &handle.name()) {
                mounted.push(handle.share());
            } else {
                eprintln!("nearlink: composition removed `{}`; unmounting", handle.name());
                handle.dispose();
            }
        }
        for name in &wanted {
            if !mounted.iter().any(|handle| &handle.name() == name) {
                let (plugins, _) = nearlink_engine::build_plugins(&[name.clone()]);
                if let Some(plugin) = plugins.into_iter().next() {
                    eprintln!("nearlink: composition added `{name}`; mounting");
                    mounted.push(self.context.mount(plugin));
                }
            }
        }

        // The record: the previous list is the inverse of this change.
        let current: Vec<String> = mounted.iter().map(|m| m.name()).collect();
        if current != previous {
            let mut journal = nearlink_strategy::Journal::load_default();
            if let Err(e) = journal.note_composition(
                previous.clone(),
                current.clone(),
                "composition-file",
                &nearlink_strategy::now_iso8601(),
            ) {
                eprintln!("nearlink: the composition change could not be journaled: {e}");
            }
        }

        let report = CompositionReport {
            builtin: composition.is_builtin() || problem.is_some(),
            mounted: current,
            refusals: Vec::new(),
            problem: problem.map(|p| p.to_string()),
        };
        Arc::new(Runtime {
            context: self.context.clone(),
            mounted,
            composition: report,
            composition_mtime: composition_file_mtime(),
        })
    }

    /// The technique registry, if the composition mounted one.
    ///
    /// `None` is a real answer: a composition that mounts no registry has nothing to try with, and
    /// the connection paths say so rather than substituting a registry the composition did not ask
    /// for. That is the difference between a composition that means something and a suggestion.
    pub fn registry(&self) -> Option<Arc<nearlink_engine::PluginRegistry>> {
        self.context.get(nearlink_engine::TECHNIQUES)
    }

    /// What this machine is made of.
    pub fn composition(&self) -> &CompositionReport {
        &self.composition
    }

    /// Everything the context can be asked about: what is waiting, what failed, what was replaced.
    pub fn diagnostics(&self) -> Vec<nearlink_context::Diagnostic> {
        let mut all = self.context.pending();
        all.extend(self.context.diagnostics());
        all
    }
}

/// The program's runtime, composed on first use from the composition file — and **re-composed
/// when that file changes**, without a restart.
///
/// Replaces what used to be a process-wide registry populated by a hard-coded list. The difference
/// is not cosmetic: the set of capabilities is now a file, each capability is a plugin that can be
/// mounted and unmounted, and a plugin that cannot run here says why instead of being silently
/// absent.
///
/// ## Hot, by checking rather than by watching
///
/// Each call stats the composition file's modification time (a metadata read, no watcher thread,
/// no file-notification dependency) and re-composes when it moved. The cadence of `runtime()`
/// calls is the cadence of connection attempts, which is exactly when a new composition should
/// take effect: an adaptation is written to be tried on the *next* attempt, not mid-attempt. A
/// watcher would add a thread, a dependency, and a class of races to buy nothing this cadence
/// does not already give.
///
/// The re-composition is a **diff, not a rebuild**: names that left the file are unmounted (their
/// contributions unwinding — an in-flight attempt keeps its `Arc` clones and finishes; the next
/// attempt sees the new set), names that joined are mounted, and everything unchanged keeps its
/// state and its record. Each change is journaled with the previous mount list as the inverse.
pub fn runtime() -> Arc<Runtime> {
    static RUNTIME: std::sync::Mutex<Option<Arc<Runtime>>> = std::sync::Mutex::new(None);
    let mut guard = RUNTIME.lock().unwrap();
    match guard.as_ref() {
        Some(existing) => {
            let changed = existing.composition_mtime.map_or(false, |seen| {
                composition_file_mtime().is_some_and(|now| now != seen)
            });
            if changed {
                let reloaded = existing.recompose();
                *guard = Some(Arc::clone(&reloaded));
                reloaded
            } else {
                Arc::clone(existing)
            }
        }
        None => {
            let fresh = Arc::new(compose());
            *guard = Some(Arc::clone(&fresh));
            fresh
        }
    }
}

/// The composition file's modification time, if the file is there to have one.
fn composition_file_mtime() -> Option<std::time::SystemTime> {
    std::fs::metadata(nearlink_strategy::composition_path())
        .ok()
        .and_then(|m| m.modified().ok())
}

/// Composes the program: read the composition file, build the plugins, mount them.
fn compose() -> Runtime {
    let context = nearlink_context::Context::new();
    let dir = nearlink_strategy::strategy_dir();
    let (composition, problem) = nearlink_strategy::load_composition(&dir);

    let (plugins, refusals, names) = match &composition.mount {
        // No file, or a file that could not be used: the built-in composition. The second case is
        // also a fault, and is reported below — "we are running the defaults" and "your file was not
        // used" are both true and both worth saying.
        None => (
            nearlink_engine::default_plugins(),
            Vec::new(),
            nearlink_engine::catalogue_names()
                .into_iter()
                .map(str::to_string)
                .collect(),
        ),
        Some(requested) => {
            let (plugins, refusals) = nearlink_engine::build_plugins(requested);
            let names: Vec<String> = plugins
                .iter()
                .map(|plugin| nearlink_context::Plugin::name(plugin.as_ref()).to_string())
                .collect();
            (plugins, refusals, names)
        }
    };

    let mut mounted = Vec::new();
    // The SDK's own service providers join the catalogue's plugins: the introduction service lives
    // here because it needs `nearlink-signaling`, which the engine deliberately does not depend on.
    mounted.push(context.mount(Box::new(SignallingPlugin)));
    for plugin in plugins {
        mounted.push(context.mount(plugin));
    }

    let refusals: Vec<(String, String)> =
        refusals.into_iter().map(|refusal| (refusal_name(&refusal), refusal.to_string())).collect();

    let report = CompositionReport {
        builtin: composition.is_builtin() || problem.is_some(),
        mounted: names,
        refusals,
        problem: problem.map(|problem| problem.to_string()),
    };

    if report.has_diagnostics() {
        eprintln!(
            "nearlink: composition — {} mounted, {} refused{}",
            report.mounted.len(),
            report.refusals.len(),
            match &report.problem {
                Some(problem) => format!("; the composition file was not used: {problem}"),
                None => String::new(),
            }
        );
        for (name, reason) in &report.refusals {
            eprintln!("nearlink: composition refused `{name}`: {reason}");
        }
    }
    if report.mounted.is_empty() {
        // Said loudly at startup rather than discovered as "the connection never opens": a build
        // with nothing mounted is a legitimate composition and a certain outage.
        eprintln!("nearlink: composition mounts nothing — no technique can be tried");
    }

    Runtime {
        context,
        mounted,
        composition: report,
        composition_mtime: composition_file_mtime(),
    }
}

fn refusal_name(refusal: &nearlink_engine::CompositionRefusal) -> String {
    match refusal {
        nearlink_engine::CompositionRefusal::Unknown { name, .. } => name.clone(),
        nearlink_engine::CompositionRefusal::Reserved { name, .. } => name.clone(),
    }
}

/// The technique registry of the running composition, if it has one.
pub fn plugin_registry() -> Option<Arc<nearlink_engine::PluginRegistry>> {
    runtime().registry()
}

/// Internal alias used by the connection paths.
fn default_registry() -> Option<Arc<nearlink_engine::PluginRegistry>> {
    plugin_registry()
}

// `attach_strategy_records` used to live here: the integration called it to hand the SDK a store to
// write outcomes into. It is gone because the store is a *service* now — the `records` plugin
// provides it and attaches it to the technique registry — and two ways to install it would be two
// answers to "is this machine recording outcomes". A composition that omits `records` keeps only the
// in-process score, and says so by not providing the service.

/// What this machine looks like to the strategies.
///
/// One function because both the connection path and the advertisement path need the same view: a
/// candidate that is advertised but not punched at (or the reverse) is a machine telling the peer to
/// reach it somewhere it is not listening. The environment itself is built by the strategy layer, so
/// that a read-only report and this path cannot resolve adaptations against different machines.
fn local_environment() -> nearlink_strategy::NetworkEnvironment {
    // `false` for IPv6 usability is not a placeholder: it means "nothing has proven this address
    // passes traffic", which is the truth here and the reason an IPv6-only technique declines
    // instead of failing and accumulating a record. See `nearlink_strategy::environment`.
    nearlink_strategy::environment(nearlink_engine::outbound_candidates(), false, None)
}

/// The strategy this machine runs under: the defaults, plus whatever the adaptation layers say about
/// this environment.
///
/// Read per attempt rather than cached, because that is what makes an adaptation take effect without
/// a restart — the file is the interface, and a cached copy would quietly become a second one.
fn local_strategy(env: &nearlink_engine::NetworkEnvironment) -> nearlink_strategy::Strategy {
    nearlink_strategy::load_strategy(
        nearlink_strategy::StrategyParams::default(),
        &nearlink_strategy::layers_dir(),
        env,
        &nearlink_strategy::now_iso8601(),
    )
}

/// This machine's parameters, resolved against its adaptation layers — for callers (the signalling
/// service) that need one number without the whole strategy object.
pub(crate) fn local_strategy_params() -> nearlink_strategy::StrategyParams {
    local_strategy(&local_environment()).params
}

/// The parameters one attempt runs with: the strategy layer's resolution, with a caller-pinned
/// punch cadence taking precedence when there is one.
///
/// Extracted so the precedence and the clamp are testable without a live connection. `None` is the
/// normal path and must be indistinguishable from not having the option at all.
fn attempt_params(
    strategy: nearlink_strategy::StrategyParams,
    punch_interval_ms: Option<u64>,
) -> nearlink_strategy::StrategyParams {
    let mut params = strategy;
    if let Some(ms) = punch_interval_ms {
        params.punch_interval_ms = ms.clamp(PUNCH_INTERVAL_MIN_MS, PUNCH_INTERVAL_MAX_MS);
    }
    params
}

/// The addresses this machine advertises, as the plugins see it.
///
/// The candidate-source seam, wired: the built-in route probe contributes this machine's routable
/// addresses, and a plugin that discovers a mapping — UPnP, NAT-PMP, PCP, a STUN-reflexive address —
/// contributes more. Going through the registry is the entire reason for a candidate-source plugin
/// to exist: without it, such a plugin could not make this machine reachable no matter how well it
/// worked, and `RouteProbePlugin`'s comment about being "the seam where UPnP mappings arrive" would
/// be a description of nothing.
///
/// The fallback is not a special case for the built-in: the routing lookup is the floor. Whatever
/// plugins contribute is placed on top of it, and when they contribute nothing — because a build has
/// none, or because the ones it has had nothing to say for this environment — the floor is still
/// advertised, since advertising nothing makes the machine unreachable and no plugin failure is a
/// good reason for that.
fn advertised_candidates(
    env: &nearlink_engine::NetworkEnvironment,
    local_port: u16,
) -> Vec<SocketAddr> {
    let from_plugins = match plugin_registry() {
        Some(registry) => registry.collect_candidates(env),
        // No registry mounted: the routing lookup is all there is, which is what this path did
        // before candidate sources were plugins at all.
        None => Vec::new(),
    };
    let chosen = if from_plugins.is_empty() {
        nearlink_engine::outbound_candidates()
    } else {
        from_plugins
    };
    nearlink_engine::with_port(&chosen, local_port)
}

/// A device's long-term identity.
///
/// A wrapper rather than a re-export: the engine's identity type must not appear in this crate's
/// public API, or extracting the engine into a closed binary later would silently become an API
/// break. Callers persist it; see [`Identity::to_pkcs8`].
///
/// Losing this is losing the device's identity — a peer that trusted the old key will refuse the
/// new one. That is the intended behaviour, and the reason the encoding is the standard PKCS#8
/// rather than something bespoke: the one piece of state a user must never lose should be
/// recoverable with ordinary tools.
#[derive(Clone)]
pub struct Identity {
    inner: nearlink_engine::Identity,
}

impl Identity {
    /// Generates a new identity.
    pub fn generate() -> Self {
        Self { inner: nearlink_engine::Identity::generate() }
    }

    /// Loads an identity from its PKCS#8 encoding.
    pub fn from_pkcs8(bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            inner: nearlink_engine::Identity::from_pkcs8(bytes).map_err(Error::Identity)?,
        })
    }

    /// The PKCS#8 bytes, for persistence.
    pub fn to_pkcs8(&self) -> Vec<u8> {
        self.inner.to_pkcs8()
    }

    /// The public half — what a peer sees, and what it remembers to recognise this device again.
    pub fn public_key(&self) -> [u8; 32] {
        self.inner.public_key()
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Only the public half; the private half never reaches any output.
        write!(f, "Identity(public={})", self.public_key().iter().map(|b| format!("{b:02x}")).collect::<String>())
    }
}

/// The strategy layer's bounds for `punch_interval_ms` ([`StrategyParams`]'s own table). A
/// caller override is clamped to them rather than allowed to leave the range the layer validated.
const PUNCH_INTERVAL_MIN_MS: u64 = 20;
const PUNCH_INTERVAL_MAX_MS: u64 = 2_000;

/// How the caller wants the link established.
#[derive(Debug, Clone)]
pub struct ConnectOptions {
    /// How long the engine may spend punching and handshaking before giving up.
    ///
    /// Defaults to the engine's own budget, which is deliberately shorter than the product's
    /// connection-time red line so that candidate racing and UI still have time to happen.
    pub direct_timeout: Duration,
    /// Local port to bind. `0` lets the OS choose, which is almost always what you want: a fixed
    /// port is a fixed piece of information for anyone scanning, and buys nothing.
    pub local_port: u16,
    /// What to do when an established link is lost.
    pub reconnect: ReconnectPolicy,
    /// Pin the local address to send from, instead of letting the OS choose.
    ///
    /// Needed on a multi-homed host, which is the normal case for IPv6: this development machine
    /// holds three global IPv6 addresses, and a socket bound to the unspecified address lets the OS
    /// pick which one to send from. That choice is not the same as the address the peer is told to
    /// reach us at, and a carrier commonly forwards only the address it considers active -- so the
    /// peer punches a hole in a mapping that our own traffic never uses, and nothing arrives. The
    /// symptom is a punch that times out while both ends are demonstrably sending.
    pub local_addr: Option<std::net::IpAddr>,
    /// Pin the probe cadence for this attempt, overriding what the strategy layer prescribes.
    ///
    /// The strategy layer stays the source of a machine's tuning; this exists for a caller that must
    /// run one attempt at a cadence it measured itself — a probe, a test, a diagnostic. `None` is
    /// the normal path and keeps the resolved strategy. A value outside the strategy layer's own
    /// bounds is clamped to them rather than accepted: a 1 ms cadence is a flood, and an override
    /// that can break a machine is not worth having.
    pub punch_interval_ms: Option<u64>,
}

impl Default for ConnectOptions {
    fn default() -> Self {
        Self {
            direct_timeout: Duration::from_millis(1500),
            local_port: 0,
            reconnect: ReconnectPolicy::default(),
            local_addr: None,
            punch_interval_ms: None,
        }
    }
}

/// How to recover a link that has been lost.
///
/// Reconnection is not "try the same address again". A dropped link usually means that address
/// stopped working — the mapping expired, the network changed, the peer's NAT rebound — so the only
/// recovery with a chance is to ask the signalling service where the peer is *now* and punch a fresh
/// path there. That is why this belongs to the SDK rather than to the caller: only the layer that
/// owns the lookup can redo it, and a caller left to re-issue `connect_by_id` by hand would have to
/// notice the loss, re-resolve, and re-authenticate on its own.
///
/// Disabled by default (`attempts: 0`), so adding it changes nothing for callers that do not ask for
/// it. A caller that needs a connection to survive its network has to say so.
#[derive(Debug, Clone, Copy)]
pub struct ReconnectPolicy {
    /// How many times to re-establish after a loss. `0` disables reconnection.
    pub attempts: u32,
    /// How long to wait before the first attempt after a loss.
    ///
    /// Doubles after each consecutive failure, up to [`ReconnectPolicy::max_backoff`], and resets when
    /// an attempt succeeds. A fixed interval means a peer that is away for an hour is retried every
    /// couple of seconds for that hour -- pointless traffic, and in a log a wall of identical lines
    /// that hides whatever else happened.
    pub backoff: Duration,
    /// Ceiling for the doubling above.
    pub max_backoff: Duration,
    /// How often to look at whether the link is still receiving.
    pub check_interval: Duration,
    /// How long a link may receive nothing before it is *suspected* lost.
    ///
    /// Suspicion only -- silence is weak evidence on a real path. One-way loss was measured at 20-40%
    /// between the two test machines, so a run of lost keep-alives is ordinary, and treating a few
    /// seconds of quiet as death made links flap: observed as a connection that kept reconnecting on a
    /// path that was working, each cycle costing a fresh punch. Any silence this long is confirmed by a
    /// short round trip before anything is torn down.
    pub dead_after: Duration,
    /// How long to wait for the answer that confirms a suspected link.
    ///
    /// Short: the probe holds the link's lock, which the application also needs, and a long wait costs
    /// the application its cadence. Long enough for a real round trip on a slow path.
    pub confirm_timeout: Duration,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            attempts: 0,
            backoff: Duration::from_secs(2),
            max_backoff: Duration::from_secs(60),
            check_interval: Duration::from_secs(1),
            dead_after: Duration::from_secs(5),
            confirm_timeout: Duration::from_secs(1),
        }
    }
}

impl ReconnectPolicy {
    /// Keeps trying indefinitely: the controlled machine is expected to sit still for days, and a
    /// remote-desktop session that gives up after N drops is not usable.
    pub fn forever() -> Self {
        Self { attempts: u32::MAX, ..Self::default() }
    }

    /// Suited to tests: short intervals, so a drop is noticed in about a second instead of in the
    /// tens of seconds a production interval would take.
    pub fn quick() -> Self {
        Self {
            attempts: 5,
            backoff: Duration::from_millis(200),
            max_backoff: Duration::from_secs(1),
            check_interval: Duration::from_millis(200),
            // Short for a test: a drop has to be noticed in about a second rather than in the tens of
            // seconds a production interval would take.
            dead_after: Duration::from_millis(400),
            confirm_timeout: Duration::from_millis(400),
        }
    }
}

/// The signalling coordinates a reconnect needs, kept with the connection.
///
/// Held as plain data rather than as a `Connection` field because only the by-id paths have them: a
/// `connect` call supplied addresses directly and has nothing to re-resolve.
struct SignalingTarget {
    server: SocketAddr,
    local_id: String,
    peer_id: String,
    local_port: u16,
    /// The identity the signalling service named at connect time, pinned for every retry.
    expected: [u8; 32],
}

/// How long the SDK may hold the link while servicing it.
///
/// Short, and deliberately not the reconnect policy's check interval: servicing takes the link's lock,
/// which the application also needs for its own `recv`, so a long slice *starves the application*.
/// Observed on a real pair: a one-second slice cut the application's heartbeat cadence from two per
/// second to about one every two seconds -- sparse enough that genuine ten-second silences appeared,
/// which the liveness rule then read as a dead link. The servicing interval and the application's
/// duty cycle have to coexist.
const SERVICE_SLICE: Duration = Duration::from_millis(100);

/// Where the link currently is.
///
/// Mirrors the engine's states rather than re-exporting them — see the note at the top of this
/// file about keeping engine types out of the public API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    /// Racing candidates. May still end in `Direct` or `Disconnected`.
    Punching,
    /// A direct peer-to-peer path won. This is the outcome the engine optimises for.
    Direct,
    /// No direct path was reachable; traffic is being forwarded.
    ///
    /// Not produced by the engine in this build (relaying is not implemented); present so that
    /// adding it is not an API break.
    Relay,
    /// The attempt failed, or the link is gone. A new call to [`Connection::connect`] is required.
    Disconnected,
}

impl LinkState {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Punching,
            1 => Self::Direct,
            2 => Self::Relay,
            _ => Self::Disconnected,
        }
    }

    fn to_u8(self) -> u8 {
        match self {
            Self::Punching => 0,
            Self::Direct => 1,
            Self::Relay => 2,
            Self::Disconnected => 3,
        }
    }
}

/// Live measurements for a link.
///
/// All fields describe the **network path**, never the traffic on it.
#[derive(Debug, Clone, Copy, Default)]
pub struct LinkMetrics {
    /// Round-trip time in milliseconds, as measured on the live path.
    ///
    /// `Some(0)` means "measured, and under a millisecond" (loopback or a fast LAN) — it is not
    /// the same as `None`, which means nothing has been measured yet.
    pub rtt_ms: Option<u32>,
    /// Whether the winning path is IPv6.
    ///
    /// Note for UI authors: this must not reach the user. Product copy says "direct"; the address
    /// family is diagnostic detail (`规格书` §9 红线 3).
    pub is_ipv6: bool,
    /// Packets sent.
    pub sent: u64,
    /// Packets received.
    pub received: u64,
    /// Packets dropped because they failed authentication or looked replayed.
    pub rejected: u64,
}

/// Errors a caller must be able to distinguish.
#[derive(Debug)]
pub enum Error {
    /// The local socket could not be created.
    LocalSocket(std::io::Error),
    /// No candidate address was supplied. Without signalling, the engine has nowhere to punch.
    NoCandidates,
    /// Every candidate failed within the budget. The network refused a direct path — which is a
    /// normal outcome on symmetric NAT, not a bug.
    NoDirectPath,
    /// The link is not in a state where this call makes sense.
    NotConnected,
    /// The payload is larger than one datagram can carry.
    PayloadTooLarge,
    /// The signalling service could not be reached or refused the request.
    Signaling(String),
    /// The peer is not currently registered with the signalling service.
    ///
    /// Distinct from [`Error::Signaling`]: "that peer is offline" is a normal answer the user can
    /// act on, while a signalling failure means the service itself is the problem.
    PeerOffline,
    /// The peer that completed the handshake is not the identity the signalling service named.
    ///
    /// This is the check that makes a compromised signalling server useless: it can lie about
    /// where a peer is, but it cannot produce a signature for an identity it does not hold.
    IdentityMismatch,
    /// A stored identity could not be read.
    Identity(nearlink_engine::CryptoError),
    /// This build's composition does not provide something the call needs.
    ///
    /// Distinct from every other variant on purpose: "the network refused" and "this build was
    /// composed without the capability you are asking for" call for completely different next steps,
    /// and a caller that could not tell them apart would go looking at the network.
    Composition(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LocalSocket(e) => write!(f, "could not open a local socket: {e}"),
            Self::NoCandidates => f.write_str("no candidate address was supplied"),
            Self::NoDirectPath => f.write_str("no direct path was found"),
            Self::NotConnected => f.write_str("the link is not connected"),
            Self::PayloadTooLarge => f.write_str("payload exceeds one datagram"),
            Self::Signaling(msg) => write!(f, "signalling failed: {msg}"),
            Self::PeerOffline => f.write_str("the peer is not currently online"),
            Self::IdentityMismatch => {
                f.write_str("the peer's identity is not the one the signalling service named")
            }
            Self::Identity(e) => write!(f, "identity error: {e}"),
            Self::Composition(detail) => write!(f, "{detail}"),
        }
    }
}

impl std::error::Error for Error {}

/// Callback invoked on link-state transitions.
///
/// Named rather than written out because it appears in three signatures, and a reader who has to
/// parse nested generics three times learns nothing the third time.
type StateObserver = Arc<Mutex<Option<Box<dyn Fn(LinkState) + Send + 'static>>>>;

/// A live link to one peer, driven in the background.
///
/// The engine's `Link` is driven by its caller; this type owns that loop in a thread so that
/// callers of the SDK never have to think about it. That thread is the reason this type is not
/// `Copy`, and the reason dropping a `Connection` stops the work.
pub struct Connection {
    peer: PeerId,
    state: Arc<AtomicU8>,
    link: Arc<Mutex<Option<Arc<Mutex<nearlink_engine::Link>>>>>,
    observer: StateObserver,
    /// Why the last attempt failed, if it did.
    ///
    /// Kept because "Disconnected" on its own is useless to everyone: the user cannot tell a
    /// firewall from a wrong id from a peer that is simply off, and neither can whoever they ask
    /// for help. The engine knows the difference; throwing it away at the API boundary is how that
    /// knowledge gets lost.
    last_error: Arc<Mutex<Option<String>>>,
    /// Set by [`Connection::stop`], read by the reconnect supervisor.
    ///
    /// Without it a supervisor is a thread that outlives its connection: harmless in a process that
    /// exits, a leak in one that connects to many peers over time.
    stopped: Arc<AtomicBool>,
    /// When the application last read from the link, in milliseconds since the process started.
    ///
    /// Used to decide whether the supervisor needs to service the link at all. Servicing takes the
    /// link's lock, which the application needs for its own `recv`, so an application that *is*
    /// reading must not have the supervisor competing with it. Measured on a real pair: with the
    /// supervisor servicing regardless, the application's heartbeat cadence fell from two per second
    /// to about one per minute and the connection looked dead from the far end while its own state
    /// said `Direct`.
    last_app_read_ms: Arc<AtomicU64>,
    /// Whether the connection's first attempt has finished, one way or the other.
    ///
    /// The supervisor must not establish while the first attempt is still running: two attempts to
    /// the same peer would open two sessions, and the peer authenticates one of them -- leaving this
    /// side holding a link the peer has never heard of, which looks exactly like a broken path.
    initial_done: Arc<AtomicBool>,
}

/// A handle to one authenticated session. It never follows reconnects or peer changes.
/// Reliable streams must be rebuilt when `Connection::is_current_session` becomes false.
#[derive(Clone)]
pub struct Session {
    link: Arc<Mutex<nearlink_engine::Link>>,
    last_read: Arc<AtomicU64>,
    peer: [u8; 32],
    local: SocketAddr,
}

impl Session {
    /// The public device key authenticated by this exact handshake.
    pub fn peer_identity(&self) -> [u8; 32] { self.peer }
    /// The local socket address captured when this session was established.
    pub fn local_addr(&self) -> SocketAddr { self.local }
    /// Sends an encrypted datagram on this session only.
    pub fn send(&self, bytes: &[u8]) -> Result<(), String> {
        self.link.lock().map_err(|_| "session lock poisoned".to_owned())?
            .send(bytes).map_err(|e| e.to_string())
    }
    /// Receives a datagram and marks the application as actively servicing the session.
    pub fn recv(&self, timeout: Duration) -> Result<Option<Vec<u8>>, String> {
        self.last_read.store(Connection::now_ms(), Ordering::Relaxed);
        self.link.lock().map_err(|_| "session lock poisoned".to_owned())?
            .recv(timeout).map_err(|e| e.to_string())
    }
    /// Measurements for this session, without following a newer connection.
    pub fn metrics(&self) -> LinkMetrics {
        self.link.lock().map(|link| {
            let m = link.metrics();
            LinkMetrics { rtt_ms: m.rtt_ms, is_ipv6: m.is_ipv6, sent: m.sent, received: m.received, rejected: m.rejected }
        }).unwrap_or_default()
    }
}

impl Connection {
    /// Snapshots the current authenticated session without transferring ownership of the listener.
    pub fn session(&self) -> Result<Session, Error> {
        let guard = self.link.lock().map_err(|_| Error::NotConnected)?;
        let link = guard.as_ref().ok_or(Error::NotConnected)?;
        let inner = link.lock().map_err(|_| Error::NotConnected)?;
        Ok(Session { link: link.clone(), last_read: self.last_app_read_ms.clone(),
            peer: inner.peer_identity(), local: inner.local_addr() })
    }
    /// True only for the exact session object; a reconnect to the same key is a new session.
    pub fn is_current_session(&self, session: &Session) -> bool {
        self.link.lock().ok().and_then(|link| link.as_ref().map(|link| Arc::ptr_eq(link, &session.link)))
            .unwrap_or(false)
    }
}

impl Connection {
    /// Starts establishing a link to `peer` at one of `candidates`.
    ///
    /// **Returns immediately.** The punch, the handshake and the retry logic run on a background
    /// thread; a caller that blocked here would freeze its UI on every slow network. Watch
    /// [`Connection::on_state_change`] for progress, or poll [`Connection::state`].
    ///
    /// This entry point takes addresses directly, which means it **cannot verify who answers**:
    /// it has no expected identity to compare against, so a link established this way is encrypted
    /// to whoever holds the matching key, not necessarily to the peer the user had in mind. Use it
    /// when the caller already knows the address is the peer's (a LAN session, a test), and
    /// [`Connection::connect_by_id`] when the address came from somewhere that could be wrong.
    ///
    /// The identity is likewise generated per call, so a peer that remembers this device will not
    /// recognise it next time. Both differences disappear with `connect_by_id`.
    pub fn connect(
        peer: impl Into<String>,
        candidates: &[SocketAddr],
        options: ConnectOptions,
    ) -> Result<Self, Error> {
        if candidates.is_empty() {
            return Err(Error::NoCandidates);
        }
        Self::start_punch(
            PeerId::new(peer),
            candidates.to_vec(),
            None,
            Identity::generate(),
            options.local_port,
            options,
        )
    }

    /// Waits for an inbound link on `local_port`, on **both** address families.
    ///
    /// The counterpart to [`Connection::connect`], and not an afterthought: in every real use one
    /// side is the machine that is *there*, waiting to be reached. A product where both ends dial
    /// out is not a remote-desktop product.
    ///
    /// Listening on IPv4 and IPv6 at once is not belt-and-braces, it is a correctness requirement:
    /// the peer that reaches us may have only one of them, and `需求03` makes v4 and v6 each
    /// other's backup. A single dual-stack IPv6 socket looks equivalent and is not — Windows
    /// defaults such a socket to `IPV6_V6ONLY`, so it silently accepts nothing from IPv4 while
    /// appearing to be listening. That failure is invisible until an IPv4-only client tries to
    /// connect, which is precisely the case the fallback exists for.
    ///
    /// If the IPv6 socket is genuinely dual-stack, binding IPv4 to the same port fails with
    /// "address in use" and is simply skipped — the v6 socket already covers both.
    ///
    /// The peer's address is learned **from the traffic**, not configured, because on a real
    /// network the address a peer appears to come from is precisely what cannot be known in
    /// advance. `peer` is a label for logging and for matching against the signalling layer's
    /// expectations, not something this call can verify.
    ///
    /// Returns immediately; the wait happens on background threads.
    pub fn listen(
        peer: impl Into<String>,
        local_port: u16,
        options: ConnectOptions,
    ) -> Result<Self, Error> {
        // A per-call identity: this entry point has no identity to offer, so a peer that remembers
        // this device will not recognise it next time. Use `listen_by_id` for the real case.
        Self::start_listening(PeerId::new(peer), Identity::generate(), local_port, options, None)
    }

    /// Opens a path using the engine's full punch: STUN discovery, address exchange, probing.
    ///
    /// This is the entry point a product should use on a real network, and the reason the earlier
    /// example-only approach was not enough: the two steps that make punching work on the public
    /// internet — **discovering our own NAT mapping** and **exchanging reachable addresses** — live
    /// in the engine, not in a demo.
    ///
    /// `exchange` is supplied by the caller because how peers learn about each other is not the
    /// engine's decision (signalling service, a LAN handshake, a test channel). What the engine
    /// requires is that it happens **while the socket is alive**, which is why the exchange is
    /// invoked from inside this call rather than before it.
    ///
    /// `stun_servers` may be empty to use the built-in list.
    ///
    /// Returns as soon as the punch starts; progress arrives through the same state observer as
    /// [`Connection::connect`].
    pub fn connect_punching(
        peer: impl Into<String>,
        socket: std::net::UdpSocket,
        exchange: &'static dyn nearlink_engine::Exchange,
        stun_servers: Vec<String>,
        options: ConnectOptions,
    ) -> Result<Self, Error> {
        let peer = PeerId::new(peer);
        let state = Arc::new(AtomicU8::new(LinkState::Punching.to_u8()));
        let link_slot: Arc<Mutex<Option<Arc<Mutex<nearlink_engine::Link>>>>> =
            Arc::new(Mutex::new(None));
        let observer: StateObserver = Arc::new(Mutex::new(None));
        let last_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

        let worker_state = state.clone();
        let worker_link = link_slot.clone();
        let worker_observer = observer.clone();
        let worker_error = last_error.clone();
        let budget = options.direct_timeout;
        let identity = Identity::generate();

        std::thread::spawn(move || {
            let session = nearlink_engine::SessionId::random();
            let servers: Vec<&str> = stun_servers.iter().map(String::as_str).collect();

            let attempt = match nearlink_engine::PunchAttempt::prepare(socket, session, &servers) {
                Ok(a) => a,
                Err(e) => {
                    *worker_error.lock().unwrap() = Some(format!("punch setup: {e}"));
                    Self::transition_if_still_punching(&worker_state, &worker_observer, LinkState::Disconnected);
                    return;
                }
            };

            match attempt.run(exchange, budget) {
                Ok((punched, socket)) => {
                    // The handshake runs on **the socket that opened the path**, which the engine
                    // hands back for exactly this reason. Binding a fresh socket here (as an earlier
                    // version of this code did) talks into a hole that is not there: the punch
                    // succeeds, the handshake times out, and the failure is reported as "no direct
                    // path" while the path was in fact open.
                    let link = nearlink_engine::Link::handshake(
                        socket,
                        punched.peer,
                        &identity.inner,
                        budget,
                        session,
                    );
                    match link {
                        Ok(link) => {
                            if Self::claim_direct(&worker_state, &worker_observer) {
                                *worker_link.lock().unwrap() = Some(Arc::new(Mutex::new(link)));
                            }
                        }
                        Err(e) => {
                            *worker_error.lock().unwrap() = Some(format!(
                                "path opened to {} in {:?} but the handshake failed: {e}",
                                punched.peer, punched.elapsed
                            ));
                            Self::transition_if_still_punching(&worker_state, &worker_observer, LinkState::Disconnected);
                        }
                    }
                }
                Err(e) => {
                    *worker_error.lock().unwrap() = Some(format!("{e}"));
                    Self::transition_if_still_punching(&worker_state, &worker_observer, LinkState::Disconnected);
                }
            }
        });

        Ok(Self {
            peer,
            state,
            link: link_slot,
            observer,
            last_error,
            stopped: Arc::new(AtomicBool::new(false)),
            initial_done: Arc::new(AtomicBool::new(true)),
            last_app_read_ms: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Connects to a peer **by ID**, using a signalling server to find it.
    ///
    /// This is the call the product is built around — the blueprint's `Connect(PeerID)`. The caller
    /// supplies its own id, the peer's id, and a server address; publishing its own addresses,
    /// looking the peer up, punching, and authenticating all happen underneath.
    ///
    /// `local_id` is this device's own id. It is a separate parameter because confusing the two is
    /// not a hypothetical: registering under the *peer's* id overwrites the peer's registration
    /// with our own addresses, so the lookup returns ourselves and the attempt becomes a machine
    /// trying to connect to itself — which surfaces as a punch failure, at the far end of the
    /// code from the mistake.
    ///
    /// **The signalling server is not trusted.** It is asked where the peer is, and its answer is
    /// used as a *hint*: the handshake then proves that whoever answered at those addresses holds
    /// the private key for the identity the server named. If it does not, the attempt fails rather
    /// than connecting to whoever the server decided to introduce. A compromised signalling
    /// service can therefore deny service and learn who talks to whom, but it cannot silently
    /// substitute itself for a peer.
    ///
    /// Returns as soon as the lookup succeeds; the punch runs on a background thread.
    pub fn connect_by_id(
        local_id: impl Into<String>,
        peer_id: impl Into<String>,
        signaling_server: SocketAddr,
        identity: &Identity,
        local_port: u16,
        options: ConnectOptions,
    ) -> Result<Self, Error> {
        let peer = PeerId::new(peer_id);

        // Publish where *we* can be reached, so the peer can punch back. Without this the attempt
        // is one-sided and only works when the peer's NAT happens to be open.
        let local_id: String = local_id.into();
        // Before the lookup, because the registration carries our coordinates: a port chosen later
        // would not be the one the peer was told about.
        let local_port = Self::choose_local_port(local_port);
        let (candidates, expected) =
            Self::resolve(signaling_server, &local_id, peer.as_str(), identity, local_port)?;

        let connection = Self::start_punch(
            peer.clone(),
            candidates,
            Some(expected),
            identity.clone(),
            local_port,
            options.clone(),
        )?;

        // Reconnection belongs here rather than to the caller: only this layer holds the signalling
        // coordinates, and a caller left to re-issue the call itself would have to notice the loss,
        // re-resolve the peer, and re-authenticate -- three things the API it holds cannot do.
        if options.reconnect.attempts > 0 {
            Self::supervise(
                &connection,
                SignalingTarget {
                    server: signaling_server,
                    local_id,
                    peer_id: peer.as_str().to_owned(),
                    local_port,
                    expected,
                },
                identity.clone(),
                options,
            );
        }

        Ok(connection)
    }

    /// The callers the signalling service has seen asking for us.
    ///
    /// This is the half of a connection the waiting end cannot work out by itself: it has to *send*
    /// before anything can reach it, and only the service knows who to send to. Failures return an
    /// empty list rather than an error: a rendezvous that cannot be reached means "nobody has called",
    /// which is a normal state for a machine that has been sitting still, and treating it as a
    /// failure would report an outage on every quiet minute.
    fn pending_callers(server: SocketAddr, my_id: &str) -> Vec<SocketAddr> {
        let Ok(mut client) = nearlink_signaling::Client::connect(server) else {
            return Vec::new();
        };
        match client.pending(my_id) {
            Ok(nearlink_signaling::Response::Pending { callers }) => {
                callers.into_iter().flat_map(|r| r.candidates).collect()
            }
            _ => Vec::new(),
        }
    }

    /// Whether to trace each listening round.
    ///
    /// Off unless `NEARLINK_LISTEN_TRACE` is set. It exists because a listener that stops working has
    /// no symptom except silence: no state change, no error, no log line -- and the two candidate
    /// explanations (a round that fails to bind, and a thread that has stopped looping) are
    /// indistinguishable from outside. One line per round settles it in a single run.
    fn listen_trace_enabled() -> bool {
        static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ON.get_or_init(|| std::env::var("NEARLINK_LISTEN_TRACE").is_ok())
    }

    fn listen_trace(round: u64, what: &str) {
        if Self::listen_trace_enabled() {
            eprintln!("[nearlink listen] round {round}: {what}");
        }
    }

    /// Chooses a local port to use for a whole connection.
    ///
    /// `local_port: 0` means "let the OS choose", which is right for a socket and wrong for an
    /// *advertised* candidate: candidates are built by stamping a port onto the address this machine
    /// outbound-routes from, so passing 0 publishes `address:0` -- and a peer cannot punch at port 0.
    /// That is not cosmetic: it silently disables the half of hole punching where the peer sends
    /// first, which is exactly the half a machine behind a NAT needs.
    ///
    /// One port is therefore chosen per connection and every attempt reuses it. Chosen by binding and
    /// releasing, because the attempt must do its own binding -- the socket that opens the path is the
    /// socket that keeps it. A race with another process is possible and non-fatal: the attempt then
    /// fails to bind and says so, which beats advertising a port nothing will use.
    fn choose_local_port(requested: u16) -> u16 {
        if requested != 0 {
            return requested;
        }
        let Ok(socket) = UdpSocket::bind(SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            0,
        )) else {
            return 0;
        };
        socket.local_addr().map(|a| a.port()).unwrap_or(0)
    }

    /// Registers where we can be reached and looks the peer up.
    ///
    /// Registering is part of a lookup rather than one-off setup: a registration expires, and "the
    /// peer can no longer find us" is as much a thing a reconnect must fix as "we can no longer find
    /// it". Doing both together means a reconnect refreshes our own presence on the way past.
    fn resolve(
        server: SocketAddr,
        local_id: &str,
        peer_id: &str,
        identity: &Identity,
        local_port: u16,
    ) -> Result<(Vec<SocketAddr>, [u8; 32]), Error> {
        // The introduction service is a capability, not a call: a composition that mounts none
        // leaves this question unanswerable, and saying so beats falling back to a lookup the
        // composition did not ask for.
        let service = runtime().context().get(SIGNALLING).ok_or_else(|| {
            Error::Composition(
                "this build's composition mounts no signalling service, so a peer cannot be found                  by id; connect() with explicit addresses still works"
                    .to_string(),
            )
        })?;

        let registration = signalling_service::Registration {
            local_id: local_id.to_owned(),
            public_key: identity.public_key().to_vec(),
            candidates: advertised_candidates(&local_environment(), local_port),
        };
        let peer = service
            .resolve(server, registration, peer_id)
            .map_err(|e| match e {
                signalling_service::ResolveError::Service(detail) => Error::Signaling(detail),
                signalling_service::ResolveError::PeerOffline => Error::PeerOffline,
                signalling_service::ResolveError::NoCandidates => Error::NoCandidates,
            })?;
        Ok((peer.candidates, peer.expected_identity))
    }

    /// Whether a link that has stopped moving should be treated as dead.
    ///
    /// Two ends need this answer -- a caller recovering a dropped link, and a listener deciding when
    /// to re-arm -- and they must agree, because "dead" on one side and "alive" on the other is how a
    /// session ends up with one end reconnecting and the other still writing into a socket nobody
    /// reads.
    ///
    /// The counter is only trusted when it has actually had a chance to move, and a probe confirms
    /// before anything is torn down: a caller that is briefly between reads also freezes the counter,
    /// and reconnecting a healthy link is worse than waiting one more interval.
    fn link_is_dead(link: &Arc<Mutex<nearlink_engine::Link>>, policy: &ReconnectPolicy) -> bool {
        // Traffic arriving settles it, and costs nothing.
        if !Self::idle_past(link, policy.dead_after) {
            return false;
        }

        // Silence is suspicion, not proof. On a lossy path a run of lost keep-alives is ordinary, and
        // a link torn down on that basis reconnects a working connection -- measured: 20-40% one-way
        // loss between the two test machines, and links that flapped until this confirmation was
        // restored. Two failed round trips, each with a short timeout, is the bar.
        //
        // This does answer the peer's probes while it waits (the engine does that mid-measurement), so
        // two ends whose *transports* are alive keep each other alive. That is correct: a live
        // transport is what this decides, and a peer whose application has stopped is a different
        // question, which `idle_for` answers for callers that need it.
        for _ in 0..2 {
            match link.lock() {
                Ok(l) => {
                    if l.measure_rtt(policy.confirm_timeout).is_ok() {
                        return false;
                    }
                }
                // A poisoned lock means another thread panicked holding it; the link is not usable,
                // and pretending otherwise would keep a dead session in the slot.
                Err(_) => return true,
            }
        }
        true
    }

    /// Milliseconds since the process started.
    fn now_ms() -> u64 {
        static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        START.get_or_init(Instant::now).elapsed().as_millis() as u64
    }

    /// Services the link only if the application is not doing it.
    ///
    /// An application that reads keeps the arrival timestamps fresh and answers keep-alives, so there
    /// is nothing for the supervisor to do -- and doing it anyway costs the application its share of
    /// the link. An application that does not read (a one-way push, in the extreme) would otherwise
    /// leave the link unserviced, with no record of arrivals at all.
    fn service_if_idle(link: &Arc<Mutex<nearlink_engine::Link>>, last_app_read_ms: &Arc<AtomicU64>) {
        // The slice comes from this machine's parameters: it trades how promptly a quiet link is
        // serviced against how much of the link's lock the supervisor takes. `SERVICE_SLICE`
        // remains the default; the adaptation layer can tune it per deployment.
        let slice = local_strategy(&local_environment())
            .params
            .service_slice();
        let read_recently = Self::now_ms().saturating_sub(last_app_read_ms.load(Ordering::Relaxed))
            < 2 * slice.as_millis() as u64;
        if read_recently {
            std::thread::sleep(slice);
            return;
        }
        let _ = link.lock().unwrap().pump(slice);
    }

    /// Whether nothing has arrived for longer than `dead_after`.
    fn idle_past(link: &Arc<Mutex<nearlink_engine::Link>>, dead_after: Duration) -> bool {
        match link.lock() {
            Ok(l) => l.idle_for() >= dead_after,
            Err(_) => true,
        }
    }

    /// Keeps a connection connected: establishes it when there is no link, replaces it when it dies.
    ///
    /// Both halves matter, and the first version had only the second. Re-establishing after an
    /// established link dies is the obvious case; but a *reconnect attempt that fails* leaves the
    /// connection with no link at all, and a supervisor that only watched for death would sit there
    /// watching an empty slot for ever. Observed on two real machines: both ends reported
    /// `Punching` with frozen counters, each waiting for the other, neither trying.
    ///
    /// So the loop is written around "is there a link?" rather than "did the link die?".
    fn supervise(
        connection: &Self,
        target: SignalingTarget,
        identity: Identity,
        options: ConnectOptions,
    ) {
        let state = connection.state.clone();
        let link_slot = connection.link.clone();
        let observer = connection.observer.clone();
        let last_error = connection.last_error.clone();
        let stopped = connection.stopped.clone();
        let initial_done = connection.initial_done.clone();
        let last_app_read_ms = connection.last_app_read_ms.clone();
        let policy = options.reconnect;

        std::thread::spawn(move || {
            let Some(registry) = default_registry() else {
                // A composition with no registry has nothing to try with. Reported as what it is —
                // a composition that mounts nothing — rather than as a network failure.
                *last_error.lock().unwrap() = Some(
                    "this build's composition mounts no technique registry, so nothing can be tried"
                        .into(),
                );
                Self::publish_state(&state, &observer, LinkState::Disconnected);
                return;
            };
            let mut attempts_left = policy.attempts;
            let mut wait = policy.backoff;

            // Let the connection's own first attempt finish first: a supervisor that established in
            // parallel would race it, and two links to one peer means one of them is a session the
            // peer never agreed to.
            while !initial_done.load(Ordering::SeqCst) && !stopped.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(100));
            }

            while !stopped.load(Ordering::SeqCst) {
                if link_slot.lock().unwrap().is_none() {
                    if attempts_left == 0 {
                        *last_error.lock().unwrap() =
                            Some("no link, and no reconnect attempts remain".into());
                        Self::publish_state(&state, &observer, LinkState::Disconnected);
                        return;
                    }
                    attempts_left -= 1;

                    std::thread::sleep(wait);
                    if stopped.load(Ordering::SeqCst) {
                        return;
                    }

                    let attempt = Self::resolve(
                        target.server,
                        &target.local_id,
                        &target.peer_id,
                        &identity,
                        target.local_port,
                    )
                    .and_then(|(candidates, _fresh)| {
                        Self::establish(
                            &registry,
                            &identity,
                            &candidates,
                            target.local_port,
                            options.local_addr,
                            options.direct_timeout,
                            // The identity is the one learned when the connection was first set up.
                            // Re-reading it from this lookup would let a compromised service rotate
                            // in a substitute on the retry, which is precisely the attack the
                            // original check exists to stop.
                            Some(target.expected),
                            options.punch_interval_ms,
                        )
                        .map_err(Error::Signaling)
                    });

                    match attempt {
                        Ok(link) => {
                            *link_slot.lock().unwrap() = Some(Arc::new(Mutex::new(link)));
                            wait = policy.backoff;
                            Self::publish_state(&state, &observer, LinkState::Direct);
                        }
                        Err(e) => {
                            *last_error.lock().unwrap() = Some(format!("reconnect failed: {e}"));
                            // Back off, so a peer that is away for an hour is not retried every two
                            // seconds for that hour; stay in Punching, because a connection that
                            // stopped trying would never come back on its own.
                            wait = (wait * 2).min(policy.max_backoff);
                            Self::publish_state(&state, &observer, LinkState::Punching);
                        }
                    }
                    continue;
                }

                let Some(link) = link_slot.lock().unwrap().clone() else {
                    continue;
                };
                if Self::link_is_dead(&link, &policy) {
                    // Report the loss as what it is: back to punching, not still direct. A UI left
                    // showing "connected" for the length of a reconnect would be lying.
                    Self::publish_state(&state, &observer, LinkState::Punching);
                    *link_slot.lock().unwrap() = None;
                    drop(link);
                } else {
                    Self::service_if_idle(&link, &last_app_read_ms);
                }
            }
        });
    }

    /// Moves the state and tells the observer, for transitions the supervisor drives.
    ///
    /// The compare-and-swap helpers are for the punch races, where "first one wins" is the rule. A
    /// supervisor transition is unconditional: it is the only writer at that point.
    fn publish_state(state: &Arc<AtomicU8>, observer: &StateObserver, next: LinkState) {
        state.store(next.to_u8(), Ordering::SeqCst);
        if let Some(cb) = observer.lock().unwrap().as_ref() {
            cb(next);
        }
    }

    /// Shuts the connection down: stops any supervisor, and releases the link and its socket.
    ///
    /// The socket is released here rather than left to a thread's exit because the next thing that
    /// usually happens is that the machine comes back and rebinds the same port -- and a socket held
    /// open "until the link happens to die" would make that fail with "address in use", which reads
    /// like a network fault rather than a shutdown that had not finished.
    ///
    /// Idempotent.
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        *self.link.lock().unwrap() = None;
    }

    /// Opens a path to one of `candidates`, handshakes over it, and checks who answered.
    ///
    /// Factored out of the connect path because a reconnect runs exactly this again with candidates
    /// re-fetched from signalling, and two copies of "punch, handshake, verify" would be two places
    /// for the identity check to be forgotten -- the check that is the whole reason a signalling
    /// server is safe to use at all.
    ///
    /// The caller supplies the socket because the handshake consumes it: the path that was opened
    /// belongs to that socket's mapping, and a fresh socket is a different path. A retry must
    /// therefore bind a new socket rather than reuse a dead one.
    ///
    /// Errors are strings because every failure here is destined for `Connection::last_error`, where
    /// the user-facing question is "why did it not connect" and a typed error would be flattened
    /// into text at that boundary anyway.
    /// Opens a path to any of `candidates` and authenticates whoever answers.
    ///
    /// **The families are raced, not just the candidates inside one family.** A socket belongs to one
    /// address family, so binding a single socket fixes the attempt to that family before anything
    /// is tried -- and which family works is the one thing that cannot be known in advance. This was
    /// a real failure, not a hypothetical: a peer published `192.168.3.10:port` (LAN, unreachable)
    /// ahead of its public IPv6 address, the socket was therefore bound to IPv4, and the attempt
    /// timed out while the peer sat waiting on a socket that was open the whole time. The IPv6
    /// candidate was never tried, because no send could reach it from an IPv4 socket.
    ///
    /// Errors are strings because every failure here is destined for `Connection::last_error`, where
    /// the only question is "why did it not connect".
    fn establish(
        registry: &std::sync::Arc<nearlink_engine::PluginRegistry>,
        identity: &Identity,
        candidates: &[SocketAddr],
        local_port: u16,
        local_addr: Option<std::net::IpAddr>,
        budget: Duration,
        expected_identity: Option<[u8; 32]>,
        punch_interval_ms: Option<u64>,
    ) -> Result<nearlink_engine::Link, String> {
        // A pinned source address settles the family before the race, which is the point: on a host
        // with several global addresses the OS would otherwise choose, and the address it chooses is
        // not necessarily the one the peer was told to reach.
        if let Some(addr) = local_addr {
            // Falls back to the whole family if the pinned address is gone, for the same reason the
            // listener does: after a network change the address may no longer exist, and refusing to
            // try at all turns a recoverable situation into a permanent one.
            let socket = UdpSocket::bind(SocketAddr::new(addr, local_port)).or_else(|_| {
                UdpSocket::bind(SocketAddr::new(
                    if addr.is_ipv6() {
                        std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
                    } else {
                        std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
                    },
                    local_port,
                ))
            })
            .map_err(|e| format!("could not bind {addr} or the whole family: {e}"))?;
            let addrs: Vec<SocketAddr> =
                candidates.iter().copied().filter(|c| c.is_ipv6() == addr.is_ipv6()).collect();
            if addrs.is_empty() {
                return Err(format!("no candidate matches the pinned local address {addr}"));
            }
            return Self::establish_on(
                registry,
                socket,
                &addrs,
                identity,
                budget,
                expected_identity,
                punch_interval_ms,
                // One family was pinned, so there is no race to lose.
                &|| false,
            );
        }

        // Group by family, preserving order within each.
        let mut families: Vec<(std::net::IpAddr, Vec<SocketAddr>)> = Vec::new();
        for c in candidates {
            let family = if c.is_ipv6() {
                std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
            } else {
                std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
            };
            match families.iter_mut().find(|(f, _)| *f == family) {
                Some((_, list)) => list.push(*c),
                None => families.push((family, vec![*c])),
            }
        }
        if families.is_empty() {
            return Err("no candidate addresses were supplied".into());
        }

        let (tx, rx) = std::sync::mpsc::channel();
        // Set as soon as one family wins, so the others stop retransmitting their Hello. An
        // abandoned attempt that keeps talking can be claimed as a session by a listener that has
        // just re-armed, and the caller that is actually connecting then finds the session taken.
        let decided = Arc::new(AtomicBool::new(false));
        for (family, addrs) in families {
            let tx = tx.clone();
            let identity = identity.clone();
            let registry = registry.clone();
            let decided = decided.clone();
            std::thread::spawn(move || {
                let attempt = (|| -> Result<nearlink_engine::Link, String> {
                    let socket = UdpSocket::bind(SocketAddr::new(family, local_port))
                        .map_err(|e| format!("could not bind {family}: {e}"))?;
                    let abandoned = || decided.load(Ordering::SeqCst);
                    Self::establish_on(
                        &registry,
                        socket,
                        &addrs,
                        &identity,
                        budget,
                        expected_identity,
                        punch_interval_ms,
                        &abandoned,
                    )
                })();
                let _ = tx.send(attempt);
            });
        }
        // Dropped so the channel ends when every family thread has reported, which is what lets the
        // loop below distinguish "all failed" from "still trying".
        drop(tx);

        // The first family to succeed wins and the rest are abandoned: their sockets die with their
        // threads, which is the correct outcome -- a second path to the same peer would be a second
        // session, and the peer has already authenticated one.
        let mut first_error: Option<String> = None;
        for attempt in rx {
            match attempt {
                Ok(link) => {
                    decided.store(true, Ordering::SeqCst);
                    return Ok(link);
                }
                Err(e) => {
                    if first_error.is_none() {
                        first_error = Some(e);
                    }
                }
            }
        }
        Err(first_error.unwrap_or_else(|| {
            "no address family produced a usable attempt (see the plugin registry's health report)"
                .into()
        }))
    }

    /// One family's attempt: race the punchers on this socket, then handshake over the winner.
    ///
    /// `abandoned` is the caller's "another family won" signal, passed into the handshake so the
    /// losing attempt stops announcing itself instead of running out its whole budget. The punch
    /// phase cannot be cancelled through the plugin ABI, but it sends only probes under its own
    /// session, never a `Hello`, so it cannot claim a session the way a stale handshake can.
    fn establish_on(
        registry: &std::sync::Arc<nearlink_engine::PluginRegistry>,
        socket: UdpSocket,
        candidates: &[SocketAddr],
        identity: &Identity,
        budget: Duration,
        expected_identity: Option<[u8; 32]>,
        punch_interval_ms: Option<u64>,
        abandoned: &dyn Fn() -> bool,
    ) -> Result<nearlink_engine::Link, String> {
        let env = local_environment();

        // What this machine has been tuned to, for this network. Read here rather than at startup
        // so that an adaptation written while the product is running applies to the next attempt.
        let strategy = local_strategy(&env);
        if strategy.has_diagnostics() {
            eprintln!(
                "nearlink: the strategy layer refused {} adaptation(s) and could not read {} layer file(s) — see the diagnosis API",
                strategy.refusals.len(),
                strategy.problems.len()
            );
        }

        // Finding a path is entirely the plugins' business: the registry runs every active puncher
        // concurrently on one shared socket, and the first to open a NAT mapping wins. Which
        // punchers are active is now a question about this network as well: a technique that
        // declines the environment is not raced in it.
        // A caller may pin this attempt's cadence; `None` keeps the strategy layer's resolved value.
        let params = attempt_params(strategy.params, punch_interval_ms);
        // The deployment's budget is a ceiling on the caller's: a caller may always be more
        // impatient than the machine's parameters, never more patient — otherwise an adaptation
        // lowering the budget would change nothing for callers that pass their own.
        let direct_budget = if budget == ConnectOptions::default().direct_timeout {
            Duration::from_millis(params.direct_timeout_ms)
        } else {
            budget
        };
        let budget = direct_budget.min(params.connect_budget());
        let session = nearlink_engine::SessionId::random();
        let Some(opened) = nearlink_engine::race_punchers(
            registry,
            &params,
            &env,
            &socket,
            candidates,
            session,
            budget,
        ) else {
            return Err(
                "no plugin opened a path within the budget (see the plugin registry's health report for which techniques were tried)"
                    .into(),
            );
        };

        // Authenticating the peer is *not* pluggable. A plugin decides where to try; only the
        // handshake decides whether whoever answered is who they claim to be.
        let link = nearlink_engine::Link::handshake_until(
            socket,
            opened,
            &identity.inner,
            budget,
            session,
            abandoned,
        )
        .map_err(|e| format!("the path to {opened} opened but the handshake failed: {e}"))?;

        if let Some(expected) = expected_identity {
            if link.peer_identity() != expected {
                return Err(format!(
                    "someone answered at {opened} but does not hold the identity the signalling service named"
                ));
            }
        }
        Ok(link)
    }

    /// Shared by `connect` and `connect_by_id`: owns the socket, races the candidates, and — when
    /// an identity to expect was supplied — refuses anything that answers with a different one.
    fn start_punch(
        peer: PeerId,
        candidates: Vec<SocketAddr>,
        expected_identity: Option<[u8; 32]>,
        identity: Identity,
        local_port: u16,
        options: ConnectOptions,
    ) -> Result<Self, Error> {
        let state = Arc::new(AtomicU8::new(LinkState::Punching.to_u8()));
        let link_slot: Arc<Mutex<Option<Arc<Mutex<nearlink_engine::Link>>>>> =
            Arc::new(Mutex::new(None));
        let observer: StateObserver = Arc::new(Mutex::new(None));
        let last_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let stopped = Arc::new(AtomicBool::new(false));
        let initial_done = Arc::new(AtomicBool::new(false));
        let last_app_read_ms = Arc::new(AtomicU64::new(0));

        let worker_state = state.clone();
        let worker_link = link_slot.clone();
        let worker_observer = observer.clone();
        let worker_error = last_error.clone();
        let worker_done = initial_done.clone();
        let budget = options.direct_timeout;

        let Some(registry) = default_registry() else {
            // Reported as what it is — a composition that mounts nothing — rather than as a network
            // failure, because "no technique was tried" and "every technique failed" call for
            // completely different next steps.
            return Err(Error::Composition(
                "this build's composition mounts no technique registry, so nothing can be tried"
                    .to_string(),
            ));
        };

        std::thread::spawn(move || {
            match Self::establish(
                &registry,
                &identity,
                &candidates,
                local_port,
                options.local_addr,
                budget,
                expected_identity,
                options.punch_interval_ms,
            ) {
                Ok(link) => {
                    if Self::claim_direct(&worker_state, &worker_observer) {
                        *worker_link.lock().unwrap() = Some(Arc::new(Mutex::new(link)));
                    }
                }
                Err(message) => {
                    *worker_error.lock().unwrap() = Some(message);
                    Self::transition_if_still_punching(
                        &worker_state,
                        &worker_observer,
                        LinkState::Disconnected,
                    );
                }
            }
            // Whichever way it went, the first attempt is over and a supervisor may act.
            worker_done.store(true, Ordering::SeqCst);
        });

        Ok(Self {
            peer,
            state,
            link: link_slot,
            observer,
            last_error,
            stopped,
            initial_done,
            last_app_read_ms,
        })
    }

    /// Waits for a peer to reach this device **by ID**, publishing its addresses through a
    /// signalling server.
    ///
    /// The responding half of [`Connection::connect_by_id`], and the half that a remote-desktop
    /// product cannot do without: the machine being controlled is the one sitting still. It
    /// publishes where it can be reached and then waits.
    ///
    /// Unlike the initiating side, this end has **no expected identity to check** — by definition
    /// it does not know who will call. The handshake still guarantees that whoever arrives holds
    /// the private key for the identity it presents; deciding whether to *trust* that identity is
    /// the caller's job, and [`Connection::peer_identity`] is what it decides with. That is what
    /// "the first connection establishes trust in this key" means in practice.
    ///
    /// Returns immediately; registration, keep-alive and waiting all run in the background.
    pub fn listen_by_id(
        peer_id: impl Into<String>,
        signaling_server: SocketAddr,
        identity: &Identity,
        local_port: u16,
        options: ConnectOptions,
    ) -> Result<Self, Error> {
        let peer = PeerId::new(peer_id);
        // Same reasoning as the caller's: published coordinates must carry the port that will
        // actually be listening, or nobody can reach this machine.
        let local_port = Self::choose_local_port(local_port);
        Self::publish(peer.as_str(), signaling_server, identity, local_port)?;
        Self::start_listening(peer, identity.clone(), local_port, options, Some(signaling_server))
    }

    /// Publishes this device's addresses and keeps the registration alive.
    ///
    /// The keep-alive thread is the reason this is a separate step: a registration that is never
    /// refreshed expires, and a peer that is not registered is a peer nobody can find — a failure
    /// that would look to the user like "it just stopped working after a couple of minutes".
    fn publish(
        peer_id: &str,
        signaling_server: SocketAddr,
        identity: &Identity,
        local_port: u16,
    ) -> Result<(), Error> {
        let candidates = advertised_candidates(&local_environment(), local_port);
        Self::publish_candidates(peer_id, signaling_server, identity, candidates)
    }

    /// Publishes a specific candidate set, and keeps the registration alive.
    fn publish_candidates(
        peer_id: &str,
        signaling_server: SocketAddr,
        identity: &Identity,
        candidates: Vec<SocketAddr>,
    ) -> Result<(), Error> {
        let registration = nearlink_signaling::Registration {
            peer_id: peer_id.to_string(),
            identity: identity.public_key().to_vec(),
            candidates,
        };
        let mut client = nearlink_signaling::Client::connect(signaling_server)
            .map_err(|e| Error::Signaling(e.to_string()))?;
        client
            .register(&registration)
            .map_err(|e| Error::Signaling(e.to_string()))?;

        let peer_owned = peer_id.to_string();
        std::thread::spawn(move || loop {
            // Half the server's expiry window: one lost beat must not make this device disappear,
            // and a tighter loop would be pure traffic for no gain.
            std::thread::sleep(Duration::from_secs(40));
            match nearlink_signaling::Client::connect(signaling_server) {
                Ok(mut c) => {
                    if c.heartbeat(&peer_owned).is_err() {
                        break; // server gone; nothing useful to do from here
                    }
                }
                Err(_) => break,
            }
        });
        Ok(())
    }

    /// Binds both address families and waits for an inbound handshake.
    fn start_listening(
        peer: PeerId,
        identity: Identity,
        local_port: u16,
        options: ConnectOptions,
        signaling: Option<SocketAddr>,
    ) -> Result<Self, Error> {
        let state = Arc::new(AtomicU8::new(LinkState::Punching.to_u8()));
        let link_slot: Arc<Mutex<Option<Arc<Mutex<nearlink_engine::Link>>>>> =
            Arc::new(Mutex::new(None));
        let observer: StateObserver = Arc::new(Mutex::new(None));
        let last_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let stopped = Arc::new(AtomicBool::new(false));
        let last_app_read_ms = Arc::new(AtomicU64::new(0));

        // Probe which families are usable, then release the ports so each round can bind its own.
        // Two rounds cannot hold the same port, and holding a probe socket open would make every
        // accept fail with "address in use" -- a failure that looks like a network problem.
        let mut families = Vec::new();
        match options.local_addr {
            // Pinned: listen only there, because that is the address the peer was told about.
            Some(addr) => families.push(addr),
            None => {
                for family in [
                    std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                    std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                ] {
                    if UdpSocket::bind(SocketAddr::new(family, local_port)).is_ok() {
                        families.push(family);
                    }
                }
            }
        }
        if families.is_empty() {
            return Err(Error::LocalSocket(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "could not bind the port on IPv6 or IPv4",
            )));
        }

        // One thread per address family, each re-arming for as long as the connection lives.
        //
        // Accepting once -- which is what this did first -- makes the controlled machine a one-shot:
        // after any drop, nobody can reach it again, so a caller's reconnect finds a peer that is
        // registered, published, and silent. The machine being controlled is the one that has to sit
        // still for days, so it is also the one that must come back without anyone touching it.
        for family in families {
            let identity = identity.clone();
            let worker_state = state.clone();
            let worker_link = link_slot.clone();
            let worker_observer = observer.clone();
            let worker_error = last_error.clone();
            let worker_stopped = stopped.clone();
            let last_app_read_ms = last_app_read_ms.clone();
            let budget = options.direct_timeout;
            let policy = options.reconnect;
            let peer_id = peer.as_str().to_owned();
            let signaling = signaling;
            let mut family_round: u64 = 0;
            Self::listen_trace(0, &format!("thread for {family} starting"));
            std::thread::spawn(move || loop {
                family_round += 1;
                if worker_stopped.load(Ordering::SeqCst) {
                    return;
                }

                // A fresh socket per round: `accept` consumes the socket, and after a drop the old
                // mapping is dead anyway -- the same reason a reconnect never reuses one.
                //
                // A bind that fails is retried rather than fatal. The port can still be held by the
                // link this thread just released, if the application happens to be inside a `recv` on
                // it -- and giving up here leaves the machine permanently deaf, which is the one
                // failure a controlled machine cannot recover from on its own. That was a real bug:
                // the caller re-established once and then never again, because the listener had
                // quietly stopped re-arming.
                let socket = match UdpSocket::bind(SocketAddr::new(family, local_port)) {
                    Ok(socket) => socket,
                    Err(pinned_error) => {
                        // A pinned address can simply cease to exist: a network change, an ISP
                        // renumbering, a VPN going down. Treating that as fatal left the machine
                        // permanently deaf -- observed as thousands of rounds of failed binds while
                        // nothing was published and nobody was accepted, which is the one failure a
                        // controlled machine cannot recover from on its own.
                        //
                        // So the pinned address is a *preference*: fall back to listening on the
                        // whole family, which is what the machine can always do.
                        let fallback = SocketAddr::new(
                            if family.is_ipv6() {
                                std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
                            } else {
                                std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
                            },
                            local_port,
                        );
                        match UdpSocket::bind(fallback) {
                            Ok(socket) => {
                                Self::listen_trace(
                                    family_round,
                                    &format!(
                                        "pinned {family} unavailable ({pinned_error}); listening on all                                          addresses of that family"
                                    ),
                                );
                                socket
                            }
                            Err(fallback_error) => {
                                // Both failed: the port really is held, or the family is unusable.
                                // Worth the actual errors, which the earlier wording flattened into a
                                // misleading "port busy" and cost real debugging time.
                                Self::listen_trace(
                                    family_round,
                                    &format!(
                                        "bind failed: pinned {family} -> {pinned_error}; all-addresses                                          -> {fallback_error}"
                                    ),
                                );
                                if worker_stopped.load(Ordering::SeqCst) {
                                    return;
                                }
                                std::thread::sleep(Duration::from_millis(200));
                                continue;
                            }
                        }
                    }
                };

                // Our own coordinates, recomputed each round, and re-published when they change.
                //
                // Re-publishing only when a link *dies* is not enough, and the gap is a whole class of
                // real events: a network change alters which addresses this machine can be reached at
                // while the link is still nominally alive, or while it is retrying. The service would
                // then keep handing out coordinates that no longer exist, and callers would keep
                // punching at them. Observed on a real pair: after the far machine's public IPv6 was
                // removed, its registration still listed addresses that had ceased to exist, so a
                // later restoration of the network could not be found by anyone.
                //
                // Compared rather than re-sent on a timer: `outbound_candidates` is a routing lookup
                // and cheap, and "the set changed" is exactly the condition worth publishing.
                // Unconditional, not "only when the set changed". Comparing first was the clever
                // version and it did not fire in the field: after a network change that replaced the
                // machine's address, the service went on handing out the old one and the caller went on
                // punching at it, while the comparison saw no difference for reasons I could not
                // establish in that run. Whatever the cause, the consequence of missing a change is
                // that the machine becomes unreachable and cannot be found again -- so the check is
                // gone and the registration is refreshed every round. One registration per round is
                // cheap next to being unfindable, and it doubles as liveness for the service.
                if let Some(server) = signaling {
                    let current = advertised_candidates(&local_environment(), local_port);
                    let _ = Self::publish_candidates(&peer_id, server, &identity, current);
                }

                // Who has asked for us lately. Polled per round rather than once, because the
                // caller may have arrived a moment ago and will give up long before the next
                // registration refresh.
                let callers = match signaling {
                    Some(server) => Self::pending_callers(server, &peer_id),
                    None => Vec::new(),
                };
                if !callers.is_empty() {
                    println!(
                        "[nearlink] {} caller(s) waiting; probing so their packets can reach us",
                        callers.len()
                    );
                }
                Self::listen_trace(
                    family_round,
                    &format!("bound, {} caller(s), accepting", callers.len()),
                );

                // A short accept round so a caller arriving mid-round is noticed within seconds; the
                // handshake still completes inside the same call.
                let round = budget.min(Duration::from_secs(5));

                // The stop flag is passed down so a shutdown releases the port within a probe
                // interval: the same port is usually bound again immediately, by the same program
                // restarting, and a slow release becomes "address in use".
                let stopping = worker_stopped.clone();
                // The claim travels into the accept, not after it. The engine answers the caller
                // only after `claim` says this thread owns the session, so the other address family
                // cannot complete a handshake for a link the listener will never read: a caller
                // keeps the first handshake it completes, and answering a family that does not own
                // the session is exactly how both ends reported `Direct` with no session between
                // them. The losing thread ends its accept with `SessionClaimed` instead.
                let claim = || Self::claim_quiet(&worker_state);
                // Only undone when the answer itself could not be sent. Nothing observed the
                // `Direct` state in that window, so the reset is quiet too.
                let release = || {
                    worker_state.store(LinkState::Punching.to_u8(), Ordering::SeqCst);
                };
                let ownership = nearlink_engine::AcceptClaim { claim: &claim, release: &release };
                match nearlink_engine::Link::accept_with_probe_arbitrated(
                    socket,
                    &identity.inner,
                    round,
                    &callers,
                    &move || stopping.load(Ordering::SeqCst),
                    nearlink_engine::PUNCH_INTERVAL,
                    &ownership,
                ) {
                    Ok(link) => {
                        if worker_stopped.load(Ordering::SeqCst) {
                            // `stop` already cleared the slot; installing the claimed session now
                            // would leave a live link nobody owns. Dropping it here releases the
                            // port for the next listener.
                            release();
                            return;
                        }
                        let shared = Arc::new(Mutex::new(link));
                        // Only the thread that claimed the connection's one session may install,
                        // watch or clear the shared link slot, and now a duplicate link cannot even
                        // exist: the other family was refused before it was answered. Installing is
                        // all that is left, and `Direct` is published only after the slot holds the
                        // session, so no observer hears about a session that is not yet available.
                        *worker_link.lock().unwrap() = Some(shared.clone());
                        Self::notify_state(&worker_observer, LinkState::Direct);

                        // Hold the link until it dies. The application reads it -- that is the
                        // documented contract, and a link nobody reads stops answering -- so this
                        // thread only watches for the moment to re-arm.
                        // Watching a link is part of *managing* it, so it belongs to the
                        // reconnect policy. With reconnection switched off this end does not manage
                        // the link at all: it hands it over and stops re-arming. Watching anyway
                        // would tear down a healthy session -- a peer that has simply not answered a
                        // probe gets declared dead -- and there would be nothing to replace it with,
                        // which is worse than not watching. Found as a flake in the integration test,
                        // whose caller never reads and so never answers a ping.
                        if policy.attempts == 0 {
                            return;
                        }

                        // Checked in slices rather than in one long call: `stop` must release the
                        // socket promptly, and a single probe that sleeps the whole interval would
                        // hold it for that long after the caller asked for shutdown.
                        while !worker_stopped.load(Ordering::SeqCst) {
                            if Self::link_is_dead(&shared, &policy) {
                                break;
                            }
                            // Serviced rather than slept on, and sliced so that a stop request
                            // releases the socket promptly: the same port is normally bound again
                            // immediately by the same program restarting.
                            Self::service_if_idle(&shared, &last_app_read_ms);
                        }

                        if worker_stopped.load(Ordering::SeqCst) {
                            return;
                        }

                        // The link is gone. Say so, then go back to waiting: the peer will try
                        // again, and it must find someone listening when it does.
                        *worker_link.lock().unwrap() = None;
                        Self::publish_state(&worker_state, &worker_observer, LinkState::Punching);

                        // Refresh our registration on the way past. A registration expires, and a
                        // peer that cannot find us is unreachable however healthy our socket is.
                        if let Some(server) = signaling {
                            let _ = Self::publish(&peer_id, server, &identity, local_port);
                        }
                    }
                    Err(nearlink_engine::LinkError::SessionClaimed) => {
                        Self::listen_trace(
                            family_round,
                            &format!(
                                "another thread owns the session; the {family} accept answered nothing"
                            ),
                        );
                        // This family never owned the session, so there is nothing to release and
                        // nothing to record as a failure. It also must not re-arm immediately: the
                        // caller keeps retrying its Hello until its own budget ends, and one round
                        // per retry would bind, publish and probe for a session this family cannot
                        // own. Waiting for the owning session to end is what re-arms it at the only
                        // moment it can be useful again.
                        if policy.attempts == 0 {
                            return;
                        }
                        while worker_state.load(Ordering::SeqCst) == LinkState::Direct.to_u8()
                            && !worker_stopped.load(Ordering::SeqCst)
                        {
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        if worker_stopped.load(Ordering::SeqCst) {
                            return;
                        }
                    }
                    Err(e) => {
                        // A round that saw nobody is the normal state of a machine waiting to be
                        // called, so it is recorded and nothing else: in particular the state stays
                        // `Punching`, meaning "armed and trying".
                        //
                        // This is not cosmetic. Reporting `Disconnected` here cost a real connection:
                        // `claim_direct` only installs a link from the `Punching` state (the
                        // compare-and-swap that keeps two racing address families from both
                        // claiming one link), so a listener that had marked itself disconnected went
                        // on to complete a handshake and then throw the result away -- the caller
                        // showed `Direct` while the callee sat there having never recorded a link.
                        *worker_error.lock().unwrap() =
                            Some(format!("no peer reached us in this round ({e})"));

                        // Re-arm rather than give up: a listener that stopped after one timeout would
                        // be unreachable for the rest of its life.
                        if worker_stopped.load(Ordering::SeqCst) {
                            return;
                        }
                    }
                }
            });
        }

        Ok(Self {
            peer,
            state,
            link: link_slot,
            observer,
            last_error,
            stopped,
            // The listener has no first attempt to wait for: it accepts whenever someone arrives.
            initial_done: Arc::new(AtomicBool::new(true)),
            last_app_read_ms,
        })
    }

    /// Why the last connection attempt failed.
    ///
    /// `None` while an attempt is in progress or after one succeeded. Check it when
    /// [`Connection::state`] reports [`LinkState::Disconnected`] — otherwise the user is told
    /// only that it did not work, which is the least useful thing that can be said.
    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().unwrap().clone()
    }

    /// The peer's long-term identity, once a handshake has completed.
    ///
    /// `None` before that. This — not the address — is what identifies the peer: a caller that
    /// stores it on first connection and compares on later ones gets the property the product
    /// promises (the same peer, or a refusal). Addresses change; identities do not.
    pub fn peer_identity(&self) -> Option<[u8; 32]> {
        let guard = self.link.lock().unwrap();
        guard.as_ref().map(|link| link.lock().unwrap().peer_identity())
    }

    /// Registers an edge-triggered state observer. Replaces any previous observer.
    ///
    /// The new observer is not called for transitions that already happened — it reports what
    /// happens next. Callers that need the current state should read [`Connection::state`].
    pub fn on_state_change<F: Fn(LinkState) + Send + 'static>(&self, f: F) {
        let current = self.state();
        f(current);
        *self.observer.lock().unwrap() = Some(Box::new(f));
    }

    /// Current link state.
    pub fn state(&self) -> LinkState {
        LinkState::from_u8(self.state.load(Ordering::Relaxed))
    }

    /// Latest measurements.
    ///
    /// Before a link exists, every counter is zero and `rtt_ms` is `None` — an empty measurement,
    /// not a fabricated one.
    pub fn metrics(&self) -> LinkMetrics {
        let guard = self.link.lock().unwrap();
        let Some(link) = guard.as_ref() else {
            return LinkMetrics::default();
        };
        let link = link.lock().unwrap();
        let m = link.metrics();
        LinkMetrics {
            rtt_ms: m.rtt_ms,
            is_ipv6: m.is_ipv6,
            sent: m.sent,
            received: m.received,
            rejected: m.rejected,
        }
    }

    /// The peer this connection targets.
    pub fn peer(&self) -> &PeerId {
        &self.peer
    }

    /// Sends application data.
    pub fn send(&self, data: &[u8]) -> Result<(), Error> {
        let guard = self.link.lock().unwrap();
        let Some(link) = guard.as_ref() else {
            return Err(Error::NotConnected);
        };
        let link = link.lock().unwrap();
        link.send(data).map_err(|e| match e {
            nearlink_engine::LinkError::Io(io) if io.kind() == std::io::ErrorKind::InvalidInput => {
                Error::PayloadTooLarge
            }
            _ => Error::NotConnected,
        })
    }

    /// Receives application data, waiting at most `timeout`.
    ///
    /// This call also keeps the link alive: it answers keep-alives from the peer. A caller that
    /// stops receiving also stops answering, and the other side's round-trip measurement will
    /// time out — so a long-lived connection needs someone reading it.
    pub fn recv(&self, timeout: Duration) -> Result<Option<Vec<u8>>, Error> {
        // Noted before the read, so the supervisor yields to an application that is actively reading.
        self.last_app_read_ms.store(Self::now_ms(), Ordering::Relaxed);
        let guard = self.link.lock().unwrap();
        let Some(link) = guard.as_ref() else {
            return Err(Error::NotConnected);
        };
        let link = link.lock().unwrap();
        link.recv(timeout).map_err(|_| Error::NotConnected)
    }

    /// Sends only while the current authenticated link still belongs to `expected`.
    ///
    /// Authorization and send share the link lock: a reconnect cannot redirect a response
    /// containing files or command output to a different device between a check and a send.
    pub fn send_to_identity(&self, expected: &[u8; 32], data: &[u8]) -> Result<(), Error> {
        let guard = self.link.lock().map_err(|_| Error::NotConnected)?;
        let Some(link) = guard.as_ref() else { return Err(Error::NotConnected) };
        let link = link.lock().map_err(|_| Error::NotConnected)?;
        if &link.peer_identity() != expected {
            return Err(Error::IdentityMismatch);
        }
        link.send(data).map_err(|e| match e {
            nearlink_engine::LinkError::Io(io) if io.kind() == std::io::ErrorKind::InvalidInput => Error::PayloadTooLarge,
            _ => Error::NotConnected,
        })
    }

    /// Receives a packet together with the device key authenticated by the same link.
    ///
    /// Reading `peer_identity()` separately is insufficient for authorization: the listener
    /// may accept another peer between that read and `recv`. Both are captured under one lock.
    pub fn recv_authenticated(&self, timeout: Duration) -> Result<Option<([u8; 32], Vec<u8>)>, Error> {
        self.last_app_read_ms.store(Self::now_ms(), Ordering::Relaxed);
        let guard = self.link.lock().map_err(|_| Error::NotConnected)?;
        let Some(link) = guard.as_ref() else { return Err(Error::NotConnected) };
        let link = link.lock().map_err(|_| Error::NotConnected)?;
        let peer = link.peer_identity();
        link.recv(timeout)
            .map(|packet| packet.map(|data| (peer, data)))
            .map_err(|_| Error::NotConnected)
    }

    /// How long since anything belonging to this session arrived.
    ///
    /// Different from [`Connection::state`], and the difference is one a user notices: a link can be
    /// alive while the peer's application has stopped saying anything. A caller that needs to show
    /// "connected, but the other side is not responding" gets that from this; a caller that only had
    /// the connection state would have to claim one and lie about the other.
    ///
    /// `None` when there is no link to measure.
    pub fn idle_for(&self) -> Option<Duration> {
        let guard = self.link.lock().unwrap();
        let link = guard.as_ref()?;
        let link = link.lock().unwrap();
        Some(link.idle_for())
    }

    /// Measures round-trip time on the live path and updates [`Connection::metrics`].
    pub fn measure_rtt(&self, timeout: Duration) -> Result<Duration, Error> {
        let guard = self.link.lock().unwrap();
        let Some(link) = guard.as_ref() else {
            return Err(Error::NotConnected);
        };
        let link = link.lock().unwrap();
        link.measure_rtt(timeout).map_err(|_| Error::NotConnected)
    }

    /// Claims the link for the calling thread.
    ///
    /// Returns `false` if another listener thread — the one bound to the other address family —
    /// got there first. Two threads race for one `Connection`, and the compare-and-swap is what
    /// makes "first one wins" true rather than likely.
    fn claim_direct(state: &Arc<AtomicU8>, observer: &StateObserver) -> bool {
        if !Self::claim_quiet(state) {
            return false;
        }
        Self::notify_state(observer, LinkState::Direct);
        true
    }

    /// Moves `Punching` to `Direct` without telling the observer.
    ///
    /// The listener claims *inside* the engine's accept, before the caller is answered, so that the
    /// other address family cannot complete a handshake for the session this one owns. The observer
    /// is notified only once the winning link is installed in the slot: telling it earlier would
    /// announce a session during the window where the slot is still empty.
    fn claim_quiet(state: &Arc<AtomicU8>) -> bool {
        state
            .compare_exchange(
                LinkState::Punching.to_u8(),
                LinkState::Direct.to_u8(),
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok()
    }

    /// Reports a transition the caller has already applied to the state.
    fn notify_state(observer: &StateObserver, next: LinkState) {
        if let Some(cb) = observer.lock().unwrap().as_ref() {
            cb(next);
        }
    }

    /// Reports a failure only if nobody has claimed the link yet.
    ///
    /// Without this, the address family that nobody called would report `Disconnected` while the
    /// other family was happily connected — a race that would show up as a link randomly
    /// appearing dead.
    fn transition_if_still_punching(
        state: &Arc<AtomicU8>,
        observer: &StateObserver,
        next: LinkState,
    ) {
        if state
            .compare_exchange(
                LinkState::Punching.to_u8(),
                next.to_u8(),
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_err()
        {
            return;
        }
        if let Some(cb) = observer.lock().unwrap().as_ref() {
            cb(next);
        }
    }
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("peer", &self.peer)
            .field("state", &self.state())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;


/// Keeps this test out of the product's state directory.
///
/// Since the composition mounts a record store by default, anything that connects writes outcomes —
/// and a test that writes them where the product reads them creates **false evidence about a real
/// network**: the next diagnosis would report that `udp-punch` works on this carrier, on the
/// strength of a loopback punch between two threads. Test state goes to a scratch directory, and the
/// override is the same one an operator may use.
    fn isolate_product_state() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        std::env::set_var(
            "NEARLINK_DATA_DIR",
            std::env::temp_dir().join("nearlink-sdk-test-state"),
        );
    });
}


    #[test]
    fn connecting_without_candidates_is_refused_immediately() {
        isolate_product_state();
        // No signalling, no addresses: the engine has nowhere to punch. Refusing up front beats
        // spending the whole budget discovering it.
        let result = Connection::connect("123", &[], ConnectOptions::default());
        assert!(matches!(result, Err(Error::NoCandidates)));
    }

    #[test]
    fn an_unreachable_peer_ends_disconnected_rather_than_hanging() {
        isolate_product_state();
        // The property that matters for a UI: a failed attempt terminates.
        let candidates: Vec<SocketAddr> = vec!["127.0.0.1:9".parse().unwrap()];
        let options = ConnectOptions {
            direct_timeout: Duration::from_millis(400),
            local_port: 0,
            ..Default::default()
        };
        let conn = Connection::connect("123", &candidates, options).expect("starts");
        assert_eq!(conn.state(), LinkState::Punching, "returns immediately, still punching");

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while conn.state() != LinkState::Disconnected && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(conn.state(), LinkState::Disconnected, "must not hang in Punching");
        // Metrics stay honest: nothing was measured, so nothing is reported.
        assert_eq!(conn.metrics().rtt_ms, None);
        assert_eq!(conn.metrics().sent, 0);
    }

    #[test]
    fn a_caller_pinned_cadence_overrides_the_strategy_and_none_keeps_it() {
        isolate_product_state();
        let strategy = nearlink_strategy::StrategyParams::new();
        assert_eq!(
            attempt_params(strategy, None).punch_interval_ms,
            strategy.punch_interval_ms,
            "None must be indistinguishable from not having the option at all"
        );
        assert_eq!(attempt_params(strategy, Some(60)).punch_interval_ms, 60);
        assert_eq!(
            attempt_params(strategy, Some(1)).punch_interval_ms,
            PUNCH_INTERVAL_MIN_MS,
            "an override below the strategy layer's floor is clamped, not accepted"
        );
        assert_eq!(
            attempt_params(strategy, Some(60_000)).punch_interval_ms,
            PUNCH_INTERVAL_MAX_MS,
            "an override above the strategy layer's ceiling is clamped, not accepted"
        );
    }

    #[test]
    fn sending_before_a_link_exists_reports_not_connected() {
        isolate_product_state();
        let candidates: Vec<SocketAddr> = vec!["127.0.0.1:9".parse().unwrap()];
        let conn = Connection::connect("123", &candidates, ConnectOptions::default()).unwrap();
        assert!(matches!(conn.send(b"x"), Err(Error::NotConnected)));
        assert!(matches!(conn.recv(Duration::from_millis(10)), Err(Error::NotConnected)));
    }

    #[test]
    fn state_observer_is_called_with_the_current_state_on_registration() {
        // A caller that registers after the fact must not be left believing nothing happened.
        let candidates: Vec<SocketAddr> = vec!["127.0.0.1:9".parse().unwrap()];
        let conn = Connection::connect("123", &candidates, ConnectOptions::default()).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = seen.clone();
        conn.on_state_change(move |s| sink.lock().unwrap().push(s));
        assert_eq!(*seen.lock().unwrap(), vec![LinkState::Punching]);
    }

    #[test]
    fn state_mapping_round_trips() {
        for s in [
            LinkState::Punching,
            LinkState::Direct,
            LinkState::Relay,
            LinkState::Disconnected,
        ] {
            assert_eq!(LinkState::from_u8(s.to_u8()), s);
        }
    }

    #[test]
    fn a_second_caller_cannot_displace_the_installed_session() {
        isolate_product_state();
        // A listener that watches accepted sessions, which is the agent host's configuration
        // (ReconnectPolicy::forever with its own intervals). quick() is the same code path with a
        // short window, so the regression is visible within a second instead of five.
        let options = ConnectOptions {
            direct_timeout: Duration::from_millis(500),
            reconnect: ReconnectPolicy::quick(),
            ..Default::default()
        };
        // A concrete port: the listener has to be dialled, and a port chosen by the OS would not
        // be knowable to the caller.
        let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let listener = Connection::listen("listener", port, options.clone()).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        let first: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let caller = Connection::connect("first", &[first], options.clone()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while caller.state() != LinkState::Direct {
            assert!(Instant::now() < deadline, "the first caller never connected");
            std::thread::sleep(Duration::from_millis(10));
        }
        let listener_session = loop {
            if let Ok(session) = listener.session() {
                break session;
            }
            assert!(Instant::now() < deadline, "the listener never installed a session");
            std::thread::sleep(Duration::from_millis(10));
        };
        let caller_session = caller.session().expect("the caller has a session");
        // Answer the listener's liveness probes. A link whose application does not read stops
        // answering, and this test is about a session that is demonstrably healthy.
        let reader_session = caller_session.clone();
        let reading = Arc::new(AtomicBool::new(true));
        let reader_flag = reading.clone();
        let reader = std::thread::spawn(move || {
            while reader_flag.load(Ordering::Relaxed) {
                let _ = reader_session.recv(Duration::from_millis(20));
            }
        });

        // The second address family the listener arms. Without it the listener can only accept one
        // link at a time and the second attempt this test pins cannot arise.
        let Ok(v6) = UdpSocket::bind("[::1]:0") else {
            reading.store(false, Ordering::Relaxed);
            let _ = reader.join();
            caller.stop();
            listener.stop();
            return;
        };
        drop(v6);
        let second: SocketAddr = format!("[::1]:{port}").parse().unwrap();
        let other = Connection::connect("second", &[second], options).unwrap();
        // The listener is serving the first session, so this attempt must never be answered: an
        // answer would let the second caller complete a handshake for a link the listener will
        // never install, which is exactly the failure this arbitration exists to remove.
        let deadline = Instant::now() + Duration::from_secs(5);
        while other.state() == LinkState::Punching && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_ne!(
            other.state(),
            LinkState::Direct,
            "the listener answered a second caller while its own session was installed"
        );
        // Past the window in which the refused duplicate used to be watched and cleared: the
        // installed session must still be the listener's current one, and not merely present.
        std::thread::sleep(Duration::from_secs(2));
        assert!(
            listener.is_current_session(&listener_session),
            "a refused second link displaced the installed session"
        );
        // And the session still carries data: the assertion above is not merely about a slot.
        caller_session
            .send(b"still here")
            .expect("send on the installed session");
        let received = listener_session.recv(Duration::from_secs(2)).expect("recv");
        assert_eq!(received.as_deref(), Some(&b"still here"[..]));

        reading.store(false, Ordering::Relaxed);
        let _ = reader.join();
        caller.stop();
        other.stop();
        listener.stop();
    }
}
