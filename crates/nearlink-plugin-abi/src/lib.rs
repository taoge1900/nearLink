//! # nearlink-plugin-abi
//!
//! Every way of getting two peers connected is a **plugin**. Nothing is built in.
//!
//! ## Why
//!
//! The blueprint (§4) states the requirement in the user's own words:
//!
//! > 每一种手段都是一个工具，应该是插件式的，后续还会发明更多手段，能够不断下载安装或更多有用插件或
//! > 拔掉无效旧插件，IPv6直连的成功率不断提升，不断进化。
//!
//! *(Every technique is a tool and should be pluggable — more techniques will be invented, and
//! useful plugins must be installable while ineffective old ones get pulled out, so that the
//! direct-connection rate keeps climbing.)*
//!
//! The reasoning behind it is not architectural fashion. Network conditions are a fragmented
//! jungle: carriers change policy, optical modems ship with new firmware, a campus firewall that
//! worked last term now blocks what it used to pass. **No single algorithm covers that** — which
//! means the ability to add, test, retire and re-add techniques is not a nice-to-have but the
//! mechanism by which the product improves at all. A hard-coded punch that works on 60% of
//! networks and cannot be improved without shipping a new binary is a dead end dressed as
//! simplicity.
//!
//! ## The shape of a plugin
//!
//! The ABI is built around one question: **what is the minimum a technique needs in order to
//! try, and the minimum it is allowed to report?** That minimum is:
//!
//! | Stage | Call | Why it exists |
//! |---|---|---|
//! | Recognise | [`PunchPlugin::fingerprint`] | "This network looks like the one where I work" — so candidates and tricks can be chosen per environment rather than uniformly |
//! | Offer | [`PunchPlugin::candidates`] | Places this technique believes the peer can be reached |
//! | Try | [`PunchPlugin::punch`] | Actually attempt it |
//! | Learn | [`PunchPlugin::on_success`] / [`PunchPlugin::on_failure`] | So the registry can keep what works and retire what does not |
//!
//! ## Sandboxing: what a plugin cannot do
//!
//! Three constraints, from the blueprint's security section, and they are properties of the *type*
//! rather than rules a plugin is asked to follow:
//!
//! 1. **No filesystem access.** Nothing in this ABI hands a plugin a path, a file handle, or a
//!    directory listing. There is no API to abuse because there is no API.
//! 2. **No arbitrary network egress.** A plugin is given a socket that is already bound and — in
//!    the interesting cases — already connected to a specific peer. It cannot dial a third party,
//!    because it has nothing to dial with. (This is why [`PunchContext`] carries a socket rather
//!    than an address: the sandbox is in the shape of the argument.)
//! 3. **No authority over the result.** A plugin reports candidates and outcomes. It cannot mark a
//!    link established — only the handshake does that, and the handshake is not pluggable. A
//!    malicious plugin can waste an attempt; it cannot hand a session to the wrong peer.
//!
//! The remaining gap, stated rather than implied: this is an in-process ABI, so a plugin written
//! against it is trusted code with the privileges of the process. The blueprint's answer —
//! **signature verification plus a WASM sandbox** — is the destination, and the ABI is shaped to
//! survive that move: no borrowed references escape a call, outcomes are plain data, and nothing
//! here assumes shared memory. What is missing is the loader, not the interface.
//!
//! ## What is deliberately *not* pluggable
//!
//! The handshake, the encryption and the link state machine. A plugin decides *where to try*; it
//! does not decide *whether a peer is authentic*. That boundary is what keeps "install a plugin
//! from a community forum" from meaning "let a stranger into every session".

#![deny(missing_docs)]

use nearlink_protocol::Candidate;
use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

/// Identifies a plugin across versions.
///
/// The version is part of the identity, not metadata beside it: an operator retiring
/// `fujian-mobile-v6` because it stopped working must be able to retire *that version*, and a
/// silent in-place upgrade would make the retirement decision meaningless.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PluginId {
    /// Stable machine name, e.g. `udp-punch` or `hunan-unicom-v6`.
    pub name: String,
    /// Semantic version of this plugin.
    pub version: String,
}

impl PluginId {
    /// Builds an id.
    pub fn new(name: impl Into<String>, version: impl Into<String>) -> Self {
        Self { name: name.into(), version: version.into() }
    }
}

impl fmt::Display for PluginId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.name, self.version)
    }
}

/// What a plugin contributes.
///
/// Declared rather than inferred, because the registry makes decisions with it: a fingerprint-only
/// plugin that fails is not evidence against a punching technique, and lumping the two together
/// would let a bad fingerprint plugin get a good punch plugin disabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginKind {
    /// Produces candidate addresses (route probing, STUN, UPnP mappings, manual configuration).
    CandidateSource,
    /// Attempts to open a path to a peer.
    Puncher,
    /// Classifies the network environment.
    Fingerprint,
    /// Forwards encrypted traffic when no direct path exists.
    Relay,
}

/// What a plugin observes about the network it is running on.
///
/// Passed to [`PunchPlugin::fingerprint`] and [`PunchPlugin::candidates`]. Contains only what a
/// network observer can see — no user data, no session content. A plugin that wanted to look at
/// traffic would find nothing here to look at.
#[derive(Debug, Clone, Default)]
pub struct NetworkEnvironment {
    /// Addresses this machine would use to reach the outside world, per family.
    pub local_addresses: Vec<SocketAddr>,
    /// Whether a globally routable IPv6 address is present *and proven usable* — not merely
    /// configured. A machine having an address is not evidence it can use it.
    pub ipv6_usable: bool,
    /// Carrier name, if resolved. `None` means unknown, never guessed.
    pub isp: Option<String>,
}

/// What a plugin learns from an attempt.
#[derive(Debug, Clone)]
pub struct PunchResult {
    /// Which plugin produced this result.
    pub plugin: PluginId,
    /// The address that worked, if one did.
    pub working_candidate: Option<SocketAddr>,
    /// How long the technique took. Used to prefer fast techniques among successful ones — a
    /// technique that works in 50 ms is not equivalent to one that works in 3 s.
    pub elapsed: Duration,
}

/// Why a technique failed.
///
/// Kept structured rather than a string, because the registry acts on the difference: "no response
/// from any candidate" means this network may not suit the technique, while "malformed peer
/// coordinates" is a bug in the plugin and should not be charged against the network at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureReason {
    /// Every candidate was tried and none answered. The ordinary outcome on a hostile network.
    NoResponse,
    /// The technique's assumptions do not hold here (e.g. a protocol the local router does not
    /// implement). Not the plugin's fault, not the network's fault — a mismatch.
    Unsupported,
    /// The plugin misbehaved: it returned something malformed or contradicted the ABI.
    ///
    /// Counted separately and weighted heavily: a plugin with a bug that keeps failing looks
    /// exactly like a plugin whose network stopped working, and retiring the wrong one is how a
    /// working technique disappears.
    PluginError,
}

/// How a plugin's output is treated by the caller.
///
/// Every call returns this rather than being `Result`-typed on purpose: **a plugin failing is
/// normal, not exceptional**. Most techniques fail most of the time on most networks; making that
/// an error would force callers to write error handling for the expected path, and the expected
/// path is "that one did not work, try the others".
pub enum PluginOutput<T> {
    /// The plugin produced something.
    Produced(T),
    /// The plugin declined or failed. The reason is recorded against it.
    Declined(FailureReason),
    /// The plugin is not applicable to this environment; not counted against it.
    NotApplicable,
}

/// A socket handed to a plugin for one punch attempt.
///
/// This is the sandbox, expressed as a type. A plugin receives a socket that is **already bound**
/// and carries an **allow-list of destinations** — the candidates the registry is willing to have
/// probed. Sending anywhere else is refused by this type, not by a rule the plugin is asked to
/// observe.
///
/// The distinction matters because a punching technique legitimately needs to try several
/// addresses (that is what a candidate sweep *is*), so "one fixed peer" would have been too strict
/// to be useful, while "any address" would have made the plugin system a remote-code-execution
/// primitive with extra steps. An allow-list is the smallest permission that still allows the job.
pub struct PunchSocket {
    socket: std::net::UdpSocket,
    allowed: Vec<SocketAddr>,
}

impl PunchSocket {
    /// Wraps a socket, permitting it to reach exactly `allowed`.
    pub fn new(socket: std::net::UdpSocket, allowed: Vec<SocketAddr>) -> Self {
        Self { socket, allowed }
    }

    /// The destinations this socket is permitted to reach.
    pub fn allowed(&self) -> &[SocketAddr] {
        &self.allowed
    }

    /// Sends one datagram to a permitted candidate.
    ///
    /// Returns [`std::io::ErrorKind::PermissionDenied`] for an address outside the allow-list.
    /// That refusal is the sandbox doing its job, and a plugin should treat it as a programming
    /// error rather than a network condition.
    pub fn send_to(&self, target: SocketAddr, payload: &[u8]) -> std::io::Result<usize> {
        if !self.allowed.contains(&target) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("this socket may only reach {:?}, not {target}", self.allowed),
            ));
        }
        self.socket.send_to(payload, target)
    }

    /// Receives one datagram, or `None` on timeout.
    ///
    /// Returns the sender, because a sweep needs to know *which* candidate answered — that is the
    /// entire result of a successful punch.
    pub fn recv(&self, timeout: Duration) -> std::io::Result<Option<(Vec<u8>, SocketAddr)>> {
        self.socket.set_read_timeout(Some(timeout))?;
        let mut buf = [0u8; 2048];
        match self.socket.recv_from(&mut buf) {
            Ok((n, from)) => Ok(Some((buf[..n].to_vec(), from))),
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                Ok(None)
            }
            // An ICMP port-unreachable surfaces here on Windows; a dead candidate is an ordinary
            // outcome of a sweep, not an error worth propagating.
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => Ok(None),
            Err(e) => Err(e),
        }
    }
}

/// What [`PunchPlugin::punch`] is given.
pub struct PunchContext<'a> {
    /// A socket that can only reach the peer's candidates.
    pub socket: &'a PunchSocket,
    /// The peer's published candidates, in the order the registry suggests.
    pub peer_candidates: &'a [Candidate],
    /// How long this attempt may take.
    pub budget: Duration,
    /// How often to repeat the probe inside this attempt.
    ///
    /// In the context rather than read from [`PUNCH_INTERVAL_MS`], because the cadence is the first
    /// thing a network turns out to disagree about: a middlebox that rate-limits bursts wants a
    /// slower cadence, a carrier that drops the first packet of a burst wants a tighter one, and a
    /// technique that could only be tuned by rebuilding the binary cannot be tuned at all. The
    /// constant remains as the default the context is built with.
    pub punch_interval: Duration,
    /// The session being attempted.
    ///
    /// Given to plugins because a punch probe must identify which attempt it belongs to — a stale
    /// probe from a previous attempt arriving at the same port is otherwise indistinguishable from
    /// a live one, and joining the wrong session is worse than failing to join any.
    pub session: nearlink_protocol::SessionId,
}

/// Everything a punching technique must implement.
///
/// Deliberately one trait rather than four: a technique that can find candidates but not use them,
/// or use them but never learn from the outcome, is not a technique — and splitting the trait would
/// let such a half-plugin exist and be registered.
pub trait PunchPlugin: Send + Sync {
    /// Identifies this plugin.
    fn id(&self) -> PluginId;

    /// What this plugin contributes. Used by the registry to attribute failures correctly.
    fn kind(&self) -> PluginKind;

    /// Recognises environments this plugin is built for.
    ///
    /// Returning `NotApplicable` is the *normal* answer for most plugins most of the time, and is
    /// how a technique stays out of the way on networks it was not written for: an IPv6-only
    /// technique on an IPv4-only network should decline, not fail. Declining costs nothing;
    /// failing costs the plugin's reputation with the registry.
    fn fingerprint(&self, _env: &NetworkEnvironment) -> PluginOutput<()> {
        PluginOutput::Produced(()) // by default, every plugin is willing to try
    }

    /// Offers address candidates.
    ///
    /// The registry merges these with other plugins'. An empty list is fine — many punchers have
    /// nothing to add and simply try whatever they are given.
    fn candidates(&self, _env: &NetworkEnvironment) -> Vec<Candidate> {
        Vec::new()
    }

    /// Attempts to open a path.
    ///
    /// **Synchronous and budget-bounded**: the registry runs plugins concurrently on their own
    /// threads, so a plugin that returns late does not hold up the others — but a plugin that
    /// ignores its budget and blocks forever leaks a thread per attempt. The budget is a contract.
    fn punch(&self, ctx: &PunchContext<'_>) -> PluginOutput<SocketAddr>;

    /// Called when this plugin's attempt succeeded.
    ///
    /// The plugin is told, because a technique that cannot observe its own successes cannot
    /// improve — and because "record the fingerprint of networks where I work" is the entire
    /// mechanism behind the community's shared knowledge.
    fn on_success(&self, _result: &PunchResult) {}

    /// Called when this plugin's attempt failed.
    fn on_failure(&self, _reason: FailureReason) {}
}

/// How often a punch plugin should repeat its probe, in milliseconds.
///
/// 150 ms is the staggering the product spec sets for candidate pairing: fast enough that a full
/// sweep of several candidates fits inside the connection budget, slow enough not to look like a
/// flood to a middlebox. Exposed in the ABI rather than left to each plugin, so that two punchers
/// racing the same peer do not interfere with each other's timing.
///
/// This is the **default**. What a plugin actually uses is [`PunchContext::punch_interval`], which
/// the registry fills in from the deployment's strategy parameters — otherwise the cadence could
/// only be changed by rebuilding, which for the number a network most often disagrees about is the
/// same as not being changeable.
pub const PUNCH_INTERVAL_MS: u64 = 150;

/// A plugin's track record.
///
/// This is how a technique gets retired without anyone deciding to retire it: repeated failure on
/// the same machine is evidence that it does not work there, and the product's promise is that an
/// ineffective plugin gets pulled out rather than left in to slow every attempt down.
#[derive(Debug, Clone, Default)]
pub struct Health {
    /// Consecutive failures. Reset by a success — a technique that works sometimes is not broken,
    /// it is conditional, and disabling it on a total-count basis would retire exactly the
    /// techniques suited to difficult networks.
    pub consecutive_failures: u32,
    /// Total successes, for reporting.
    pub successes: u64,
    /// Total failures, for reporting.
    pub failures: u64,
}

/// How many consecutive failures before a puncher is taken out of rotation.
///
/// Twelve is a judgement, not a derivation: enough that a genuinely intermittent technique (a
/// carrier that changes behaviour by time of day) is not retired during a bad afternoon, few
/// enough that a broken one stops costing every connection attempt. The number is exposed so an
/// operator can argue with it.
pub const FAILURES_BEFORE_DISABLE: u32 = 12;

impl Health {
    /// Records an attempt's outcome.
    pub fn record(&mut self, success: bool) {
        if success {
            self.successes += 1;
            self.consecutive_failures = 0;
        } else {
            self.failures += 1;
            self.consecutive_failures += 1;
        }
    }

    /// Whether this plugin should be skipped.
    ///
    /// A plugin with no successes *and* no failures is not disabled: it has simply never run.
    /// Disabling on a zero-sample basis is how a fresh, potentially useful plugin never gets a
    /// chance — the most common way a plugin system quietly stops evolving.
    pub fn is_disabled(&self) -> bool {
        self.consecutive_failures >= FAILURES_BEFORE_DISABLE
    }

    /// Success rate, or `None` when the plugin has never run.
    pub fn success_rate(&self) -> Option<f64> {
        let total = self.successes + self.failures;
        if total == 0 {
            return None;
        }
        Some(self.successes as f64 / total as f64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fresh_plugin_is_not_disabled_for_having_no_history() {
        // The way a plugin system quietly stops evolving: new plugins retire themselves before
        // they are ever tried.
        let health = Health::default();
        assert!(!health.is_disabled());
        assert_eq!(health.success_rate(), None);
    }

    #[test]
    fn repeated_failure_disables_and_a_success_re_enables() {
        let mut health = Health::default();
        for _ in 0..FAILURES_BEFORE_DISABLE {
            health.record(false);
        }
        assert!(health.is_disabled());

        health.record(true);
        assert!(!health.is_disabled(), "a technique that works sometimes is conditional, not broken");
        assert_eq!(health.consecutive_failures, 0);
    }

    #[test]
    fn plugin_errors_and_network_failures_are_distinguishable() {
        // The registry weighs these differently: a plugin that misbehaves should be retired faster
        // than one whose network stopped cooperating, or a bug looks like a bad network and the
        // wrong plugin gets pulled.
        assert_ne!(FailureReason::PluginError, FailureReason::NoResponse);
        assert_ne!(FailureReason::Unsupported, FailureReason::NoResponse);
    }

    #[test]
    fn the_socket_refuses_destinations_outside_its_allow_list() {
        // The sandbox as a property of the type. Without this, a plugin is arbitrary network
        // egress with a friendly name.
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let allowed: SocketAddr = "127.0.0.1:21118".parse().unwrap();
        let outside: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let punch_socket = PunchSocket::new(socket, vec![allowed]);

        assert_eq!(punch_socket.allowed(), &[allowed]);
        assert!(punch_socket.send_to(allowed, b"probe").is_ok());
        let refused = punch_socket.send_to(outside, b"probe").unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
    }
}
