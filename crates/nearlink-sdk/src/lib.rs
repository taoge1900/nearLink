//! # NearLink SDK
//!
//! The **open shell** around the NearLink connection engine: a thin, stable API that lets an
//! application ask for a direct link between two peers without knowing anything about how that
//! link is established.
//!
//! ## What lives here, and what does not
//!
//! This crate is deliberately hollow. Per the project's open-core split
//! (`NearLink战略蓝图.md` §6), the punching core — the algorithm that decides which candidate
//! pairs to race, when to give up on symmetric NAT, and how to adapt to a specific carrier's
//! firewall — ships as a **closed-source binary** (`nearlink-core`). This crate defines the
//! *shape* of the API and the *semantics* a caller can rely on; the engine is plugged in behind
//! it.
//!
//! Read this as an interface contract, not an implementation. Anything marked `todo!()` below is
//! a deliberate hole awaiting the engine binding.
//!
//! ## The three calls
//!
//! ```no_run
//! use nearlink_sdk::{ConnectOptions, Connection, LinkMetrics, LinkState};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // 1. Ask for a link. Returns as soon as the attempt starts, not when it succeeds:
//! //    a caller that blocks here would freeze its UI on every slow network.
//! let conn = Connection::connect("123456789", ConnectOptions::default())?;
//!
//! // 2. Observe state transitions (punching / direct / relay / disconnected).
//! conn.on_state_change(|state: LinkState| {
//!     println!("link is now {state:?}");
//! });
//!
//! // 3. Read live metrics. Cheap, non-blocking, safe to poll from a UI timer.
//! let metrics: LinkMetrics = conn.metrics();
//! # Ok(())
//! # }
//! ```
//!
//! ## Semantics a caller may depend on
//!
//! - **Direct first, relay last.** A relayed link is a degraded outcome, not a failure. Callers
//!   should treat `LinkState::Relay` as "connected, but the network refused a direct path" and
//!   surface it to the user only as a quality note — never as an error dialog.
//! - **Candidate addresses are gate-checked before they are advertised.** An address is only a
//!   candidate once a real UDP round-trip has proven it usable. A machine that merely *has* a
//!   global IPv6 address does not thereby have a usable one.
//! - **State changes are edge-triggered.** `on_state_change` fires on transitions, not on a
//!   timer; a caller that needs a heartbeat should poll [`Connection::metrics`] instead.
//! - **No data is sent anywhere but the peer.** Diagnostics exist (see `nearlink-mcp`), but they
//!   describe *network conditions*, never user content — see `PRIVACY.md`.

#![deny(missing_docs)]

use std::fmt;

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

/// How the caller wants the link established.
///
/// Defaults are the conservative, user-invisible choice: allow everything, prefer direct, never
/// block on a relay decision.
#[derive(Debug, Clone, Default)]
pub struct ConnectOptions {
    /// Permit falling back to a relay when no direct path can be found.
    ///
    /// `false` means "fail rather than relay" — appropriate for a caller whose whole reason for
    /// using NearLink is that data must not pass a third party.
    pub allow_relay: bool,
    /// Give up on the direct attempt after this many milliseconds and report `Relay` or `Failed`.
    ///
    /// `None` uses the engine's own budget.
    pub direct_timeout_ms: Option<u64>,
}

/// Where the link currently is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    /// Racing candidate address pairs. May still end in `Direct`, `Relay`, or `Failed`.
    Punching,
    /// A direct peer-to-peer path won the race. This is the outcome the engine optimises for.
    Direct,
    /// No direct path was reachable; traffic is being forwarded.
    Relay,
    /// The link is gone and will not recover without a new call to [`Connection::connect`].
    Disconnected,
}

/// Live measurements for a link.
///
/// All fields describe the **network path**, never the traffic on it.
#[derive(Debug, Clone, Copy, Default)]
pub struct LinkMetrics {
    /// Round-trip time in milliseconds, as measured on the live path.
    pub rtt_ms: u32,
    /// Loss rate over the recent window, in parts per thousand.
    pub loss_permille: u16,
    /// Which address family the winning path uses, if it is a direct one.
    pub direct_family: Option<AddressFamily>,
}

/// The address family of a direct path.
///
/// Note for UI authors: these names must not reach the user. Product copy says "direct"; the
/// family is diagnostic detail (规格书 §9 红线 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressFamily {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

/// A live link to one peer.
pub struct Connection {
    peer: PeerId,
}

impl Connection {
    /// Starts establishing a link to `peer`.
    ///
    /// Returns immediately: the punch is asynchronous, and a caller that blocks here would
    /// freeze its UI on every slow network. Watch [`Connection::on_state_change`] for progress.
    pub fn connect(peer: impl Into<String>, _options: ConnectOptions) -> Result<Self, Error> {
        Ok(Self { peer: PeerId::new(peer) })
    }

    /// The peer this connection targets.
    pub fn peer(&self) -> &PeerId {
        &self.peer
    }

    /// Registers an edge-triggered state observer. Replaces any previous observer.
    ///
    /// `todo!()`: the engine binding is the closed-source core's job. The signature is the
    /// contract — keep it stable; SDK consumers are compiled against it.
    pub fn on_state_change<F: Fn(LinkState) + Send + 'static>(&self, _f: F) {
        todo!("wired up by the nearlink-core engine binding")
    }

    /// Current link state.
    pub fn state(&self) -> LinkState {
        LinkState::Disconnected
    }

    /// Latest measurements. Cheap and non-blocking; safe to poll from a UI timer.
    pub fn metrics(&self) -> LinkMetrics {
        todo!("wired up by the nearlink-core engine binding")
    }
}

/// Errors a caller must be able to distinguish.
#[derive(Debug)]
pub enum Error {
    /// The peer is not registered with the signalling service.
    PeerNotFound,
    /// No direct path could be found and relaying was not permitted.
    NoDirectPath,
    /// The engine itself is unavailable (missing or failed to load the core binary).
    EngineUnavailable,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PeerNotFound => f.write_str("peer not found"),
            Self::NoDirectPath => f.write_str("no direct path available"),
            Self::EngineUnavailable => f.write_str("connection engine unavailable"),
        }
    }
}

impl std::error::Error for Error {}
