//! # nearlink-engine
//!
//! The connection engine: it takes a peer's candidate addresses and produces a working, encrypted
//! link — or an honest failure.
//!
//! This is the part of NearLink that the product actually depends on. Everything else in this
//! repository (the SDK shell, the MCP adapter, the diagnosis API) exists to *reach* this crate or
//! to explain it; none of them can connect anything on their own.
//!
//! ## What it does, in order
//!
//! 1. **Punch.** Send outbound UDP probes on a cadence until something comes back. Both sides
//!    probing is what opens the hole; neither side needs to know the other's clock.
//! 2. **Handshake.** Exchange public keys and derive a session key with X25519, mixing the session
//!    id in so that two sessions never share a keystream.
//! 3. **Carry data.** Authenticated, encrypted datagrams with a counter-derived nonce.
//!
//! ## What it deliberately does not do
//!
//! - **No relaying.** A relayed link is the product's floor, not the engine's job; when no direct
//!   path exists this returns [`LinkError::NoPathWithinBudget`] and the caller decides.
//! - **No signalling.** Finding a peer's candidates is the signalling service's business. The
//!   engine is handed addresses and asks no questions about where they came from — which is also
//!   why it cannot be the place where "is this candidate trustworthy" is decided.
//! - **No fragmentation.** See [`nearlink_protocol::MAX_PAYLOAD`].
//! - **No background thread.** [`Link`] is driven by its caller: keep-alives are answered inside
//!   `recv`, so a peer that stops reading also stops answering, and the other side's round-trip
//!   measurement times out. Callers (and the SDK, which wraps a link in a thread) are expected to
//!   keep reading. This is a deliberate choice not to hide a thread inside the library: a thread
//!   the caller cannot see is a thread the caller cannot stop.
//!
//! ## Verification
//!
//! The crate's tests establish two independent sockets, punch through, handshake, and exchange
//! encrypted payloads on loopback. That is the honest statement of what has been verified: the
//! logic is exercised end to end, on **loopback** — real NAT traversal needs two machines behind
//! different NATs, which this machine does not have. Loopback proves the state machine, the
//! handshake and the encryption; it cannot prove the punching *strategy*, because loopback has no
//! NAT to traverse.
//!
//! ## Forward secrecy: not yet
//!
//! The handshake uses long-term keys (static ECDH), so a later key compromise would decrypt
//! recorded traffic. See [`crypto`] for why, and for what it would take to fix.

#![deny(missing_docs)]

pub mod builtin;
pub mod candidates;
pub mod crypto;
pub mod link;
pub mod plugins;
pub mod punch;
pub mod registry;
pub mod stun;

pub use builtin::{RouteProbePlugin, UdpPunchPlugin};
pub use nearlink_plugin_abi::{NetworkEnvironment, PluginId, PluginKind};
pub use nearlink_protocol::{Message, SessionId};
pub use punch::{EndpointSet, Exchange, ExchangeError, PunchAttempt, PunchError, Punched};
pub use stun::{Mapping, StunBinding, StunError, DEFAULT_STUN_SERVERS};
pub use candidates::{outbound_candidates, with_port};
pub use plugins::{
    build as build_plugins, catalogue_names, default_plugins, Refusal as CompositionRefusal,
    Technique, TechniquePlugin, RECORDS, RECORDS_PLUGIN, TECHNIQUES, TECHNIQUES_PLUGIN,
};
pub use registry::{race_punchers, PluginRegistry, PluginReport};
pub use crypto::{content_digest, CryptoError, EphemeralKey, Identity, SessionKey, SharedSecret};
pub use link::{
    order_candidates, AcceptClaim, Link, LinkError, LinkMetrics, LinkState, PUNCH_INTERVAL,
};

/// The engine-wide default parameters, resolved against this machine's adaptation layers.
///
/// A small bridge with a narrow job: engine internals that cannot be handed a
/// [`nearlink_strategy::StrategyParams`] by their caller (the parameterless `prepare`, mostly used
/// by examples and tests) still get this machine's tuned numbers instead of the compiled-in
/// defaults. Resolution is the strategy layer's; the engine only asks.
pub fn params_for_engine() -> nearlink_strategy::StrategyParams {
    use std::sync::OnceLock;
    static PARAMS: OnceLock<nearlink_strategy::StrategyParams> = OnceLock::new();
    *PARAMS.get_or_init(|| {
        // No environment here to resolve against — the engine's view is the tuned defaults. The
        // per-attempt resolution (connection paths) carries the environment match; this is the
        // fallback for callers that never said.
        let base = nearlink_strategy::StrategyParams::default();
        match nearlink_strategy::load_layers(&nearlink_strategy::layers_dir()) {
            loaded => {
                let now = nearlink_strategy::now_iso8601();
                let env = nearlink_strategy::environment(Vec::new(), false, None);
                nearlink_strategy::resolve(&base, &loaded.layers, &env, &now).params
            }
        }
    })
}

/// The engine's own connection budget.
///
/// Shorter than the product's connection-time red line (P50 ≤ 2 s, `规格书` §4.2) on purpose: the
/// budget covers only the punch and handshake, and whatever time is left belongs to the candidate
/// sweep and to the UI. An engine that consumed the whole budget would leave nothing for the parts
/// that make the wait feel short.
pub const DEFAULT_CONNECT_BUDGET: std::time::Duration = std::time::Duration::from_millis(1500);
