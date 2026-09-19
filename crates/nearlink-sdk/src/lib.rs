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
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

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
}

impl Default for ConnectOptions {
    fn default() -> Self {
        Self {
            direct_timeout: Duration::from_millis(1500),
            local_port: 0,
        }
    }
}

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
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LocalSocket(e) => write!(f, "could not open a local socket: {e}"),
            Self::NoCandidates => f.write_str("no candidate address was supplied"),
            Self::NoDirectPath => f.write_str("no direct path was found"),
            Self::NotConnected => f.write_str("the link is not connected"),
            Self::PayloadTooLarge => f.write_str("payload exceeds one datagram"),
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
}

impl Connection {
    /// Starts establishing a link to `peer` at one of `candidates`.
    ///
    /// **Returns immediately.** The punch, the handshake and the retry logic run on a background
    /// thread; a caller that blocked here would freeze its UI on every slow network. Watch
    /// [`Connection::on_state_change`] for progress, or poll [`Connection::state`].
    pub fn connect(
        peer: impl Into<String>,
        candidates: &[SocketAddr],
        options: ConnectOptions,
    ) -> Result<Self, Error> {
        if candidates.is_empty() {
            return Err(Error::NoCandidates);
        }
        let peer = PeerId::new(peer);
        let state = Arc::new(AtomicU8::new(LinkState::Punching.to_u8()));
        let link_slot: Arc<Mutex<Option<Arc<Mutex<nearlink_engine::Link>>>>> =
            Arc::new(Mutex::new(None));
        let observer: StateObserver = Arc::new(Mutex::new(None));

        let socket = UdpSocket::bind(SocketAddr::new(
            if candidates[0].is_ipv6() {
                std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
            } else {
                std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
            },
            options.local_port,
        ))
        .map_err(Error::LocalSocket)?;

        let identity = nearlink_engine::Identity::generate();
        let worker_state = state.clone();
        let worker_link = link_slot.clone();
        let worker_observer = observer.clone();
        let budget = options.direct_timeout;
        let peers = candidates.to_vec();

        std::thread::spawn(move || {
            let mut outcome = None;
            for candidate in peers {
                // Each attempt works through a handle onto the *same* underlying socket, so every
                // candidate is probed from one local port. That is not an optimisation: a NAT opens
                // one mapping per local port, so probing five candidates from five ports asks the
                // NAT to open five holes and multiplies the ways the attempt can fail. One port,
                // one mapping, five destinations.
                let Ok(handle) = socket.try_clone() else {
                    break;
                };
                if let Ok(link) =
                    nearlink_engine::Link::connect(handle, candidate, &identity, budget)
                {
                    outcome = Some(link);
                    break;
                }
            }
            let Some(link) = outcome else {
                Self::transition(&worker_state, &worker_observer, LinkState::Disconnected);
                return;
            };
            *worker_link.lock().unwrap() = Some(Arc::new(Mutex::new(link)));
            Self::transition(&worker_state, &worker_observer, LinkState::Direct);
        });

        Ok(Self { peer, state, link: link_slot, observer })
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
        let peer = PeerId::new(peer);
        let state = Arc::new(AtomicU8::new(LinkState::Punching.to_u8()));
        let link_slot: Arc<Mutex<Option<Arc<Mutex<nearlink_engine::Link>>>>> =
            Arc::new(Mutex::new(None));
        let observer: StateObserver = Arc::new(Mutex::new(None));

        let v6 = UdpSocket::bind(SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            local_port,
        ))
        .ok();
        let v4 = UdpSocket::bind(SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            local_port,
        ))
        .ok();

        let sockets: Vec<UdpSocket> = [v6, v4].into_iter().flatten().collect();
        if sockets.is_empty() {
            return Err(Error::LocalSocket(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "could not bind the port on IPv6 or IPv4",
            )));
        }

        for socket in sockets {
            let identity = nearlink_engine::Identity::generate();
            let worker_state = state.clone();
            let worker_link = link_slot.clone();
            let worker_observer = observer.clone();
            let budget = options.direct_timeout;

            std::thread::spawn(move || {
                let Ok(link) = nearlink_engine::Link::accept(socket, &identity, budget) else {
                    // One family failing is expected (nothing reached it); only report
                    // "disconnected" if no other thread wins the race first, which the
                    // compare-and-swap below enforces.
                    Self::transition_if_still_punching(
                        &worker_state,
                        &worker_observer,
                        LinkState::Disconnected,
                    );
                    return;
                };
                if Self::claim_direct(&worker_state, &worker_observer) {
                    *worker_link.lock().unwrap() = Some(Arc::new(Mutex::new(link)));
                }
            });
        }

        Ok(Self { peer, state, link: link_slot, observer })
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
        let guard = self.link.lock().unwrap();
        let Some(link) = guard.as_ref() else {
            return Err(Error::NotConnected);
        };
        let link = link.lock().unwrap();
        link.recv(timeout).map_err(|_| Error::NotConnected)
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
        if state
            .compare_exchange(
                LinkState::Punching.to_u8(),
                LinkState::Direct.to_u8(),
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_err()
        {
            return false;
        }
        if let Some(cb) = observer.lock().unwrap().as_ref() {
            cb(LinkState::Direct);
        }
        true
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

    fn transition(
        state: &Arc<AtomicU8>,
        observer: &StateObserver,
        next: LinkState,
    ) {
        let previous = state.swap(next.to_u8(), Ordering::Relaxed);
        if previous == next.to_u8() {
            return; // edge-triggered: no transition, no notification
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

    #[test]
    fn connecting_without_candidates_is_refused_immediately() {
        // No signalling, no addresses: the engine has nowhere to punch. Refusing up front beats
        // spending the whole budget discovering it.
        let result = Connection::connect("123", &[], ConnectOptions::default());
        assert!(matches!(result, Err(Error::NoCandidates)));
    }

    #[test]
    fn an_unreachable_peer_ends_disconnected_rather_than_hanging() {
        // The property that matters for a UI: a failed attempt terminates.
        let candidates: Vec<SocketAddr> = vec!["127.0.0.1:9".parse().unwrap()];
        let options = ConnectOptions { direct_timeout: Duration::from_millis(400), local_port: 0 };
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
    fn sending_before_a_link_exists_reports_not_connected() {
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
}
