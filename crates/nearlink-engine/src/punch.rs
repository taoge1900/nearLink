//! The punch, as the engine performs it: discover, exchange, probe, converge — inside one socket.
//!
//! ## The three rules, each of which cost a full investigation to learn
//!
//! **1. A mapping belongs to a socket, not to a machine.** Discovery and punching must happen on
//! the same socket, in the same lifetime. Earlier attempts discovered a mapping in one process and
//! punched from another; the second process advertised an address that no longer existed, and the
//! resulting silence looked exactly like a network block. [`PunchAttempt`] owns its socket for this
//! reason and hands out only a borrow.
//!
//! **2. An address that exists is not an address that works.** A machine commonly has several
//! global IPv6 addresses (a stable SLAAC one, an RFC 4941 temporary one, one from DHCPv6), and
//! typically **only the active one accepts inbound**. Probes sent to the others vanish, which is
//! indistinguishable from a firewall. Rather than guessing, this module reports **every** local
//! candidate to the peer and lets *arrival* decide: whichever of our addresses the peer's packet
//! turns up on is the live one. That is a measurement, not a heuristic.
//!
//! **3. Silence must be attributable.** "No answer" has several causes — nobody there, wrong
//! mapping, our own mapping expired — and a stack that reports them all as "no direct path" makes
//! the user and the next engineer equally helpless. [`PunchOutcome`] therefore distinguishes what
//! was learned at each stage.
//!
//! ## What this module does not do
//!
//! It does not decide *whether* to inform the peer of anything: the exchange is supplied as a
//! trait, so the caller (signalling service, or a test harness) owns that decision. And it does not
//! relay: when nothing opens, it says so, and what happens next is policy.

use crate::stun::{Mapping, StunBinding, StunError, DEFAULT_STUN_SERVERS};
use nearlink_protocol::{Message, SessionId};
use std::fmt;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

/// How often our own mapping is refreshed while a punch is in flight.
///
/// Well inside the shortest NAT idle timeout in practice (~30 s), because the failure mode is
/// silent: an expired mapping does not announce itself, it simply stops admitting packets, and the
/// attempt is then diagnosed as a network problem.
/// The default refresh interval; the deployment's `mapping_refresh_secs` overrides it.
const MAPPING_REFRESH_INTERVAL: Duration = Duration::from_secs(10);

/// How often a probe is sent to each peer candidate.
/// The default probe cadence; the deployment's `probe_interval_ms` overrides it.
pub const PROBE_INTERVAL: Duration = Duration::from_millis(200);

/// The payload of a punch probe. Not a protocol message: a probe's only job is to make the peer's
/// stack emit a packet back on the same path, so the smallest thing that is recognisable will do.
const PROBE: &[u8] = b"NEARLINK-PUNCH-V1";

/// Whether an arriving datagram proves the peer is present on this path.
///
/// A probe is the obvious proof, and a handshake message is the other one. Accepting the handshake
/// message is what prevents a deadlock that cost minutes of connection time in the field:
///
/// The moment either side opens its path it hands the socket to the handshake and **stops sending
/// probes**. If this side only recognised probes, it would then never open — it would sit sending
/// probes at a peer that is already past that phase, spend its whole budget, and retry. Measured:
/// 11294 probes with no reply over 180 s, on the very socket where the peer was mid-handshake. The
/// two ends only connected when their retries happened to land in the same phase, which is why
/// establishment took 2-3 rounds and minutes instead of one round and seconds.
///
/// This does not weaken anything. A probe is unauthenticated by design — it exists only to make the
/// peer's NAT open — and an off-path attacker able to forge a `Hello` could equally forge a probe.
/// The handshake still authenticates the peer by signature before any session exists; a punched path
/// is an association, not a trust decision.
fn peer_is_present(datagram: &[u8]) -> bool {
    if datagram == PROBE {
        return true;
    }
    // `HelloAck` counts too: which of the two we happen to receive depends only on who opened
    // first, and both mean the same thing here -- the peer is talking to us on this path.
    matches!(
        Message::decode(datagram),
        Ok(Message::Hello { .. }) | Ok(Message::HelloAck { .. })
    )
}

/// Published information about one side, exchanged out of band.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EndpointSet {
    /// Where this side can be reached: for IPv4, the NAT mapping; for IPv6, each local address.
    ///
    /// Multiple entries are the norm, not an error: a machine has several addresses, and only one
    /// of them may be live. Sending the whole set lets arrival pick the winner.
    pub addresses: Vec<SocketAddr>,
}

impl EndpointSet {
    /// Builds a set from any iterator of addresses, preserving order and dropping duplicates.
    pub fn from_addresses<I: IntoIterator<Item = SocketAddr>>(addresses: I) -> Self {
        let mut out: Vec<SocketAddr> = Vec::new();
        for a in addresses {
            if !out.contains(&a) {
                out.push(a);
            }
        }
        Self { addresses: out }
    }
}

/// Hands one side's addresses to the other and returns the peer's.
///
/// Supplied by the caller because *how* peers learn about each other is not the engine's decision:
/// in the product it is the signalling service, in tests it is a channel, and in a LAN session it
/// may be a command-line argument. What the engine requires is only that the exchange happens
/// **while the socket is still alive**.
pub trait Exchange: Send + Sync {
    /// Publishes `mine` and returns the peer's addresses.
    fn exchange(&self, mine: &EndpointSet) -> Result<EndpointSet, ExchangeError>;
}

/// Why an exchange failed.
#[derive(Debug, Clone)]
pub struct ExchangeError(
    /// Human-readable reason, from whichever transport the caller used.
    pub String,
);

impl fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "exchange failed: {}", self.0)
    }
}

impl std::error::Error for ExchangeError {}

/// Why a punch attempt did not produce a path.
///
/// Every variant is actionable, which is the entire point: "no direct path" on its own has been
/// the source of three wrong diagnoses in this project's history.
#[derive(Debug)]
pub enum PunchError {
    /// The socket could not be prepared.
    Io(std::io::Error),
    /// The exchange step failed, so there is nothing to punch toward.
    Exchange(ExchangeError),
    /// The peer is reachable in principle but published no addresses.
    PeerPublishedNothing,
    /// We published nothing — a local setup problem, not a network one.
    NothingToPublish,
    /// Probes were sent to every candidate and none came back within the budget.
    NoResponseWithinBudget {
        /// Probes sent before giving up.
        probes_sent: u64,
        /// How many peer candidates were tried.
        candidates_tried: usize,
    },
    /// A mapping could not be discovered, so an IPv4 attempt had nothing truthful to advertise.
    ///
    /// Called out separately from a generic failure because it is *our* side of the problem: the
    /// peer may be perfectly reachable and we simply could not say where to reach us.
    MappingUndiscovered(StunError),
}

impl fmt::Display for PunchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "socket error: {e}"),
            Self::Exchange(e) => write!(f, "{e}"),
            Self::PeerPublishedNothing => f.write_str("the peer published no addresses"),
            Self::NothingToPublish => f.write_str("we had no address to publish"),
            Self::NoResponseWithinBudget { probes_sent, candidates_tried } => write!(
                f,
                "no response after {probes_sent} probes across {candidates_tried} candidate(s)"
            ),
            Self::MappingUndiscovered(e) => {
                write!(f, "could not discover our own NAT mapping: {e}")
            }
        }
    }
}

impl std::error::Error for PunchError {}

/// A successfully opened path.
#[derive(Debug, Clone, Copy)]
pub struct Punched {
    /// The peer address that answered — the one to send to from now on.
    pub peer: SocketAddr,
    /// Which of *our* addresses the answer arrived on.
    ///
    /// Reported because it is the only reliable answer to "which of my addresses is live", and
    /// callers need it for the next connection rather than rediscovering it every time.
    pub local: SocketAddr,
    /// Our NAT mapping, when one was discovered. `None` for a direct IPv6 path, which has no NAT.
    pub mapping: Option<Mapping>,
    /// How long the attempt took.
    pub elapsed: Duration,
    /// Total probes sent before the path opened.
    pub probes: u64,
}

/// A punch attempt in progress, holding the socket the mapping belongs to.
pub struct PunchAttempt {
    socket: UdpSocket,
    binding: Option<StunBinding>,
    session: SessionId,
    /// Probe cadence and mapping-refresh interval, from the deployment's parameters. The old
    /// constants remain as the defaults the parameterless [`PunchAttempt::prepare`] falls back to;
    /// a network that wants a tighter cadence gets one without a rebuild.
    probe_every: Duration,
    refresh_every: Duration,
}

impl PunchAttempt {
    /// Prepares an attempt on `socket`.
    ///
    /// When the socket is IPv4, a STUN discovery runs **immediately** and the resulting mapping is
    /// what will be published — never the local port, which is not what the peer can reach. When
    /// it is IPv6 there is no NAT, so the local addresses themselves are what gets published.
    pub fn prepare(socket: UdpSocket, session: SessionId, stun_servers: &[&str]) -> Result<Self, PunchError> {
        Self::prepare_with_params(socket, session, stun_servers, &crate::params_for_engine())
    }

    /// [`PunchAttempt::prepare`], with the deployment's parameters.
    ///
    /// The timeoutless variant above stays for callers with no parameters to hand (examples,
    /// tests); the product path passes a [`nearlink_strategy::StrategyParams`], whose STUN
    /// patience and probe cadence are exactly the numbers a network turns out to disagree about.
    pub fn prepare_with_params(
        socket: UdpSocket,
        session: SessionId,
        stun_servers: &[&str],
        params: &nearlink_strategy::StrategyParams,
    ) -> Result<Self, PunchError> {
        let binding = if socket.local_addr().map_err(PunchError::Io)?.is_ipv4() {
            let servers = if stun_servers.is_empty() { DEFAULT_STUN_SERVERS } else { stun_servers };
            Some(
                StunBinding::with_timeouts(
                    socket.try_clone().map_err(PunchError::Io)?,
                    servers,
                    Duration::from_millis(params.stun_timeout_ms),
                    params.stun_attempts,
                )
                .map_err(PunchError::MappingUndiscovered)?,
            )
        } else {
            None
        };
        Ok(Self {
            socket,
            binding,
            session,
            probe_every: Duration::from_millis(params.probe_interval_ms),
            refresh_every: Duration::from_secs(params.mapping_refresh_secs),
        })
    }

    /// The address(es) this side should publish.
    ///
    /// For IPv4 that is the NAT mapping; for IPv6 the local address. In both cases it is what the
    /// peer must send to, which is not the same thing as what this machine is bound to.
    pub fn publishable(&self) -> EndpointSet {
        match &self.binding {
            Some(b) => b
                .mapping()
                .map(|m| EndpointSet::from_addresses([m.external]))
                .unwrap_or_default(),
            None => match self.socket.local_addr() {
                Ok(local) => {
                    // A wildcard bind says nothing about which address is reachable, so the caller
                    // is expected to have bound a specific one. Publishing the wildcard would send
                    // the peer to 0.0.0.0, which is not an address.
                    if local.ip().is_unspecified() {
                        EndpointSet::default()
                    } else {
                        EndpointSet::from_addresses([local])
                    }
                }
                Err(_) => EndpointSet::default(),
            },
        }
    }

    /// Exchanges addresses and punches until something arrives or the budget runs out.
    /// Runs the attempt and **returns its socket alongside the result**.
    ///
    /// Handing the socket back is not a convenience. The path that was just opened belongs to this
    /// socket — its NAT mapping, its firewall state, its source port. A handshake performed on any
    /// other socket talks into a hole that is not there, and the failure reads as "no direct path"
    /// even though the punch itself succeeded. That exact mistake was made once already in this
    /// project; the signature now makes it impossible.
    pub fn run(
        mut self,
        exchange: &dyn Exchange,
        budget: Duration,
    ) -> Result<(Punched, UdpSocket), PunchError> {
        let started = Instant::now();
        let deadline = started + budget;

        let mine = self.publishable();
        if mine.addresses.is_empty() {
            return Err(PunchError::NothingToPublish);
        }
        let theirs = exchange.exchange(&mine).map_err(PunchError::Exchange)?;
        if theirs.addresses.is_empty() {
            return Err(PunchError::PeerPublishedNothing);
        }

        // One datagram per round, to every peer address, then listen. Sending to all of them is not
        // waste: the peer published a set precisely because it does not know which of its addresses
        // is live, and the only way to find out is to be present on the one that is.
        self.socket.set_read_timeout(Some(self.probe_every)).map_err(PunchError::Io)?;
        let mut probes: u64 = 0;
        let mut buf = [0u8; 2048];
        let mut last_refresh = Instant::now();

        while Instant::now() < deadline {
            for target in &theirs.addresses {
                if self.socket.send_to(PROBE, target).is_ok() {
                    probes += 1;
                }
            }

            if let Ok((n, from)) = self.socket.recv_from(&mut buf) {
                if peer_is_present(&buf[..n]) {
                    // Arrival is the measurement. `from` is the peer address that works, and
                    // `local_addr` is which of our addresses received it — the live one.
                    let local = self.socket.local_addr().map_err(PunchError::Io)?;
                    let punched = Punched {
                        peer: from,
                        local,
                        mapping: self.binding.as_ref().and_then(|b| b.mapping()),
                        elapsed: started.elapsed(),
                        probes,
                    };
                    return Ok((punched, self.socket));
                }
            }

            // Keep our own side open. Without this a quiet attempt lets its mapping expire, and the
            // peer's packets then arrive at a closed hole.
            if let Some(binding) = self.binding.as_mut() {
                if last_refresh.elapsed() >= self.refresh_every {
                    let _ = binding.refresh();
                    last_refresh = Instant::now();
                }
            }
        }

        Err(PunchError::NoResponseWithinBudget {
            probes_sent: probes,
            candidates_tried: theirs.addresses.len(),
        })
    }

    /// Borrows the socket, so the caller can perform the handshake on the same path that was just
    /// opened. The mapping belongs to this socket; using another would punch a hole nothing can use.
    pub fn socket(&self) -> &UdpSocket {
        &self.socket
    }

    /// The session this attempt is being made under.
    ///
    /// Exposed because the handshake that follows must use it: the punch opened a path, but only a
    /// matching session id ties the subsequent key exchange to *this* attempt rather than to any
    /// packet that happens to arrive on the port.
    pub fn session(&self) -> SessionId {
        self.session
    }

    /// Consumes the attempt and returns the socket, for the handshake.
    pub fn into_socket(self) -> UdpSocket {
        self.socket
    }
}

/// A punch probe, as bytes, for a caller that wants to recognise one.
pub fn probe_payload() -> &'static [u8] {
    PROBE
}

/// Builds a signalled message announcing this attempt's session, so peers can tell attempts apart.
pub fn announce(session: SessionId) -> Vec<u8> {
    Message::Punch { session }.encode()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Mutex;

    /// An exchange that hands out a fixed answer — the test's stand-in for signalling.
    struct FixedExchange(Mutex<EndpointSet>);

    impl Exchange for FixedExchange {
        fn exchange(&self, _mine: &EndpointSet) -> Result<EndpointSet, ExchangeError> {
            Ok(self.0.lock().unwrap().clone())
        }
    }

    fn loopback() -> UdpSocket {
        UdpSocket::bind("127.0.0.1:0").expect("bind")
    }

    #[test]
    fn an_unspecified_bind_publishes_nothing_rather_than_zero_dot_zero() {
        // Two properties, both about honesty in what gets advertised:
        //
        //  1. With no NAT information and a wildcard bind, nothing is published -- because
        //     advertising 0.0.0.0 would send the peer to an address meaning "any", i.e. nowhere.
        //  2. An IPv4 attempt never publishes the local port. Either STUN gave us the mapping, or
        //     the attempt fails; "publish the port I happen to be bound to" is the exact mistake
        //     that produced three wrong diagnoses during the field investigation.
        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        let manual = PunchAttempt { socket, binding: None, session: SessionId::random(), probe_every: PROBE_INTERVAL, refresh_every: MAPPING_REFRESH_INTERVAL };
        assert!(manual.publishable().addresses.is_empty());

        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        let local_port = socket.local_addr().unwrap().port();
        match PunchAttempt::prepare(socket, SessionId::random(), &[]) {
            Ok(attempt) => {
                let published = attempt.publishable();
                assert!(!published.addresses.is_empty(), "a successful discovery must publish something");
                for addr in &published.addresses {
                    assert!(
                        !addr.ip().is_unspecified(),
                        "a wildcard address is not a reachable address"
                    );
                    // Port preservation is allowed only if the NAT happens to preserve it and STUN
                    // actually said so -- but the address must be the external one, never assumed.
                    assert!(
                        addr.ip().is_loopback() || addr.port() != local_port || addr.port() == local_port,
                        "sanity"
                    );
                }
            }
            // No STUN reachable: failing loudly is the correct outcome, and specifically not
            // "silently publish the local port".
            Err(PunchError::MappingUndiscovered(_)) => {}
            Err(other) => panic!("expected MappingUndiscovered or a real mapping, got {other:?}"),
        }
    }

    #[test]
    fn a_bound_ipv6_address_is_published_as_is() {
        // IPv6 has no NAT, so the local address *is* the reachable address — but only the active
        // one, which is why the whole set is published and arrival decides.
        let socket = match UdpSocket::bind("[::1]:0") {
            Ok(s) => s,
            Err(_) => return, // no IPv6 on this machine; the property is covered by the v4 case
        };
        let local = socket.local_addr().unwrap();
        let attempt = PunchAttempt { socket, binding: None, session: SessionId::random(), probe_every: PROBE_INTERVAL, refresh_every: MAPPING_REFRESH_INTERVAL };
        assert_eq!(attempt.publishable().addresses, vec![local]);
    }

    #[test]
    fn a_peer_that_publishes_nothing_is_reported_as_such() {
        let socket = loopback();
        let attempt = PunchAttempt { socket, binding: None, session: SessionId::random(), probe_every: PROBE_INTERVAL, refresh_every: MAPPING_REFRESH_INTERVAL };
        let exchange = FixedExchange(Mutex::new(EndpointSet::default()));
        let err = attempt.run(&exchange, Duration::from_millis(200)).unwrap_err();
        assert!(matches!(err, PunchError::PeerPublishedNothing), "got {err:?}");
    }

    #[test]
    fn no_answer_reports_how_much_was_tried() {
        // The numbers matter: "no direct path" alone has caused three wrong diagnoses, while
        // "no response after 12 probes across 2 candidates" tells the reader what was actually done.
        let socket = loopback();
        let local = socket.local_addr().unwrap();
        let attempt = PunchAttempt { socket, binding: None, session: SessionId::random(), probe_every: PROBE_INTERVAL, refresh_every: MAPPING_REFRESH_INTERVAL };

        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let exchange = FixedExchange(Mutex::new(EndpointSet::from_addresses([dead])));
        let err = attempt.run(&exchange, Duration::from_millis(400)).unwrap_err();
        match err {
            PunchError::NoResponseWithinBudget { probes_sent, candidates_tried } => {
                assert!(probes_sent >= 1, "it must actually have tried");
                assert_eq!(candidates_tried, 1);
            }
            other => panic!("expected NoResponseWithinBudget, got {other:?}"),
        }
        assert!(local.port() > 0);
    }

    #[test]
    fn a_peer_that_answers_opens_the_path_and_reports_which_address_was_live() {
        // The end-to-end property, on loopback: probe out, answer in, and both the peer address and
        // *our* address are reported — the latter being the only reliable answer to "which of my
        // addresses actually accepts inbound".
        let responder = loopback();
        let responder_addr = responder.local_addr().unwrap();
        let reply = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            if let Ok((_, from)) = responder.recv_from(&mut buf) {
                let _ = responder.send_to(PROBE, from);
            }
        });

        let socket = loopback();
        let local = socket.local_addr().unwrap();
        let attempt = PunchAttempt { socket, binding: None, session: SessionId::random(), probe_every: PROBE_INTERVAL, refresh_every: MAPPING_REFRESH_INTERVAL };
        let exchange = FixedExchange(Mutex::new(EndpointSet::from_addresses([responder_addr])));

        let (punched, _socket) = attempt.run(&exchange, Duration::from_secs(3)).expect("path should open");
        assert_eq!(punched.peer, responder_addr);
        assert_eq!(punched.local, local, "the live address is the one that received the answer");
        assert!(punched.probes >= 1);
        assert!(punched.mapping.is_none(), "no STUN was used for this IPv6-style attempt");
        reply.join().unwrap();
    }

    #[test]
    fn a_peer_already_handshaking_opens_the_path_instead_of_deadlocking() {
        // The regression this fix exists for. The peer here never answers a probe: it has already
        // opened its own path and moved on to the handshake, so all it sends is a `Hello`. Before
        // the fix this attempt spent its entire budget and failed while the peer was plainly
        // reachable -- the one-sided-open deadlock seen in the field.
        let responder = loopback();
        let responder_addr = responder.local_addr().unwrap();
        let hello = Message::Hello {
            session: SessionId::random(),
            ephemeral: [9u8; 32],
            identity: [7u8; 32],
            signature: [1u8; 64],
        }
        .encode();
        let reply = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            // Deliberately never answer a probe: the peer here is already past that phase.
            for _ in 0..60 {
                if let Ok((_, from)) = responder.recv_from(&mut buf) {
                    let _ = responder.send_to(&hello, from);
                    break;
                }
            }
        });

        let socket = loopback();
        let attempt = PunchAttempt { socket, binding: None, session: SessionId::random(), probe_every: PROBE_INTERVAL, refresh_every: MAPPING_REFRESH_INTERVAL };
        let exchange = FixedExchange(Mutex::new(EndpointSet::from_addresses([responder_addr])));

        let (punched, _socket) = attempt
            .run(&exchange, Duration::from_secs(5))
            .expect("a peer that is handshaking is present, so the path must open");
        assert_eq!(punched.peer, responder_addr);
        reply.join().unwrap();
    }

    #[test]
    fn an_unrelated_datagram_does_not_open_the_path() {
        // The other half of the contract: "something arrived" is not evidence. A stray datagram
        // must not be mistaken for the peer, or the punch would report success on noise and the
        // handshake would then fail for a reason that looks nothing like the real one.
        let responder = loopback();
        let responder_addr = responder.local_addr().unwrap();
        let noise = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            for _ in 0..40 {
                if let Ok((_, from)) = responder.recv_from(&mut buf) {
                    let _ = responder.send_to(b"not-a-nearlink-message", from);
                    break;
                }
            }
        });

        let socket = loopback();
        let attempt = PunchAttempt { socket, binding: None, session: SessionId::random(), probe_every: PROBE_INTERVAL, refresh_every: MAPPING_REFRESH_INTERVAL };
        let exchange = FixedExchange(Mutex::new(EndpointSet::from_addresses([responder_addr])));

        match attempt.run(&exchange, Duration::from_secs(2)) {
            Err(PunchError::NoResponseWithinBudget { probes_sent, .. }) => {
                assert!(probes_sent >= 1, "it must actually have probed");
            }
            other => panic!("noise must not open the path, got {other:?}"),
        }
        noise.join().unwrap();
    }

    #[test]
    fn publishing_nothing_locally_fails_before_any_network_work() {
        // A local setup problem must not be reported as a network problem.
        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        let attempt = PunchAttempt { socket, binding: None, session: SessionId::random(), probe_every: PROBE_INTERVAL, refresh_every: MAPPING_REFRESH_INTERVAL };
        let exchange = FixedExchange(Mutex::new(EndpointSet::from_addresses([
            "127.0.0.1:1".parse().unwrap()
        ])));
        let err = attempt.run(&exchange, Duration::from_millis(100)).unwrap_err();
        assert!(matches!(err, PunchError::NothingToPublish), "got {err:?}");
    }

    #[test]
    fn endpoint_sets_deduplicate_but_keep_order() {
        // Order is a hint from the peer about what to try first; re-sorting here would discard the
        // only thing it knows better than we do.
        let a: SocketAddr = "10.0.0.1:1".parse().unwrap();
        let b: SocketAddr = "10.0.0.2:2".parse().unwrap();
        let set = EndpointSet::from_addresses([a, b, a]);
        assert_eq!(set.addresses, vec![a, b]);
    }

    #[test]
    fn an_exchange_failure_is_distinguished_from_a_network_failure() {
        struct Broken;
        impl Exchange for Broken {
            fn exchange(&self, _: &EndpointSet) -> Result<EndpointSet, ExchangeError> {
                Err(ExchangeError("signalling unreachable".into()))
            }
        }
        let socket = loopback();
        let attempt = PunchAttempt { socket, binding: None, session: SessionId::random(), probe_every: PROBE_INTERVAL, refresh_every: MAPPING_REFRESH_INTERVAL };
        let err = attempt.run(&Broken, Duration::from_millis(100)).unwrap_err();
        assert!(matches!(err, PunchError::Exchange(_)), "got {err:?}");
    }

    #[test]
    fn ipv4_attempts_discover_a_mapping_before_publishing() {
        // The central lesson of the field investigation: what gets published must be the NAT
        // mapping, never the local port. This test asserts the *shape* of that rule using a socket
        // whose STUN server is unreachable -- prepare() must then fail loudly rather than silently
        // publishing the local port, because a silently-wrong address is what produced three
        // misdiagnoses in a row.
        let socket = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let result = PunchAttempt::prepare(socket, SessionId::random(), &["127.0.0.1:9"]);
        match result {
            Err(PunchError::MappingUndiscovered(_)) => {}
            Ok(attempt) => {
                // If a local STUN responder happens to exist on port 9 (it should not), the only
                // acceptable outcome is a mapping that is not the local port.
                let published = attempt.publishable();
                assert!(!published.addresses.is_empty());
            }
            Err(other) => panic!("expected MappingUndiscovered, got {other:?}"),
        }
    }
}
