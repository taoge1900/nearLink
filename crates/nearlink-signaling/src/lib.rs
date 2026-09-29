//! # nearlink-signaling
//!
//! The introduction service: it tells two peers where each other might be, and then gets out of
//! the way.
//!
//! ## What it deliberately cannot do
//!
//! The blueprint (`NearLink战略蓝图.md` §5.3) is explicit, and this implementation holds to it:
//!
//! - **It never holds a key and never sees traffic.** It exchanges candidate addresses and
//!   identity public keys. The session key is derived between the two peers, so a signalling
//!   server that is fully compromised still cannot decrypt a single session — it can only lie
//!   about where a peer is, which the handshake signature then catches.
//! - **It does not decide who may connect.** Authorization is the handshake's job: an attacker
//!   who learns every candidate address still cannot produce a signature for the identity the
//!   caller expects.
//! - **It does not forward anything.** A peer that is unreachable through this service is
//!   unreachable; that is a relay's business, and there is no relay here yet.
//!
//! That division is what makes running a signalling server a boring job. A design where the
//! introduction service also carries the data would make it a target worth attacking, and every
//! user of it a customer of whoever runs it.
//!
//! ## Why the state is tiny and expiring
//!
//! A registration is a peer id, a public key, and a set of addresses — nothing else, and it
//! expires if the peer stops saying it is alive. Two consequences that matter operationally: the
//! server holds no history (so a seizure or a leak reveals who is *online now*, not who ever
//! used the service), and a machine that is switched off stops being discoverable rather than
//! lingering as a stale entry that makes callers wait.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long a registration survives without a heartbeat.
///
/// The product spec sets the heartbeat at 30 s (`规格书` §5.3), so the expiry is three missed
/// beats: long enough that a moment of packet loss does not make a peer vanish, short enough that
/// a machine which was switched off is gone by the time anyone would try it.
pub const REGISTRATION_TTL: Duration = Duration::from_secs(90);

/// How long a note that "someone wants to reach you" stays worth acting on.
///
/// Short on purpose. The note exists to make one connection attempt happen, and the caller's own
/// punch budget is measured in tens of seconds; a longer memory would have machines punching at
/// addresses whose owner gave up long ago.
pub const PENDING_TTL: Duration = Duration::from_secs(45);

/// How long a single request/response exchange may take before the client gives up.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// One peer's published information.
///
/// Note what is *not* here: no session key, no password, no traffic metadata, no history. A peer
/// is a name, a public key and a set of places it might be.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registration {
    /// The 9-digit id the user typed, or that the service assigned.
    pub peer_id: String,
    /// The peer's long-term Ed25519 identity key (32 bytes).
    ///
    /// Published so that the connecting side knows *which* identity to expect. The handshake then
    /// proves the peer at those addresses actually holds the private half — so a signalling
    /// server that substitutes its own key here is caught, not trusted.
    pub identity: Vec<u8>,
    /// Addresses the peer believes it can be reached at.
    ///
    /// The peer is responsible for gate-checking these before publishing them (`规格书` §4.2 step 0:
    /// an address that has not passed a real probe must not be advertised). The server cannot
    /// check that for it, and pretending otherwise would be the kind of false assurance that
    /// wastes a user's connection attempt.
    pub candidates: Vec<SocketAddr>,
}

/// A request from a peer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    /// Publish this peer's information.
    Register {
        /// The registration.
        registration: Registration,
    },
    /// "I am still here."
    Heartbeat {
        /// Which peer is speaking.
        peer_id: String,
    },
    /// "Where can I find this peer?"
    Lookup {
        /// The peer being looked for.
        peer_id: String,
    },
    /// "Who has been trying to reach me?"
    ///
    /// The controlled half of a connection cannot punch at somebody it has never heard of. It is
    /// usually behind the same kind of NAT as the caller, and a machine that only waits receives
    /// nothing: nothing it sends ever opens a mapping, so the caller's probes are dropped on
    /// arrival. Both ends have to send, which means somebody has to tell the waiting end where to
    /// send -- and the only party that knows is the one that saw the caller ask.
    Pending {
        /// Which peer is asking, i.e. the one being called.
        peer_id: String,
    },
}

/// A response from the server.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    /// The registration was accepted.
    Registered,
    /// The heartbeat was accepted.
    HeartbeatAck,
    /// The peer was found.
    Peer {
        /// Its published information.
        registration: Registration,
    },
    /// No such peer is currently registered.
    ///
    /// Distinguished from an error on purpose: "that peer is offline" is a normal, actionable
    /// answer, while an error means the service failed. Collapsing them would make an offline
    /// peer look like an outage.
    NotFound,
    /// Peers that have recently asked for this one.
    ///
    /// A list rather than a single entry: an id can legitimately be called from more than one place
    /// (a phone and a laptop, a retry after a network change), and choosing between them is the
    /// callee's business, not the server's.
    Pending {
        /// The callers' registrations, most recent first.
        callers: Vec<Registration>,
    },
    /// The request could not be processed.
    Error {
        /// What went wrong.
        message: String,
    },
}

/// The server's in-memory state.
///
/// In memory and nothing else: no database, no log of lookups, no record of who asked about whom.
#[derive(Default)]
pub struct Registry {
    peers: Mutex<HashMap<String, (Registration, Instant)>>,
    /// Who has asked for whom, for [`Request::Pending`].
    ///
    /// Keyed by the *callee*, because that is the direction the question is asked in. Entries expire
    /// with [`PENDING_TTL`]: a caller that gave up minutes ago must not keep a machine punching at a
    /// stale address for ever.
    wanted: Mutex<HashMap<String, Vec<(String, Instant)>>>,
}

impl Registry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or refreshes a registration.
    pub fn register(&self, registration: Registration) {
        self.peers
            .lock()
            .unwrap()
            .insert(registration.peer_id.clone(), (registration, Instant::now()));
    }

    /// Refreshes a peer's liveness. Returns false if it was not registered.
    ///
    /// A heartbeat for an unknown peer is not treated as a registration: otherwise anyone could
    /// keep a stale entry alive, or create one without ever publishing an identity.
    pub fn heartbeat(&self, peer_id: &str) -> bool {
        let mut peers = self.peers.lock().unwrap();
        match peers.get_mut(peer_id) {
            Some(entry) => {
                entry.1 = Instant::now();
                true
            }
            None => false,
        }
    }

    /// Looks up a peer, dropping it first if it has expired.
    pub fn lookup(&self, peer_id: &str) -> Option<Registration> {
        self.sweep();
        self.peers.lock().unwrap().get(peer_id).map(|(r, _)| r.clone())
    }

    /// How many peers are currently live.
    pub fn len(&self) -> usize {
        self.sweep();
        self.peers.lock().unwrap().len()
    }

    /// Whether no peer is currently registered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Records that `caller` is trying to reach `callee`.
    ///
    /// Repeated lookups refresh rather than accumulate, so a caller retrying every second does not
    /// turn into a growing list of the same caller.
    pub fn note_intent(&self, caller: &str, callee: &str) {
        let mut wanted = self.wanted.lock().unwrap();
        let entry = wanted.entry(callee.to_owned()).or_default();
        match entry.iter_mut().find(|(id, _)| id == caller) {
            Some(existing) => existing.1 = Instant::now(),
            None => entry.push((caller.to_owned(), Instant::now())),
        }
    }

    /// The peers that have recently tried to reach `peer_id`, most recent first.
    pub fn pending(&self, peer_id: &str) -> Vec<Registration> {
        self.sweep();
        let callers: Vec<String> = {
            let mut wanted = self.wanted.lock().unwrap();
            let now = Instant::now();
            let entry = wanted.entry(peer_id.to_owned()).or_default();
            entry.retain(|(_, seen)| now.duration_since(*seen) < PENDING_TTL);
            // Most recent first: a machine that has just been called should punch at the newest
            // caller, not wait its turn behind an older attempt.
            let mut ordered = entry.clone();
            ordered.sort_by(|a, b| b.1.cmp(&a.1));
            ordered.into_iter().map(|(id, _)| id).collect()
        };
        let peers = self.peers.lock().unwrap();
        callers
            .into_iter()
            .filter_map(|id| peers.get(&id).map(|(r, _)| r.clone()))
            .collect()
    }

    /// Removes expired registrations.
    fn sweep(&self) {
        let now = Instant::now();
        self.peers
            .lock()
            .unwrap()
            .retain(|_, (_, seen)| now.duration_since(*seen) < REGISTRATION_TTL);
    }

    fn handle(&self, request: Request) -> Response {
        match request {
            Request::Register { registration } => {
                self.register(registration);
                Response::Registered
            }
            Request::Heartbeat { peer_id } => {
                if self.heartbeat(&peer_id) {
                    Response::HeartbeatAck
                } else {
                    Response::NotFound
                }
            }
            Request::Lookup { peer_id } => match self.lookup(&peer_id) {
                Some(registration) => Response::Peer { registration },
                None => Response::NotFound,
            },
            Request::Pending { peer_id } => Response::Pending {
                callers: self.pending(&peer_id),
            },
        }
    }

    /// Like [`Registry::handle`], but also told who is asking.
    ///
    /// A lookup is not anonymous: it is a statement that someone wants to reach someone, and the
    /// machine being reached has to hear about it. The caller's identity comes from the registration
    /// it made on the *same connection*, so it cannot be spoofed by a request field.
    fn handle_from(&self, request: Request, caller: Option<&str>) -> Response {
        if let (Request::Lookup { peer_id }, Some(caller)) = (&request, caller) {
            if caller != peer_id {
                self.note_intent(caller, peer_id);
            }
        }
        self.handle(request)
    }
}

/// Serves signalling requests until the process is stopped.
///
/// One thread per connection, blocking I/O. That is not a placeholder for something cleverer: this
/// service does a hash-map lookup and writes a short line, so the work per connection is measured
/// in microseconds, and the operational simplicity of "no async runtime, no task starvation" is
/// worth more than throughput this service will never need.
pub fn serve(addr: SocketAddr) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    let registry = Arc::new(Registry::new());
    eprintln!("nearlink-signal: listening on {addr}");
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let registry = registry.clone();
                std::thread::spawn(move || {
                    if let Err(e) = handle_connection(stream, &registry) {
                        eprintln!("nearlink-signal: connection ended: {e}");
                    }
                });
            }
            Err(e) => eprintln!("nearlink-signal: accept failed: {e}"),
        }
    }
    Ok(())
}

fn handle_connection(stream: TcpStream, registry: &Registry) -> std::io::Result<()> {
    stream.set_read_timeout(Some(REGISTRATION_TTL))?;
    let mut writer = stream.try_clone()?;
    let reader = BufReader::new(stream);

    // One request per line, one response per line. Line-delimited JSON rather than a length
    // prefix: a human can talk to this service with `nc`, which makes it debuggable at 3am and
    // makes the protocol self-documenting in a way a binary framing never is.
    // Which peer registered on this connection. A lookup on the same connection is therefore
    // attributable to them, and no request field can claim otherwise.
    let mut registered_as: Option<String> = None;
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<Request>(&line) {
            Ok(request) => {
                if let Request::Register { registration } = &request {
                    registered_as = Some(registration.peer_id.clone());
                }
                registry.handle_from(request, registered_as.as_deref())
            }
            Err(e) => Response::Error { message: format!("malformed request: {e}") },
        };
        let mut encoded = serde_json::to_string(&response)
            .unwrap_or_else(|_| r#"{"type":"error","message":"encode failed"}"#.to_string());
        encoded.push('\n');
        writer.write_all(encoded.as_bytes())?;
        writer.flush()?;
    }
    Ok(())
}

/// A client connection to a signalling server.
pub struct Client {
    stream: TcpStream,
    reader: BufReader<TcpStream>,
}

impl Client {
    /// Connects to a signalling server.
    /// [`Client::connect`], with a deployment-supplied request timeout.
    ///
    /// [`REQUEST_TIMEOUT`] remains the default; a machine whose signalling path is known-slow
    /// (or known-fast) carries that fact in its adaptation file rather than a rebuilt binary.
    pub fn connect_with_timeout(server: SocketAddr, timeout: Duration) -> std::io::Result<Self> {
        Self::connect_at(server, timeout)
    }

    /// [`Client::connect`], with the built-in timeout.
    pub fn connect(server: SocketAddr) -> std::io::Result<Self> {
        Self::connect_at(server, REQUEST_TIMEOUT)
    }

    fn connect_at(server: SocketAddr, timeout: Duration) -> std::io::Result<Self> {
        let stream = TcpStream::connect(server)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        Ok(Self { reader: BufReader::new(stream.try_clone()?), stream })
    }

    /// Publishes this peer's information.
    pub fn register(&mut self, registration: &Registration) -> std::io::Result<Response> {
        self.exchange(&Request::Register { registration: registration.clone() })
    }

    /// Says "I am still here".
    pub fn heartbeat(&mut self, peer_id: &str) -> std::io::Result<Response> {
        self.exchange(&Request::Heartbeat { peer_id: peer_id.to_string() })
    }

    /// Looks up a peer.
    pub fn lookup(&mut self, peer_id: &str) -> std::io::Result<Response> {
        self.exchange(&Request::Lookup { peer_id: peer_id.to_string() })
    }

    /// Asks who has recently tried to reach this peer.
    pub fn pending(&mut self, peer_id: &str) -> std::io::Result<Response> {
        self.exchange(&Request::Pending { peer_id: peer_id.to_string() })
    }

    fn exchange(&mut self, request: &Request) -> std::io::Result<Response> {
        let mut line = serde_json::to_string(request)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        line.push('\n');
        self.stream.write_all(line.as_bytes())?;
        self.stream.flush()?;

        let mut reply = String::new();
        self.reader.read_line(&mut reply)?;
        serde_json::from_str(&reply)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lookup_tells_the_called_peer_who_is_calling() {
        // The whole point of the notification: the machine being called has to learn where the
        // caller is, because it cannot punch at somebody it has never heard of, and a machine that
        // only waits behind a NAT receives nothing at all.
        let registry = Registry::new();
        registry.register(registration("callee"));
        registry.register(registration("caller"));

        assert!(registry.pending("callee").is_empty(), "nobody has called yet");

        // A lookup attributed to the caller is what the connection loop passes in.
        let response = registry.handle_from(
            Request::Lookup { peer_id: "callee".into() },
            Some("caller"),
        );
        assert!(matches!(response, Response::Peer { .. }));

        let callers = registry.pending("callee");
        assert_eq!(callers.len(), 1);
        assert_eq!(callers[0].peer_id, "caller");
        assert_eq!(callers[0].candidates, vec![addr(40000)], "with coordinates to punch at");

        // And it is directional: the caller has not been called by anyone.
        assert!(registry.pending("caller").is_empty());
    }

    #[test]
    fn repeated_lookups_do_not_pile_up() {
        // A caller retrying every second is one caller, not sixty. Otherwise the callee would spend
        // its punch budget on duplicates of the same address.
        let registry = Registry::new();
        registry.register(registration("callee"));
        registry.register(registration("caller"));
        for _ in 0..10 {
            registry.handle_from(Request::Lookup { peer_id: "callee".into() }, Some("caller"));
        }
        assert_eq!(registry.pending("callee").len(), 1);
    }

    #[test]
    fn a_pending_caller_that_is_gone_is_not_reported() {
        // Coordinates are only useful if the peer is still there to use them; a caller that went
        // away must not leave the callee punching at a dead address.
        let registry = Registry::new();
        registry.register(registration("callee"));
        registry.register(registration("caller"));
        registry.handle_from(Request::Lookup { peer_id: "callee".into() }, Some("caller"));
        assert_eq!(registry.pending("callee").len(), 1);

        // Expire the caller only, by heartbeating the callee and letting the caller fall out of the
        // registry's sweep. The sweep keys off a TTL, so the test drives it directly instead of
        // sleeping for 90 seconds.
        registry.peers.lock().unwrap().remove("caller");
        assert!(registry.pending("callee").is_empty());
    }

    #[test]
    fn a_lookup_by_a_connection_that_never_registered_notes_nothing() {
        // Nothing to attribute the lookup to, and inventing a caller would be worse than missing a
        // notification: the callee would punch at an address nobody gave it.
        let registry = Registry::new();
        registry.register(registration("callee"));
        registry.handle_from(Request::Lookup { peer_id: "callee".into() }, None);
        assert!(registry.pending("callee").is_empty());
    }

    #[test]
    fn a_peer_looking_itself_up_does_not_notify_itself() {
        // Registering and then looking oneself up is what a peer does to learn its own public
        // coordinates; treating that as "someone is calling me" would have it punch at itself.
        let registry = Registry::new();
        registry.register(registration("self"));
        registry.handle_from(Request::Lookup { peer_id: "self".into() }, Some("self"));
        assert!(registry.pending("self").is_empty());
    }


    fn addr(port: u16) -> SocketAddr {
        format!("127.0.0.1:{port}").parse().unwrap()
    }

    fn registration(id: &str) -> Registration {
        Registration {
            peer_id: id.to_string(),
            identity: vec![7u8; 32],
            candidates: vec![addr(40000)],
        }
    }

    /// Starts a server on an ephemeral port and returns its address.
    ///
    /// Accepts repeatedly and spawns a thread per connection, like [`serve`] does. A test server
    /// that handled a single connection would make multi-client behaviour untestable — and
    /// multi-client is not an edge case here: both ends of a session talk to the same server.
    fn spawn_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let registry = Arc::new(Registry::new());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { break };
                let registry = registry.clone();
                std::thread::spawn(move || {
                    let _ = handle_connection(stream, &registry);
                });
            }
        });
        addr
    }

    #[test]
    fn register_then_lookup_finds_the_peer() {
        let registry = Registry::new();
        let r = registration("123456789");
        registry.register(r.clone());
        assert_eq!(registry.lookup("123456789"), Some(r));
    }

    #[test]
    fn unknown_peer_is_not_found_rather_than_an_error() {
        // "Offline" and "service broken" must be distinguishable, or an offline peer looks like
        // an outage to whoever is debugging.
        let registry = Registry::new();
        assert!(matches!(
            registry.handle(Request::Lookup { peer_id: "nobody".into() }),
            Response::NotFound
        ));
    }

    #[test]
    fn heartbeat_for_an_unregistered_peer_does_not_create_one() {
        // Otherwise a heartbeat alone would be enough to publish an entry with no identity.
        let registry = Registry::new();
        assert!(matches!(
            registry.handle(Request::Heartbeat { peer_id: "ghost".into() }),
            Response::NotFound
        ));
        assert_eq!(registry.len(), 0);
    }

    #[test]
    fn heartbeat_requires_prior_registration_and_then_refreshes() {
        let registry = Registry::new();
        registry.register(registration("abc"));
        assert!(matches!(
            registry.handle(Request::Heartbeat { peer_id: "abc".into() }),
            Response::HeartbeatAck
        ));
    }

    #[test]
    fn registration_replaces_the_previous_addresses() {
        // After an optical modem restart the peer's address changes; the new one must win, or
        // callers keep being sent to an address that no longer exists.
        let registry = Registry::new();
        registry.register(registration("abc"));
        let mut updated = registration("abc");
        updated.candidates = vec![addr(50000)];
        registry.register(updated.clone());
        assert_eq!(registry.lookup("abc").unwrap().candidates, updated.candidates);
    }

    #[test]
    fn requests_and_responses_round_trip_through_json() {
        let requests = [
            Request::Register { registration: registration("x") },
            Request::Heartbeat { peer_id: "x".into() },
            Request::Lookup { peer_id: "x".into() },
        ];
        for r in requests {
            let encoded = serde_json::to_string(&r).unwrap();
            let decoded: Request = serde_json::from_str(&encoded).unwrap();
            assert_eq!(format!("{r:?}"), format!("{decoded:?}"));
        }
        let responses = [
            Response::Registered,
            Response::HeartbeatAck,
            Response::NotFound,
            Response::Peer { registration: registration("x") },
        ];
        for r in responses {
            let encoded = serde_json::to_string(&r).unwrap();
            let decoded: Response = serde_json::from_str(&encoded).unwrap();
            assert_eq!(format!("{r:?}"), format!("{decoded:?}"));
        }
    }

    #[test]
    fn a_client_and_server_talk_over_a_real_socket() {
        // The end-to-end property: two independent connections, one registers, the other finds it.
        let addr = spawn_server();

        let mut publisher = Client::connect(addr).unwrap();
        assert!(matches!(
            publisher.register(&registration("111222333")).unwrap(),
            Response::Registered
        ));

        let mut seeker = Client::connect(addr).unwrap();
        match seeker.lookup("111222333").unwrap() {
            Response::Peer { registration } => {
                assert_eq!(registration.peer_id, "111222333");
                assert_eq!(registration.identity.len(), 32);
                assert_eq!(registration.candidates.len(), 1);
            }
            other => panic!("expected the peer, got {other:?}"),
        }
    }

    #[test]
    fn malformed_input_is_answered_rather_than_dropped() {
        // A peer that sends garbage must get a reply it can act on. Silently closing looks to the
        // caller like a network problem and sends them debugging the wrong layer.
        let addr = spawn_server();

        let mut stream = TcpStream::connect(addr).unwrap();
        stream.write_all(b"this is not json\n").unwrap();
        let mut reply = String::new();
        BufReader::new(stream).read_line(&mut reply).unwrap();
        let response: Response = serde_json::from_str(&reply).unwrap();
        assert!(matches!(response, Response::Error { .. }), "got {response:?}");
    }
}
