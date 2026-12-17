//! One link to one peer: punch, handshake, then carry data.
//!
//! ## Why the punch phase looks like this
//!
//! A UDP hole is opened by sending **outbound** from both sides at once. The hard part is not
//! sending the packet — it is agreeing *when*, and it is the reason the signalling service does
//! time synchronisation at all: if one side starts probing thirty seconds before the other, every
//! probe is dropped and the attempt is wasted.
//!
//! This implementation therefore makes the initiator do the waiting: it sends punch probes on a
//! fixed cadence for as long as the budget allows, and treats *any* packet bearing the session id
//! as proof that the path is open. The responder replies to the first probe it sees and then
//! follows the same rule. Neither side needs to know the other's clock.
//!
//! ## What "the path is open" means, and what it does not
//!
//! Receiving one probe proves packets get *in*. It does not prove the reverse, and it says nothing
//! about quality — a path that delivers one probe out of fifty is open and unusable. So the
//! handshake that follows is not ceremony: completing it in both directions is the real proof, and
//! the round-trip measurement taken during it is the first honest number we have about the path.

use crate::crypto::{CryptoError, EphemeralKey, Identity, SessionKey};
use nearlink_protocol::{
    Candidate, HandshakeRole, Message, SessionId, IDENTITY_KEY_LEN, MAX_PAYLOAD,
    PUBLIC_KEY_LEN, SIGNATURE_LEN,
};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
mod migration;
use std::time::{Duration, Instant};

/// How often the initiator repeats a punch probe.
///
/// 150 ms matches the staggering the product spec sets for candidate pairing: fast enough that a
/// full sweep of several candidates fits in the budget, slow enough not to look like a flood to a
/// middlebox.
pub const PUNCH_INTERVAL: Duration = Duration::from_millis(150);

/// Receiving buffer size. Larger than [`MAX_PAYLOAD`] plus headers so that a datagram is never
/// silently truncated by the buffer being exactly the size we expect.
const RECV_BUF: usize = 2048;

/// Where the link is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    /// Racing candidates; no confirmed path yet.
    Punching,
    /// A path carries traffic in both directions and the handshake is complete.
    Direct,
    /// The link is gone.
    Disconnected,
}

/// Live measurements for one link.
#[derive(Debug, Clone, Copy, Default)]
pub struct LinkMetrics {
    /// Most recent round-trip time, in milliseconds. `None` until measured.
    pub rtt_ms: Option<u32>,
    /// Whether the winning path is IPv6.
    pub is_ipv6: bool,
    /// Packets sent.
    pub sent: u64,
    /// Packets received.
    pub received: u64,
    /// Packets that failed to authenticate (tampered, replayed, or from a stale session).
    pub rejected: u64,
}

/// Why a link could not be established.
#[derive(Debug)]
pub enum LinkError {
    /// The OS rejected a socket operation.
    Io(io::Error),
    /// No path opened within the budget. Not an error in the network's judgment — just no path
    /// found this time, which is a normal outcome on symmetric NAT.
    NoPathWithinBudget,
    /// A peer sent a public key we must refuse (low-order point).
    UnacceptablePeerKey,
    /// The handshake completed but a message failed to authenticate.
    Crypto(CryptoError),
    /// The link is not in a state where this call makes sense.
    WrongState(LinkState),
    /// Another accepting end already owns the session this handshake belongs to.
    ///
    /// A listener bound to several address families receives the same caller's `Hello` on more
    /// than one of them. Only one link can be the session; the others end without answering, so the
    /// caller cannot complete a handshake the listener will never read (see [`AcceptClaim`]).
    SessionClaimed,
    /// The attempt was abandoned by its own caller.
    ///
    /// Distinct from [`LinkError::NoPathWithinBudget`] on purpose: nothing was learned about the
    /// path, so reporting it as a network failure would put a false diagnosis in front of whoever
    /// reads `last_error`. The SDK uses this when another address family won the race and the
    /// remaining `Hello` retransmissions would otherwise keep announcing a dead attempt.
    Cancelled,
}

impl std::fmt::Display for LinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "socket error: {e}"),
            Self::NoPathWithinBudget => f.write_str("no direct path was found within the budget"),
            Self::UnacceptablePeerKey => f.write_str("peer offered an unusable public key"),
            Self::Crypto(e) => write!(f, "cryptographic failure: {e}"),
            Self::WrongState(s) => write!(f, "link is {s:?}, which does not allow that call"),
            Self::SessionClaimed => f.write_str("another accept already owns this session"),
            Self::Cancelled => f.write_str("the attempt was abandoned by its own caller"),
        }
    }
}

impl std::error::Error for LinkError {}

impl From<io::Error> for LinkError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Decides which of a listener's accept threads may answer a caller.
///
/// A listener bound to both address families accepts on both, and one caller dials both at once.
/// The caller keeps the first handshake it completes, so if both accept threads answer, the caller
/// can keep a link the listener did not install as its session — both ends report `Direct` and no
/// application byte ever arrives. The listener therefore arbitrates *before* it answers: the
/// callback is invoked once the initiator is authenticated and immediately before `HelloAck`
/// leaves, a thread that is not the owner returns from the accept without sending one, and its
/// caller can never complete the handshake.
pub struct AcceptClaim<'a> {
    /// Claims the session. Exactly one accept wins; the first call to return `true` owns it.
    pub claim: &'a dyn Fn() -> bool,
    /// Undoes [`AcceptClaim::claim`] when the answer could not be sent, so a failed answer does not
    /// leave the session claimed with no listener behind it.
    pub release: &'a dyn Fn(),
}

/// A previously verified Hello and the signed answer we already sent for it.
struct HandshakeReply {
    hello: Vec<u8>,
    ack: Vec<u8>,
    expires: Instant,
    next_reply: Mutex<Instant>,
}

impl HandshakeReply {
    fn new(hello: Message, ack: Vec<u8>) -> Self {
        let now = Instant::now();
        Self {
            hello: hello.encode(),
            ack,
            expires: now + Duration::from_secs(5),
            next_reply: Mutex::new(now),
        }
    }
}

/// An established link.
pub struct Link {
    socket: UdpSocket,
    peer: RwLock<SocketAddr>,
    migration: migration::Migration,
    session: SessionId,
    key: SessionKey,
    handshake_reply: Option<HandshakeReply>,
    /// The peer's long-term identity key, as verified during the handshake.
    ///
    /// Exposed because it is the trust anchor the caller needs: "first connection establishes
    /// trust in this key" only means something if the caller can *see* the key and remember it.
    /// An engine that verified a signature and then threw the identity away would have done the
    /// work and kept none of the value.
    peer_identity: [u8; IDENTITY_KEY_LEN],
    state: LinkState,
    /// Monotonic send counter: the AES-GCM nonce source. See `crypto::SessionKey::seal`.
    send_counter: AtomicU64,
    /// Receive-side ordering window, for replay rejection *and* reorder tolerance.
    ///
    /// Previously this was a bare `highest_seq` and anything below the newest seen sequence was
    /// rejected, which made ordinary IP reordering indistinguishable from a replay and silently
    /// discarded genuine data. Bursts of file-sized traffic reorder datagrams as a matter of
    /// course, so the engine now accepts anything inside [`RECV_WINDOW`] sequence numbers of the
    /// newest, de-duplicating exactly-once within the window and rejecting only what is older.
    ///
    /// Two properties callers must know, both deliberate:
    /// - Delivery order is **arrival order**, not send order. Exact ordering is the caller's job,
    ///   by the payload's own identifiers — the session framing layer above this engine does
    ///   exactly that, and a caller that assumed byte-order continuity would corrupt its frames.
    /// - Sequence wrap (u32) remains unhandled, as it was before: at 100 datagrams/s the counter
    ///   outlives the longest session this engine is expected to carry.
    recv_window: Mutex<RecvWindow>,
    sent: AtomicU64,
    received: AtomicU64,
    rejected: AtomicU64,
    /// Last measured round-trip time, in **microseconds**, or [`RTT_UNMEASURED`].
    ///
    /// Stored in microseconds and with an explicit sentinel rather than "0 means unset": a
    /// sub-millisecond path — which loopback and a LAN both are — legitimately measures 0 ms, and
    /// a representation that cannot tell that apart from "never measured" reports *no data* for a
    /// perfectly measured path. That is the same mistake as reading an unverified check as a
    /// failed one, and it is worth spending a sentinel to avoid.
    rtt_us: AtomicU64,
    /// When a datagram was last accepted, in monotonic microseconds.
    ///
    /// Recorded so that liveness can be judged *passively*, from traffic that actually arrived,
    /// rather than by sending a probe. A probe-based check has two problems, both of which were
    /// observed on real machines: it answers the peer's liveness probes while measuring, so two
    /// stalled ends keep each other looking alive; and it holds the socket and the lock for its whole
    /// timeout, which starves the application sharing the link -- repeated often enough, that is a
    /// stalled application, which is precisely what the check exists to notice.
    last_rx_us: AtomicU64,
    /// Payloads that arrived while the caller was waiting for a control reply.
    ///
    /// A liveness probe has to read the socket to see its own Pong, and on a shared socket that
    /// means it also sees the peer's data. Discarding what it sees is the obvious implementation and
    /// the wrong one: the connection would lose exactly the messages the probe exists to protect,
    /// and the loss would be invisible -- the application would simply never receive them. So
    /// payloads are queued here and handed over by the next `recv`.
    inbox: Mutex<VecDeque<Vec<u8>>>,
}

/// Sentinel for "round-trip time has never been measured".
const RTT_UNMEASURED: u64 = u64::MAX;

/// How far behind the newest seen sequence number a datagram may arrive and still be delivered.
///
/// 2048 datagrams at the engine's 1200-byte ceiling is ~2.4 MB of in-flight reordering tolerance,
/// which covers what IP-layer reordering does to a bulk burst on a real path while still keeping
/// the "older than that is a replay" property that gives the window its security meaning.
const RECV_WINDOW: u32 = 2048;

/// A sliding exact-once receive window over sequence numbers.
///
/// Pure logic, unit-tested directly: injecting reordering through a real socket cannot be made
/// deterministic, and the property that matters — which seq values are accepted — does not depend
/// on the socket at all.
#[derive(Debug)]
struct RecvWindow {
    highest: Option<u32>,
    /// Bit `b` of word `w` is set when sequence `highest - (w * 64 + b)` has been seen.
    seen: [u64; (RECV_WINDOW / 64) as usize],
}

impl RecvWindow {
    fn loss_percent(&self) -> Option<f64> {
        // Exclude the newest 64 counters so ordinary datagram reordering can settle.
        let span = self.highest?.saturating_add(1).min(RECV_WINDOW);
        let measured = span.checked_sub(64).filter(|n| *n >= 64)?;
        let seen: u32 = self.seen[1..].iter().map(|word| word.count_ones()).sum();
        Some(100.0 * measured.saturating_sub(seen) as f64 / f64::from(measured))
    }

    fn new() -> Self {
        Self { highest: None, seen: [0; (RECV_WINDOW / 64) as usize] }
    }

    /// Accepts `seq` if it is new and within the window; rejects duplicates, replays older than
    /// the window, and reorders older than the window — all three identically, because at that
    /// distance they are indistinguishable.
    fn accept(&mut self, seq: u32) -> bool {
        let Some(highest) = self.highest else {
            self.highest = Some(seq);
            self.seen[0] = 1;
            return true;
        };
        if seq > highest {
            self.advance(highest, seq - highest);
            return true;
        }
        let offset = highest - seq;
        if offset >= RECV_WINDOW {
            return false;
        }
        let (w, b) = ((offset / 64) as usize, (offset % 64) as u32);
        if self.seen[w] & (1 << b) != 0 {
            return false;
        }
        self.seen[w] |= 1 << b;
        true
    }

    /// Moves the window so `seq` becomes the new highest, shifting the seen bits down by `delta`.
    ///
    /// A bit that was at offset `o` is at offset `o + delta` afterwards, so new word `i` draws its
    /// bits from old words `i - word_shift` (same word, `<<`) and `i - word_shift - 1` (the bits
    /// that spill across the word boundary, `>>`). Everything the shift pushes past the window's
    /// end is dropped — at that distance a retransmission is indistinguishable from a replay.
    fn advance(&mut self, old_highest: u32, delta: u32) {
        let words = self.seen.len();
        let word_shift = (delta / 64) as usize;
        let bit_shift = (delta % 64) as u32;
        let mut shifted = [0u64; (RECV_WINDOW / 64) as usize];
        if word_shift < words {
            for i in word_shift..words {
                let mut v = self.seen[i - word_shift] << bit_shift;
                if bit_shift > 0 && i > word_shift {
                    v |= self.seen[i - word_shift - 1] >> (64 - bit_shift);
                }
                shifted[i] = v;
            }
        }
        self.seen = shifted;
        self.seen[0] |= 1; // the new highest itself
        self.highest = Some(old_highest + delta);
    }
}

/// Microseconds since the Unix epoch, for measuring how long ago something arrived.
///
/// Wall clock rather than monotonic on purpose: a link outlives nothing, but it can be created on one
/// thread and read on another, and this is only ever used for differences of seconds.
fn now_us() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

impl Link {
    /// Establishes a link by racing toward `peer`.
    ///
    /// Blocks until the handshake completes or `budget` expires. The caller decides the budget:
    /// the product spec's connection-time red line is P50 ≤ 2 s, so the engine's own budget is
    /// deliberately shorter than that, leaving room for the candidate sweep that precedes it.
    pub fn connect(
        socket: UdpSocket,
        peer: SocketAddr,
        identity: &Identity,
        budget: Duration,
    ) -> Result<Self, LinkError> {
        Self::connect_with_cadence(socket, peer, identity, budget, PUNCH_INTERVAL)
    }

    /// `connect` with the probe cadence supplied by the caller.
    ///
    /// The cadence is how often we send a probe and how long we wait for an answer, so a strategy
    /// layer that tuned `punch_interval_ms` can only take effect through here. Kept as a separate
    /// entry point so every existing caller keeps the built-in interval and no signature changes.
    pub fn connect_with_cadence(
        socket: UdpSocket,
        peer: SocketAddr,
        identity: &Identity,
        budget: Duration,
        punch_interval: Duration,
    ) -> Result<Self, LinkError> {
        Self::connect_with_cadence_until(socket, peer, identity, budget, punch_interval, &|| false)
    }

    /// Dials a candidate until the shared budget expires or the caller abandons it.
    pub fn connect_with_cadence_until(
        socket: UdpSocket,
        peer: SocketAddr,
        identity: &Identity,
        budget: Duration,
        punch_interval: Duration,
        should_stop: &dyn Fn() -> bool,
    ) -> Result<Self, LinkError> {
        if punch_interval.is_zero() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "probe interval is zero").into());
        }
        let session = SessionId::random();
        let punch = Message::Punch { session }.encode();
        let mut next_probe = Instant::now();
        let deadline = next_probe + budget;
        loop {
            if should_stop() {
                return Err(LinkError::Cancelled);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(LinkError::NoPathWithinBudget);
            }
            if now >= next_probe {
                socket.send_to(&punch, peer)?;
                next_probe = (now + punch_interval).min(deadline);
            }
            if let Some(msg) = Self::recv_from_peer_before(&socket, peer, next_probe)? {
                if msg.session() == session {
                    break;
                }
            }
        }
        Self::handshake_on_path(socket, peer, identity, deadline, session, punch_interval, should_stop)
    }

    /// Completes a handshake on a path that is **already open**.
    ///
    /// Split out of [`Link::connect`] because the two halves have different owners, and that split
    /// is the whole point of the plugin architecture: **finding a path is a plugin's job**, while
    /// authenticating a peer is not pluggable at all. A plugin decides *where to try*; only this
    /// decides *whether the peer is who it claims to be*. Letting a community plugin influence the
    /// latter would make "install a plugin" mean "let a stranger into every session".
    ///
    /// `session` must be the same session the punch was performed under — that is what ties the
    /// handshake to the path that was just opened, rather than to any other packet that happens to
    /// arrive on this port.
    pub fn handshake(
        socket: UdpSocket,
        peer: SocketAddr,
        identity: &Identity,
        budget: Duration,
        session: SessionId,
    ) -> Result<Self, LinkError> {
        Self::handshake_until(socket, peer, identity, budget, session, &|| false)
    }

    /// [`Link::handshake`] that can be abandoned by its own caller.
    ///
    /// The SDK races one attempt per address family and keeps the first to succeed, so the others
    /// become attempts nobody will ever use. Leaving them running is not harmless: an abandoned
    /// attempt keeps resending its `Hello`, and a listener that has just re-armed can claim that
    /// stale `Hello` as a session. It then installs a link whose other end has gone, and the caller
    /// that is actually connecting is refused until the listener notices — a phantom session.
    /// `should_stop` is checked between reads, so an abandoned attempt stops within one probe
    /// interval and its socket is released.
    pub fn handshake_until(
        socket: UdpSocket,
        peer: SocketAddr,
        identity: &Identity,
        budget: Duration,
        session: SessionId,
        should_stop: &dyn Fn() -> bool,
    ) -> Result<Self, LinkError> {
        Self::handshake_on_path(
            socket, peer, identity, Instant::now() + budget, session, PUNCH_INTERVAL, should_stop,
        )
    }

    fn handshake_on_path(
        socket: UdpSocket,
        peer: SocketAddr,
        identity: &Identity,
        deadline: Instant,
        session: SessionId,
        cadence: Duration,
        should_stop: &dyn Fn() -> bool,
    ) -> Result<Self, LinkError> {

        let ephemeral = EphemeralKey::generate();
        let signature =
            identity.sign_handshake(HandshakeRole::Initiator, &session, &ephemeral.public_key());
        // Encoded once and reused for every resend: the signature covers exactly these fields, so
        // rebuilding the message per attempt would produce identical bytes at a higher cost.
        let hello = Message::Hello {
            session,
            ephemeral: ephemeral.public_key(),
            identity: identity.public_key(),
            signature,
        }
        .encode();
        let mut next_hello = Instant::now();
        let mut reply = None;
        let mut established = None;
        // Which session the link ends up using. Normally our own; if the peer's attempt wins the
        // arbitration below, it becomes theirs.
        let mut link_session = session;
        while Instant::now() < deadline && established.is_none() {
            if should_stop() {
                return Err(LinkError::Cancelled);
            }
            let now = Instant::now();
            if now >= next_hello {
                socket.send_to(&hello, peer)?;
                next_hello = (now + cadence).min(deadline);
            }
            // Read all sessions from this peer on purpose. The peer's `Hello` carries *its* session, not ours, so a
            // read filtered to our session would discard exactly the packet the arbitration below
            // needs. The protection that filter provided is kept where it actually matters: the
            // `HelloAck` arm requires the ack to name our session, and the signature is bound to
            // that session, so a stale ack from an earlier attempt cannot pass either check.
            match Self::recv_from_peer_before(&socket, peer, next_hello) {
                Ok(Some(Message::HelloAck {
                    session: their_session,
                    ephemeral: their_ephemeral,
                    identity: their_identity,
                    signature: their_signature,
                })) => {
                    if their_session != session {
                        // An ack belonging to some other attempt: ignore it rather than letting it
                        // fail the attempt that is still in progress.
                        continue;
                    }
                    if !Identity::verify_handshake(
                        &their_identity,
                        HandshakeRole::Responder,
                        &session,
                        &their_ephemeral,
                        &their_signature,
                    ) {
                        return Err(LinkError::Crypto(CryptoError::BadSignature));
                    }
                    let shared = ephemeral
                        .diffie_hellman(&their_ephemeral)
                        .ok_or(LinkError::UnacceptablePeerKey)?;
                    established = Some((shared.derive_session_key(&session), their_identity));
                }
                Ok(Some(request @ Message::Hello {
                    session: their_session,
                    ephemeral: their_ephemeral,
                    identity: their_identity,
                    signature: their_signature,
                })) => {
                    // Both ends are initiating, which happens when one side's accept times out and
                    // it flips to initiator while the other is still initiating. They must converge,
                    // and they must converge on the *same* session, because the session id is an
                    // input to the key derivation -- two sides that each keep their own would agree
                    // on nothing and the link would silently fail to decrypt.
                    //
                    // So exactly one attempt is chosen, by a comparison both sides can compute and
                    // both compute the same way: the smaller (session, identity) pair wins. The
                    // identity is in the tuple so that a session-id collision is still decided
                    // rather than leaving both sides waiting forever; the two identities differ by
                    // construction.
                    let their_ticket = (their_session.0, their_identity);
                    let our_ticket = (session.0, identity.public_key());
                    if their_ticket < our_ticket {
                        // Theirs won, so we answer it exactly as a responder would.
                        if !Identity::verify_handshake(
                            &their_identity,
                            HandshakeRole::Initiator,
                            &their_session,
                            &their_ephemeral,
                            &their_signature,
                        ) {
                            return Err(LinkError::Crypto(CryptoError::BadSignature));
                        }
                        // A fresh ephemeral rather than the one used for our own Hello: one
                        // ephemeral per handshake keeps the two attempts from sharing key material.
                        let answering = EphemeralKey::generate();
                        let shared = answering
                            .diffie_hellman(&their_ephemeral)
                            .ok_or(LinkError::UnacceptablePeerKey)?;
                        let signature = identity.sign_handshake(
                            HandshakeRole::Responder,
                            &their_session,
                            &answering.public_key(),
                        );
                        let answer = Message::HelloAck {
                            session: their_session,
                            ephemeral: answering.public_key(),
                            identity: identity.public_key(),
                            signature,
                        }.encode();
                        socket.send_to(&answer, peer)?;
                        reply = Some(HandshakeReply::new(request, answer));
                        link_session = their_session;
                        established =
                            Some((shared.derive_session_key(&their_session), their_identity));
                    }
                    // Otherwise our own attempt won, and the peer is running this same comparison:
                    // it will answer our Hello, so keep waiting for that HelloAck rather than
                    // acting on this one.
                }
                Ok(_) => {}
                Err(e) => return Err(e.into()),
            }
        }
        let (key, peer_identity) = established.ok_or(LinkError::NoPathWithinBudget)?;
        Ok(Self::new(socket, peer, link_session, key, peer_identity, reply))
    }

    /// Accepts a link from whoever reaches this socket first.
    ///
    /// The peer address is learned from the traffic rather than configured, because on a real
    /// network the address a peer appears to come from is precisely what we cannot know in
    /// advance — NAT is the whole reason this engine exists.
    pub fn accept(socket: UdpSocket, identity: &Identity, budget: Duration) -> Result<Self, LinkError> {
        Self::accept_with_probe(socket, identity, budget, &[], &|| false)
    }

    /// Accepts a link, **also probing** the given peers so that they can reach us.
    ///
    /// The probe list is what makes the product's shape work behind a NAT. The machine being
    /// controlled has nothing to answer until something arrives, and if it only waits, nothing ever
    /// does: nothing it sends opens a mapping, so the caller's probes are dropped at its NAT --
    /// measured with a sniffer that saw zero packets while the other end transmitted hard for twenty
    /// seconds. Punching needs both ends to send, and this end cannot know where to send until
    /// somebody tells it, which is what the signalling service's `Pending` answer is for.
    ///
    /// It is the *same socket* that probes and that accepts: a mapping belongs to a source port, so
    /// probing from a second socket would open a hole nothing else can use.
    /// `should_stop` is checked on every read timeout, so a caller asking to shut down releases the
    /// socket within one probe interval rather than at the end of the round. That matters more than it
    /// sounds: the socket holds the port, and the next thing that usually happens is that the same
    /// port is bound again -- by the same program restarting. A slow release turns a restart into
    /// "address in use", which reads as a network fault rather than a shutdown that had not finished.
    pub fn accept_with_probe(
        socket: UdpSocket,
        identity: &Identity,
        budget: Duration,
        probe_targets: &[SocketAddr],
        should_stop: &dyn Fn() -> bool,
    ) -> Result<Self, LinkError> {
        Self::accept_with_probe_cadence(
            socket,
            identity,
            budget,
            probe_targets,
            should_stop,
            PUNCH_INTERVAL,
        )
    }

    /// [`Link::accept_with_probe`] with the probe cadence supplied by the caller.
    ///
    /// The controlled end is half of every punch: it must *send* or its NAT mapping is never opened
    /// and the caller's probes are dropped. So a strategy layer that tuned `punch_interval_ms` has
    /// to reach this side as well, or the same network gets two different cadences depending on
    /// which end dialled. Kept as a separate entry point so every existing caller keeps the
    /// built-in interval.
    pub fn accept_with_probe_cadence(
        socket: UdpSocket,
        identity: &Identity,
        budget: Duration,
        probe_targets: &[SocketAddr],
        should_stop: &dyn Fn() -> bool,
        punch_interval: Duration,
    ) -> Result<Self, LinkError> {
        let claim = || true;
        let release = || {};
        Self::accept_with_probe_arbitrated(
            socket,
            identity,
            budget,
            probe_targets,
            should_stop,
            punch_interval,
            &AcceptClaim { claim: &claim, release: &release },
        )
    }

    /// [`Link::accept_with_probe_cadence`] with arbitration between the listener's accept threads.
    ///
    /// The same accept, except that the answer to the initiator is only sent after `claim` says
    /// this thread owns the session. A listener with one socket passes a claim that always wins
    /// (the wrapper above does exactly that); a listener on several address families passes the
    /// shared session state, and every thread that loses ends its accept with
    /// [`LinkError::SessionClaimed`] instead of completing a second handshake for one caller.
    pub fn accept_with_probe_arbitrated(
        socket: UdpSocket,
        identity: &Identity,
        budget: Duration,
        probe_targets: &[SocketAddr],
        should_stop: &dyn Fn() -> bool,
        punch_interval: Duration,
        claim: &AcceptClaim<'_>,
    ) -> Result<Self, LinkError> {
        Self::accept_handshake(socket, identity, budget, probe_targets, should_stop, punch_interval, claim, None)
    }

    /// Accept the handshake only from the exact endpoint confirmed by rendezvous.
    /// Leave the socket unconnected so that the established link can validate a rebinding.
    pub fn accept_from(
        socket: UdpSocket,
        peer: SocketAddr,
        identity: &Identity,
        budget: Duration,
        should_stop: &dyn Fn() -> bool,
        punch_interval: Duration,
    ) -> Result<Self, LinkError> {
        Self::accept_handshake(socket, identity, budget, &[], should_stop, punch_interval,
            &AcceptClaim { claim: &|| true, release: &|| {} }, Some(peer))
    }

    fn accept_handshake(
        socket: UdpSocket,
        identity: &Identity,
        budget: Duration,
        probe_targets: &[SocketAddr],
        should_stop: &dyn Fn() -> bool,
        punch_interval: Duration,
        claim: &AcceptClaim<'_>,
        confirmed_peer: Option<SocketAddr>,
    ) -> Result<Self, LinkError> {
        socket.set_read_timeout(Some(punch_interval))?;
        let deadline = Instant::now() + budget;

        // Phase 1: wait for a probe, and answer it. Answering is what opens *our* side of the hole.
        //
        // An arriving `Hello` is kept, not just acknowledged. An earlier version matched `Punch`
        // and `Hello` in one arm and then waited for the Hello again in phase 2 -- but the peer
        // sends it once, so whenever the initiator had already opened the path (which is the normal
        // case: it punches, then handshakes immediately) the responder would wait out its entire
        // budget for a message it had already received and thrown away. The symptom was "handshake
        // failed: no direct path" on a path that was demonstrably open.
        let mut arrived_hello: Option<([u8; PUBLIC_KEY_LEN], [u8; IDENTITY_KEY_LEN], [u8; SIGNATURE_LEN])> = None;
        // Our own probe session: it only has to be recognisable as a punch. A peer's plugin accepts
        // a probe carrying anyone's session, because two ends that both punch choose theirs
        // independently.
        let probe_session = SessionId::random();
        let (peer, session) = loop {
            if Instant::now() >= deadline || should_stop() {
                // A shutdown is reported as "no path within the budget" because that is what the
                // caller did: stopped waiting. The caller knows it asked to stop, and checking that
                // before recording an error is what keeps a shutdown from being logged as a failure.
                return Err(LinkError::NoPathWithinBudget);
            }
            // Sent before every read: the read blocks for the probe interval, so this is one round
            // of probes per interval -- the cadence the caller supplied (the strategy layer's
            // `punch_interval_ms` in the product), or the engine default for old callers.
            for target in probe_targets {
                let _ = socket.send_to(&Message::Punch { session: probe_session }.encode(), *target);
            }
            let Some((buf, from)) = Self::recv_message_raw(&socket)? else { continue };
            if confirmed_peer.is_some_and(|peer| peer != from) {
                continue;
            }
            match Message::decode(&buf) {
                Ok(Message::Punch { session }) => {
                    socket.send_to(&Message::PunchAck { session }.encode(), from)?;
                    break (from, session);
                }
                Ok(Message::Hello { session, ephemeral, identity, signature }) => {
                    socket.send_to(&Message::PunchAck { session }.encode(), from)?;
                    arrived_hello = Some((ephemeral, identity, signature));
                    break (from, session);
                }
                _ => continue,
            }
        };

        // Phase 2: complete the handshake, verifying the initiator's signature before we commit
        // anything to it. A Hello that already arrived in phase 1 is processed first.
        let ephemeral = EphemeralKey::generate();
        let mut established = None;
        let mut pending = arrived_hello;
        while Instant::now() < deadline {
            if should_stop() {
                return Err(LinkError::Cancelled);
            }
            let ready = match pending.take() {
                Some((e, i, sig)) => Some((e, i, sig)),
                None => match Self::recv_from_peer_before(
                    &socket, peer, deadline.min(Instant::now() + punch_interval),
                ) {
                    Ok(Some(Message::Hello {
                        ephemeral: their_ephemeral,
                        identity: their_identity,
                        signature: their_signature,
                        session: id,
                    })) if id == session => Some((their_ephemeral, their_identity, their_signature)),
                    Ok(Some(Message::Punch { session: id })) if id == session => {
                        socket.send_to(&Message::PunchAck { session }.encode(), peer)?;
                        None
                    }
                    Ok(_) => None,
                    Err(e) => return Err(e.into()),
                },
            };
            if let Some((their_ephemeral, their_identity, their_signature)) = ready {
                {
                    if !Identity::verify_handshake(
                        &their_identity,
                        HandshakeRole::Initiator,
                        &session,
                        &their_ephemeral,
                        &their_signature,
                    ) {
                        return Err(LinkError::Crypto(CryptoError::BadSignature));
                    }
                    let shared = ephemeral
                        .diffie_hellman(&their_ephemeral)
                        .ok_or(LinkError::UnacceptablePeerKey)?;
                    let signature = identity.sign_handshake(
                        HandshakeRole::Responder,
                        &session,
                        &ephemeral.public_key(),
                    );
                    // Everything fallible is done before the claim, so the claim is the commit
                    // point: the answer is what makes the caller believe it holds this session,
                    // and answering before the session is owned is how the caller ends up holding
                    // a link the listener never installs.
                    let answer = Message::HelloAck {
                        session,
                        ephemeral: ephemeral.public_key(),
                        identity: identity.public_key(),
                        signature,
                    }
                    .encode();
                    if !(claim.claim)() {
                        return Err(LinkError::SessionClaimed);
                    }
                    if let Err(error) = socket.send_to(&answer, peer) {
                        (claim.release)();
                        return Err(error.into());
                    }
                    let request = Message::Hello {
                        session,
                        ephemeral: their_ephemeral,
                        identity: their_identity,
                        signature: their_signature,
                    };
                    established = Some((
                        shared.derive_session_key(&session), their_identity,
                        HandshakeReply::new(request, answer),
                    ));
                    break;
                }
            }
        }
        let (key, peer_identity, reply) = established.ok_or(LinkError::NoPathWithinBudget)?;
        Ok(Self::new(socket, peer, session, key, peer_identity, Some(reply)))
    }

    fn new(
        socket: UdpSocket,
        peer: SocketAddr,
        session: SessionId,
        key: SessionKey,
        peer_identity: [u8; IDENTITY_KEY_LEN],
        handshake_reply: Option<HandshakeReply>,
    ) -> Self {
        // Enlarge the kernel buffers before anything flows. Bulk traffic above this engine runs a
        // reliability layer that retransmits what is lost, and with the OS defaults (64 KiB on
        // Windows) a fast burst is dropped by the *local* kernel before the network is involved —
        // loss the retransmit machinery then pays for. Best-effort by design: a refusal changes
        // performance, never correctness.
        let _ = socket2::SockRef::from(&socket).set_recv_buffer_size(4 * 1024 * 1024);
        let _ = socket2::SockRef::from(&socket).set_send_buffer_size(4 * 1024 * 1024);
        Self {
            socket,
            peer: RwLock::new(peer),
            migration: Default::default(),
            session,
            key,
            handshake_reply,
            peer_identity,
            state: LinkState::Direct,
            send_counter: AtomicU64::new(0),
            recv_window: Mutex::new(RecvWindow::new()),
            sent: AtomicU64::new(0),
            received: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            rtt_us: AtomicU64::new(RTT_UNMEASURED),
            // Started now, not at zero: a link exists because a handshake just completed, so it is
            // alive by construction. Leaving it unset would make "has anything arrived lately"
            // unanswerable for a peer that has had nothing to say, and a lost path on a write-only
            // connection would then never be noticed at all.
            last_rx_us: AtomicU64::new(now_us()),
            inbox: Mutex::new(VecDeque::new()),
        }
    }

    /// An exact repeat from the selected peer can mean the original HelloAck was lost.
    fn answer_repeated_hello(&self, bytes: &[u8], from: SocketAddr) {
        let Some(reply) = &self.handshake_reply else { return };
        let now = Instant::now();
        if from != self.peer_addr() || now >= reply.expires || bytes != reply.hello
            || self.received.load(Ordering::Relaxed) != 0
        {
            return;
        }
        let mut next = reply.next_reply.lock().unwrap();
        if now >= *next {
            *next = now + PUNCH_INTERVAL;
            let _ = self.socket.send_to(&reply.ack, from);
        }
    }

    /// Sends application data.
    pub fn send(&self, data: &[u8]) -> Result<(), LinkError> {
        if self.state != LinkState::Direct {
            return Err(LinkError::WrongState(self.state));
        }
        if data.len() > MAX_PAYLOAD - 64 {
            // Rejected rather than fragmented: see `nearlink_protocol::MAX_PAYLOAD`. The caller
            // knows its own framing; the engine guessing would hide loss.
            return Err(LinkError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "payload exceeds what one datagram can carry; split it at the caller",
            )));
        }
        let counter = self.send_counter.fetch_add(1, Ordering::SeqCst);
        let (c, nonce, ciphertext) = self.key.seal(counter, data).map_err(LinkError::Crypto)?;
        let msg = Message::Data {
            session: self.session,
            seq: c as u32,
            nonce,
            ciphertext,
        };
        self.socket.send_to(&msg.encode(), self.peer_addr())?;
        self.sent.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Records that something arrived.
    ///
    /// Called for every datagram that authenticates, of any kind: a keep-alive is as good evidence
    /// that the path works as a payload is, and requiring payloads specifically would declare an idle
    /// session dead.
    fn note_rx(&self) {
        self.last_rx_us.store(now_us(), Ordering::Relaxed);
    }

    /// How long since anything arrived on this link.
    ///
    /// Measured from establishment for a link that has received nothing, so the answer is always a
    /// duration rather than an unanswerable "unknown" -- which a caller could only mishandle.
    ///
    /// Worth distinguishing from *liveness*: a link can be perfectly alive while its peer's
    /// application has stopped saying anything. This is the application-level signal, and a caller
    /// that cares about a peer being unresponsive wants this rather than the connection state.
    pub fn idle_for(&self) -> std::time::Duration {
        let last = self.last_rx_us.load(Ordering::Relaxed);
        std::time::Duration::from_micros(now_us().saturating_sub(last))
    }

    /// Services the link for a short while without consuming its stream.
    ///
    /// Answers keep-alives, records that traffic arrived, and **queues** any application payloads it
    /// sees for the next [`Link::recv`] rather than returning or dropping them. That combination is
    /// what a supervisor needs: a link whose application never reads still has to be *serviced* --
    /// otherwise nothing records arrivals, and "has anything arrived lately" cannot be answered at
    /// all, so a lost path would never be noticed on a write-only connection.
    ///
    /// Deliberately does not *send* anything. An earlier version measured liveness by probing, which
    /// also answered the peer's probes while measuring: two ends whose applications had both stopped
    /// kept each other looking alive, which is exactly the failure a liveness check exists to catch.
    pub fn pump(&self, timeout: Duration) -> Result<(), LinkError> {
        self.socket.set_read_timeout(Some(timeout))?;
        // One datagram per call is enough to keep the timestamp moving and is the least intrusive:
        // this shares the socket with the application.
        match Self::recv_message_raw(&self.socket) {
            Ok(None) => Ok(()),
            Ok(Some((buf, from))) => {
                let Ok(msg) = Message::decode(&buf) else {
                    self.rejected.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                };
                if self.receive_path(&msg, from) { return Ok(()); }
                match msg {
                    data @ Message::Data { .. } => {
                        if let Some(plain) = self.accept_data(data, from) {
                            self.inbox.lock().unwrap().push_back(plain);
                        }
                    }
                    Message::Hello { .. } => self.answer_repeated_hello(&buf, from),
                    Message::Ping { session, token } if session == self.session && from == self.peer_addr() => {
                        self.note_rx();
                        let _ = self
                            .socket
                            .send_to(&Message::Pong { session, token }.encode(), from);
                    }
                    Message::Pong { session, .. } if session == self.session && from == self.peer_addr() => self.note_rx(),
                    // Deliberately *not* counted as arrival, and this is not a detail. A punch probe
                    // belongs to no established session -- it is what a peer sends when it is trying to
                    // build one, possibly across a different session id, possibly from a peer whose
                    // previous incarnation has just died. Counting it as "this link is alive" means a
                    // link whose peer is gone keeps looking healthy for as long as anybody anywhere
                    // keeps probing the port; observed as a caller holding `Direct` for twenty seconds
                    // against a listener that had been killed, because the listener's replacement was
                    // probing it.
                    Message::Punch { .. } | Message::PunchAck { .. } => {
                        let _ = from;
                    }
                    _ => {
                        let _ = from;
                        self.rejected.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Decrypts and validates an application payload.
    ///
    /// Shared by `recv` and by the liveness probe so that neither can skip the replay check or
    /// miscount what it dropped. Returns `None` for anything that is not authenticated application
    /// data belonging to this session, having already counted the reason.
    fn accept_data(&self, msg: Message, from: SocketAddr) -> Option<Vec<u8>> {
        let Message::Data { session, seq, nonce, ciphertext } = msg else {
            return None;
        };
        if session != self.session {
            return None;
        }
        let counter = seq as u64;
        match self.key.open_from_peer(counter, &nonce, &ciphertext) {
            Ok(plain) => {
                let accepted = self.recv_window.lock().unwrap().accept(seq);
                if !accepted {
                    // Duplicate, replay, or reorder older than the window — counted the same as
                    // before the window existed, because at this distance they are indistinguishable
                    // and all three mean "do not deliver".
                    self.rejected.fetch_add(1, Ordering::Relaxed);
                    return None;
                }
                self.received.fetch_add(1, Ordering::Relaxed);
                self.note_rx();
                self.check_path(from);
                Some(plain)
            }
            Err(_) => {
                self.rejected.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    /// Waits for application data.
    ///
    /// Returns `Ok(None)` on timeout — a quiet link is normal, not an error, and a caller that
    /// treats it as one will tear down perfectly healthy sessions.
    pub fn recv(&self, timeout: Duration) -> Result<Option<Vec<u8>>, LinkError> {
        // Anything the liveness probe collected first: it arrived earlier, so handing it over first
        // keeps the order the peer sent it in.
        if let Some(queued) = self.inbox.lock().unwrap().pop_front() {
            return Ok(Some(queued));
        }
        // An overall deadline, in addition to the per-read timeout. The per-read timeout alone only
        // holds while the socket *goes quiet*: if datagrams keep arriving, every read returns
        // immediately and the loop never reaches a timeout at all. Then this call -- and anything
        // waiting on it -- blocks indefinitely, and all it takes to arrange is somebody sending
        // anything to the port. Observed as a supervisor wedged for the length of a test run because
        // the peer's replacement was probing the port; the rule is that a caller's timeout must hold
        // whatever the traffic does, not only when the traffic stops.
        let deadline = Instant::now() + timeout;
        self.socket.set_read_timeout(Some(timeout))?;
        loop {
            if Instant::now() >= deadline {
                return Ok(None);
            }
            self.socket
                .set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
            match Self::recv_message_raw(&self.socket)? {
                None => return Ok(None),
                Some((buf, from)) => {
                    // A data message that does not authenticate is counted and dropped, not
                    // fatal: it may be a stale datagram from a previous session at the same port,
                    // which is expected, not an attack. Dropping the whole link on one bad packet
                    // would let anyone who can guess the port disconnect a session.
                    let Ok(msg) = Message::decode(&buf) else {
                        self.rejected.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    if self.receive_path(&msg, from) { continue; }
                    match msg {
                        // Moved rather than cloned into the shared validator: the message is not
                        // Clone, and making it Clone to satisfy one call site would be paying for
                        // the whole enum.
                        data @ Message::Data { .. } => {
                            if let Some(plain) = self.accept_data(data, from) {
                                return Ok(Some(plain));
                            }
                            continue;
                        }
                        Message::Hello { .. } => self.answer_repeated_hello(&buf, from),
                        Message::Ping { session, token } if session == self.session && from == self.peer_addr() => {
                            self.note_rx();
                            let _ = self.socket.send_to(
                                &Message::Pong { session, token }.encode(),
                                from,
                            );
                        }
                        Message::Pong { session, .. } if session == self.session && from == self.peer_addr() => {
                            self.note_rx();
                        }
                        _ => {
                            self.rejected.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
    }

    /// Measures round-trip time by sending a ping and timing the matching pong.
    ///
    /// The token is what makes this honest: matching on "the next pong" reports the round-trip of
    /// *some* ping, which under load is not the one just sent, and silently understates latency.
    pub fn measure_rtt(&self, timeout: Duration) -> Result<Duration, LinkError> {
        use rand::RngCore;
        let token = rand::rngs::OsRng.next_u32();
        let start = Instant::now();
        self.socket.send_to(
            &Message::Ping { session: self.session, token }.encode(),
            self.peer_addr(),
        )?;
        // Same overall deadline as `recv`, and for the same reason: a stream of datagrams that are
        // not the reply we want must not extend this call past the timeout its caller was promised.
        let deadline = Instant::now() + timeout;
        loop {
            if Instant::now() >= deadline {
                return Err(LinkError::NoPathWithinBudget);
            }
            self.socket
                .set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
            match Self::recv_message_raw(&self.socket) {
                Ok(Some((buf, from))) => {
                    match Message::decode(&buf) {
                        Ok(ref msg) if self.receive_path(msg, from) => (),
                        Ok(Message::Pong { session, token: t }) if t == token && session == self.session && from == self.peer_addr() => {
                            let rtt = start.elapsed();
                            self.rtt_us.store(rtt.as_micros() as u64, Ordering::Relaxed);
                            return Ok(rtt);
                        }
                        Ok(Message::Hello { .. }) => self.answer_repeated_hello(&buf, from),
                        // Answer the peer's ping even though we are mid-measurement ourselves.
                        //
                        // Without this, two peers that measure at the same moment starve each
                        // other: each is waiting for a pong while holding back the other's. It is
                        // a deadlock that only appears when both sides happen to be measuring,
                        // which is exactly what two ends of a link do after connecting.
                        Ok(Message::Ping { session, token }) if session == self.session && from == self.peer_addr() => {
                            let _ = self
                                .socket
                                .send_to(&Message::Pong { session, token }.encode(), from);
                        }
                        // Application data that arrived while we waited: keep it for the next
                        // `recv` rather than dropping it. See the `inbox` field.
                        Ok(msg) => {
                            if let Some(plain) = self.accept_data(msg, from) {
                                self.inbox.lock().unwrap().push_back(plain);
                            }
                        }
                        Err(_) => {
                            self.rejected.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                Ok(None) => return Err(LinkError::NoPathWithinBudget),
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// The peer's long-term identity key, verified during the handshake.
    ///
    /// This — not the address — is what identifies the peer. A caller that stores it on first
    /// connect and compares on later ones gets the property the product promises: the same peer,
    /// or a refusal. Addresses change; identities do not.
    pub fn peer_identity(&self) -> [u8; IDENTITY_KEY_LEN] {
        self.peer_identity
    }

    /// Current state.
    pub fn state(&self) -> LinkState {
        self.state
    }

    /// The address this end's socket is bound to.
    ///
    /// Needed by anything that reports *where* a session is running from -- the session layer's own
    /// bookkeeping, and a UI that names the path. `peer_addr` alone cannot answer it, and inventing
    /// a placeholder would put a wrong address in a log or a screen.
    pub fn local_addr(&self) -> SocketAddr {
        self.socket.local_addr().unwrap_or_else(|_| {
            SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
        })
    }

    /// The peer's address, as observed on the wire.
    pub fn peer_addr(&self) -> SocketAddr {
        *self.peer.read().unwrap()
    }

    /// Live measurements.
    pub fn metrics(&self) -> LinkMetrics {
        let us = self.rtt_us.load(Ordering::Relaxed);
        LinkMetrics {
            // `Some(0)` is meaningful and distinct from `None`: it says the path was measured and
            // the round trip is under a millisecond.
            rtt_ms: if us == RTT_UNMEASURED { None } else { Some((us / 1000) as u32) },
            is_ipv6: self.peer_addr().is_ipv6(),
            sent: self.sent.load(Ordering::Relaxed),
            received: self.received.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
        }
    }

    /// Missing authenticated sequence numbers in the settled part of the receive window.
    pub fn receive_loss_percent(&self) -> Option<f64> {
        self.recv_window.lock().unwrap().loss_percent()
    }

    /// Marks the link closed.
    pub fn close(&mut self) {
        self.state = LinkState::Disconnected;
    }

    // --- internals -------------------------------------------------------

    /// Reads one datagram, or `None` on timeout.
    ///
    /// A timeout is distinguished from every other socket error: only `WouldBlock`/`TimedOut` mean
    /// "nothing arrived", and treating a real error as quiet would turn a broken socket into a
    /// silently idle link.
    fn recv_message_raw(socket: &UdpSocket) -> Result<Option<(Vec<u8>, SocketAddr)>, io::Error> {
        let mut buf = [0u8; RECV_BUF];
        match socket.recv_from(&mut buf) {
            Ok((n, from)) => Ok(Some((buf[..n].to_vec(), from))),
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                Ok(None)
            }
            // A connection reset on a UDP socket is the OS reporting an ICMP port-unreachable for
            // an earlier datagram. Windows surfaces it on the *next* socket call, so a probe to a
            // closed port makes the following `recv_from` fail rather than time out.
            //
            // This must not be fatal. In a punch phase most candidates are unreachable — that is
            // what a candidate sweep *is* — so treating "that address has nothing listening" as an
            // error would abort the sweep on the first dead candidate and report a protocol
            // failure for what is simply an empty address.
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Reads at most one datagram from the chosen peer within the current retry interval.
    fn recv_from_peer_before(
        socket: &UdpSocket,
        peer: SocketAddr,
        until: Instant,
    ) -> io::Result<Option<Message>> {
        let remaining = until.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(None);
        }
        socket.set_read_timeout(Some(remaining))?;
        match Self::recv_message_raw(socket)? {
            Some((buf, from)) if from == peer => Ok(Message::decode(&buf).ok()),
            _ => Ok(None),
        }
    }
}

/// Orders candidates for racing.
///
/// IPv6 first, then IPv4, and non-advertisable entries dropped. The ordering is a *starting guess*
/// only: the spec is explicit that "having IPv6" must never be treated as "IPv6 is better", since
/// some carriers interconnect v6 worse than v4. What settles it is which path completes first —
/// which is why the race exists and this function only decides who goes first.
pub fn order_candidates(candidates: &[Candidate]) -> Vec<Candidate> {
    let mut usable: Vec<Candidate> = candidates
        .iter()
        .copied()
        .filter(|c| c.is_advertisable())
        .collect();
    usable.sort_by_key(|c| if c.addr.is_ipv6() { 0 } else { 1 });
    usable
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    fn loopback_pair() -> (UdpSocket, UdpSocket) {
        let a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").unwrap();
        (a, b)
    }

    #[test]
    fn recv_window_loss_counts_only_settled_unique_datagrams() {
        let mut w = RecvWindow::new();
        assert!(w.loss_percent().is_none());
        for seq in 0..128 {
            if seq != 2 && seq != 126 { assert!(w.accept(seq)); }
        }
        assert_eq!(w.loss_percent(), Some(100.0 / 64.0));
        assert!(w.accept(2));
        assert!(!w.accept(2));
        assert_eq!(w.loss_percent(), Some(0.0));
    }

    #[test]
    fn recv_window_accepts_reordering_within_the_window() {
        // The property file transfer depends on: a burst that the network reorders is delivered,
        // exactly once each, without being mistaken for a replay.
        let mut w = RecvWindow::new();
        assert!(w.accept(1));
        assert!(w.accept(3), "ahead-of-highest is normal");
        assert!(w.accept(2), "a datagram that arrives one behind the newest is reordering, not replay");
        assert!(!w.accept(2), "the same datagram twice is a duplicate");
        assert!(w.accept(3000), "jumping far ahead shifts the window");
        assert!(!w.accept(3), "a datagram from before the jump, now beyond the window's reach");
    }

    #[test]
    fn recv_window_matches_an_exact_once_oracle_over_bursty_traffic() {
        // The window is bit arithmetic, and bit arithmetic is where hand-computed expectations go
        // to die. This property test compares it against a trivially-correct oracle -- a HashSet
        // plus "within RECV_WINDOW of the newest" -- over deterministic pseudo-random traffic
        // that advances, lags, repeats and jumps like a real burst does.
        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut xorshift = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut w = RecvWindow::new();
        let mut delivered = std::collections::HashSet::new();
        let mut highest = 0u32;
        for _ in 0..20_000 {
            let seq = match xorshift() % 100 {
                0..=59 => highest + (xorshift() % 4) as u32,         // the common case: steady advance
                60..=79 => highest.saturating_sub((xorshift() % 300) as u32), // lagging reorders
                _ => highest + (xorshift() % 5000) as u32,           // occasional big jumps
            };
            let accepted = w.accept(seq);
            let within_window = seq > highest || highest - seq < RECV_WINDOW;
            let oracle = within_window && !delivered.contains(&seq);
            assert_eq!(accepted, oracle, "seq={seq} highest={highest}");
            if accepted {
                delivered.insert(seq);
            }
            if seq > highest {
                highest = seq;
            }
        }
    }

    #[test]
    fn recv_window_boundary_is_exclusive_at_the_reach() {
        let mut w = RecvWindow::new();
        w.accept(50);
        w.accept(50 + RECV_WINDOW);
        // The jump puts the old value exactly one past the last in-window offset: the bit has
        // shifted out of the window, so the datagram is treated as too old, not as seen.
        assert!(!w.accept(50));
        // One inside the edge is still accepted exactly once.
        let edge = 50 + RECV_WINDOW - 1;
        assert!(w.accept(edge));
        assert!(!w.accept(edge));
    }


    #[test]
    fn peer_port_migration_waits_for_authenticated_round_trip() {
        let (a, b) = loopback_pair();
        let old_b = b.local_addr().unwrap();
        let accept = thread::spawn(move || Link::accept(b, &Identity::generate(), Duration::from_secs(3)).unwrap());
        let a = Link::connect(a, old_b, &Identity::generate(), Duration::from_secs(3)).unwrap();
        let mut b = accept.join().unwrap();
        b.socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let new_b = b.local_addr();
        b.send(b"rebound").unwrap();
        assert_eq!(a.recv(Duration::from_secs(1)).unwrap().unwrap(), b"rebound");
        assert_eq!(a.peer_addr(), old_b);
        b.pump(Duration::from_millis(100)).unwrap();
        a.pump(Duration::from_millis(100)).unwrap();
        assert_eq!(a.peer_addr(), new_b);
        a.send(b"new path").unwrap();
        assert_eq!(b.recv(Duration::from_secs(1)).unwrap().unwrap(), b"new path");
    }

    #[test]
    fn two_peers_punch_through_and_exchange_encrypted_data() {
        // The end-to-end property this whole crate exists for: two independent sockets, a
        // handshake, and a payload that arrives intact.
        let (sa, sb) = loopback_pair();
        let addr_b = sb.local_addr().unwrap();
        let id_a = Identity::generate();
        let id_b = Identity::generate();

        let responder = thread::spawn(move || {
            let link = Link::accept(sb, &id_b, Duration::from_secs(5)).expect("accept");
            let got = link.recv(Duration::from_secs(5)).expect("recv").expect("payload");
            link.send(b"pong-from-b").expect("reply");
            (got, link.peer_addr())
        });

        let link_a = Link::connect(sa, addr_b, &id_a, Duration::from_secs(5)).expect("connect");
        assert_eq!(link_a.state(), LinkState::Direct);
        link_a.send(b"ping-from-a").expect("send");
        let reply = link_a.recv(Duration::from_secs(5)).expect("recv").expect("reply");
        assert_eq!(reply, b"pong-from-b");

        let (from_b, observed_addr) = responder.join().unwrap();
        assert_eq!(from_b, b"ping-from-a", "payload must survive the round trip unchanged");
        assert!(observed_addr.ip().is_loopback(), "responder learned the peer from traffic");
    }

    #[test]
    fn handshake_completes_and_rtt_is_measured() {
        let (sa, sb) = loopback_pair();
        let addr_b = sb.local_addr().unwrap();
        let responder = thread::spawn(move || {
            let link =
                Link::accept(sb, &Identity::generate(), Duration::from_secs(5)).expect("accept");
            // Keep serving while the peer measures.
            //
            // This is not test scaffolding — it is how the engine is meant to be used. `Link` is
            // **not self-driving**: keep-alives are answered inside `recv`, so a peer that has
            // stopped reading has stopped answering, and the other side's round-trip measurement
            // will time out. The SDK wraps this loop in a thread so callers never see it.
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                let _ = link.recv(Duration::from_millis(200));
            }
        });
        let link = Link::connect(sa, addr_b, &Identity::generate(), Duration::from_secs(5))
            .expect("connect");
        let rtt = link.measure_rtt(Duration::from_secs(2)).expect("rtt");
        assert!(rtt < Duration::from_secs(1), "loopback rtt should be tiny, got {rtt:?}");
        assert!(link.metrics().rtt_ms.is_some());
        assert!(!link.metrics().is_ipv6, "loopback v4");
        responder.join().unwrap();
    }

    #[test]
    fn a_responder_that_starts_late_still_links_because_the_hello_is_resent() {
        // The failure this test exists for, measured on a real path: the responder finishes its
        // punch *after* the initiator has sent its first Hello, so the first Hello lands on a socket
        // that is not yet accepting. When the Hello was sent once, the responder then waited out its
        // whole budget for a message that would never be sent again, flipped to initiator, and the
        // two ends deadlocked as two initiators -- the connection still happened, but only after
        // several minutes and several rounds.
        //
        // The delay here is deliberately longer than the read timeout, so the first Hello is
        // certainly gone before anyone is listening.
        let sa = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sb = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_b = sb.local_addr().unwrap();

        // Both identities are generated here and their public halves kept, because the property
        // worth asserting is *whose* key each side ended up holding -- each side must see the
        // other's, not its own, which a test that only checked "both linked" would not catch.
        let initiator_identity = Identity::generate();
        let responder_identity = Identity::generate();
        let initiator_pk = initiator_identity.public_key();
        let responder_pk = responder_identity.public_key();

        let responder = thread::spawn(move || {
            thread::sleep(Duration::from_millis(700));
            Link::accept(sb, &responder_identity, Duration::from_secs(6))
        });

        let link = Link::handshake(
            sa,
            addr_b,
            &initiator_identity,
            Duration::from_secs(6),
            SessionId::random(),
        )
        .expect("a resent Hello must reach a responder that started late");
        let accepted = responder.join().unwrap().expect("responder must link");
        assert_eq!(
            link.peer_identity(),
            responder_pk,
            "the initiator must hold the responder's identity"
        );
        assert_eq!(
            accepted.peer_identity(),
            initiator_pk,
            "the responder must hold the initiator's identity"
        );
    }

    #[test]
    fn two_initiators_converge_on_one_session_and_can_therefore_decrypt() {
        // The gap this closes. Both ends can end up initiating -- typically after one side's accept
        // timed out and it flipped while the other was still initiating -- and before the
        // arbitration they would each wait for a HelloAck the other never sent, until both budgets
        // expired. A connection still happened, eventually, but only by retrying until the phases
        // happened to line up.
        //
        // Linking is not enough to assert: the session id feeds the key derivation, so two ends that
        // each kept their own session would both "succeed" and then fail to decrypt anything. The
        // assertion that matters is an actual encrypted round trip.
        let sa = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sb = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_a = sa.local_addr().unwrap();
        let addr_b = sb.local_addr().unwrap();

        let id_a = Identity::generate();
        let id_b = Identity::generate();
        let pk_a = id_a.public_key();
        let pk_b = id_b.public_key();

        // Both sides initiate, with independently chosen session ids: neither knows the other's, so
        // the winner has to be decided by the comparison, not by who asked first.
        let a = thread::spawn(move || {
            Link::handshake(sa, addr_b, &id_a, Duration::from_secs(5), SessionId::random())
        });
        let b = thread::spawn(move || {
            Link::handshake(sb, addr_a, &id_b, Duration::from_secs(5), SessionId::random())
        });

        let link_a = a.join().unwrap().expect("both initiators must converge");
        let link_b = b.join().unwrap().expect("both initiators must converge");
        assert_eq!(link_a.peer_identity(), pk_b);
        assert_eq!(link_b.peer_identity(), pk_a);

        // The decisive check: same session, therefore same key, therefore the peer can read it.
        link_a.send(b"both-initiated").expect("send");
        let mut received = None;
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && received.is_none() {
            received = link_b.recv(Duration::from_millis(200)).expect("recv");
        }
        assert_eq!(
            received.as_deref(),
            Some(&b"both-initiated"[..]),
            "the two ends must have derived the same key, which requires the same session"
        );
    }

    #[test]
    fn a_liveness_probe_keeps_application_data_for_the_next_recv() {
        // The probe has to read the socket to see its own Pong, and on a shared socket that means it
        // also sees the peer's data. The obvious implementation drops what it sees, which loses
        // exactly the traffic the probe exists to protect -- silently, because the application
        // simply never receives it and blames the peer.
        //
        // Deterministic rather than timing-dependent: the payload is sent *before* the probe starts,
        // so it is already sitting in the socket when the probe reads. The peer never answers the
        // probe's Ping (it is not reading), so the probe times out -- and the payload must still be
        // waiting afterwards.
        let (sa, sb) = loopback_pair();
        let addr_b = sb.local_addr().unwrap();
        let id_a = Identity::generate();
        let id_b = Identity::generate();

        let responder = thread::spawn(move || {
            let link = Link::accept(sb, &id_b, Duration::from_secs(5)).expect("accept");
            link.send(b"sent-during-probe").expect("send");
            // Hold the link open while staying out of the way: no recv, so the probe's Ping goes
            // unanswered and the probe must time out.
            thread::sleep(Duration::from_secs(2));
            link
        });

        let link_a = Link::connect(sa, addr_b, &id_a, Duration::from_secs(5)).expect("connect");
        assert!(
            link_a.measure_rtt(Duration::from_millis(300)).is_err(),
            "nobody answers the ping, so the probe must report failure"
        );

        let got = link_a
            .recv(Duration::from_secs(2))
            .expect("recv")
            .expect("the payload that arrived during the probe must still be delivered");
        assert_eq!(got, b"sent-during-probe");
        responder.join().unwrap();
    }

    #[test]
    fn an_accepting_end_probes_the_peers_it_was_told_about() {
        // The property a NAT'd product path rests on: the machine being controlled must *send*
        // before anything can reach it, because nothing it sends means no mapping means its NAT
        // drops the caller's probes. It cannot know where to send by itself, so the probes go to the
        // peers the signalling service named -- and they must go out from the accepting socket,
        // since a mapping belongs to a source port.
        //
        // Loopback has no NAT, so what is asserted here is the half that is testable: the probes are
        // actually sent, and the same call still completes a handshake. That the probes open a real
        // mapping was verified on two machines, with a sniffer showing zero packets arriving before
        // this change.
        let (sa, sb) = loopback_pair();
        let addr_a = sa.local_addr().unwrap();
        let addr_b = sb.local_addr().unwrap();
        let id_a = Identity::generate();
        let id_b = Identity::generate();
        let pk_a = id_a.public_key();
        let pk_b = id_b.public_key();

        let accepting = thread::spawn(move || {
            Link::accept_with_probe(sb, &id_b, Duration::from_secs(4), &[addr_a], &|| false)
        });

        // A must see B's probe before it does anything itself. B was given A's address and nothing
        // else, so a probe arriving proves the direction.
        sa.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut buf = [0u8; 512];
        let (n, from) = sa.recv_from(&mut buf).expect("the accepting end must probe us");
        assert_eq!(from, addr_b, "the probe must come from the accepting socket");
        assert!(
            matches!(Message::decode(&buf[..n]), Ok(Message::Punch { .. })),
            "the probe must be a punch, not something else"
        );

        let link = Link::handshake(sa, addr_b, &id_a, Duration::from_secs(4), SessionId::random())
            .expect("the handshake must still complete");
        let accepted = accepting.join().unwrap().expect("accept must complete");
        assert_eq!(link.peer_identity(), pk_b);
        assert_eq!(accepted.peer_identity(), pk_a);
    }

    #[test]
    fn a_caller_supplied_accept_cadence_changes_the_probe_rate() {
        // The controlled end is half of the punch: it must send, or its NAT mapping never opens
        // and the caller's probes are dropped. So a strategy layer that tuned `punch_interval_ms`
        // has to reach this side too, and the observable is the rate at which a fake peer sees
        // punches. `link_is_dead`-style timing heuristics are not involved here: this is the
        // probe loop itself.
        let probes_in = |punch_interval: Duration| -> usize {
            let prober = UdpSocket::bind("127.0.0.1:0").expect("prober socket");
            let target = UdpSocket::bind("127.0.0.1:0").expect("target socket");
            let target_addr = target.local_addr().expect("target address");
            target
                .set_read_timeout(Some(Duration::from_millis(300)))
                .expect("read timeout");
            let identity = Identity::generate();
            let accepting = thread::spawn(move || {
                Link::accept_with_probe_cadence(
                    prober,
                    &identity,
                    Duration::from_millis(300),
                    &[target_addr],
                    &|| false,
                    punch_interval,
                )
            });
            let mut buffer = [0u8; 512];
            let mut punches = 0;
            let deadline = Instant::now() + Duration::from_millis(300);
            while Instant::now() < deadline {
                match target.recv_from(&mut buffer) {
                    Ok((n, _)) if matches!(Message::decode(&buffer[..n]), Ok(Message::Punch { .. })) => {
                        punches += 1;
                    }
                    Ok(_) => {}
                    // The fake peer never answers, so the accepting end runs out its budget and
                    // stops probing; the read timeout is how this watcher learns that.
                    Err(_) => break,
                }
            }
            let _ = accepting.join();
            punches
        };

        let fast = probes_in(Duration::from_millis(40));
        let slow = probes_in(Duration::from_millis(250));
        assert!(
            fast >= 5,
            "a 40 ms accept cadence must probe several times in 300 ms, saw {fast}"
        );
        assert!(
            slow <= 2,
            "a 250 ms accept cadence must not probe at the fast rate, saw {slow}"
        );
    }

    #[test]
    fn idleness_is_measured_from_traffic_that_arrived() {
        // Liveness must be judged from what actually arrived, not from a probe. A probe answers the
        // peer's probes while it measures, so two stalled ends keep each other looking alive -- seen
        // on real machines as a caller reporting `Direct` for thirteen minutes against a peer whose
        // application had stopped.
        let (sa, sb) = loopback_pair();
        let addr_b = sb.local_addr().unwrap();
        let id_a = Identity::generate();
        let id_b = Identity::generate();

        let responder = thread::spawn(move || {
            let link = Link::accept(sb, &id_b, Duration::from_secs(5)).expect("accept");
            link.send(b"hello").expect("send");
            thread::sleep(Duration::from_millis(1200));
            link
        });

        let link_a = Link::connect(sa, addr_b, &id_a, Duration::from_secs(5)).expect("connect");
        assert!(
            link_a.idle_for() < Duration::from_millis(200),
            "measured from establishment, so a fresh link is barely idle"
        );

        // Read the payload: now something has arrived, and idleness restarts from it.
        let got = link_a.recv(Duration::from_secs(2)).expect("recv").expect("payload");
        assert_eq!(got, b"hello");
        let fresh = link_a.idle_for();
        assert!(fresh < Duration::from_millis(500), "just received, so barely idle: {fresh:?}");

        // Then nothing more arrives, and the age of the last arrival grows past any threshold.
        thread::sleep(Duration::from_millis(600));
        let older = link_a.idle_for();
        assert!(
            older > fresh,
            "idleness must grow while nothing arrives: {older:?} vs {fresh:?}"
        );
        responder.join().unwrap();
    }

    #[test]
    fn a_noisy_socket_cannot_extend_a_callers_timeout() {
        // The failure this pins, which wedged a supervisor for a whole test run: the read loops used to
        // rely on the per-read timeout, which only holds while the socket goes *quiet*. Data arriving
        // faster than that timeout means every read returns immediately and the loop never times out,
        // so `recv` and `measure_rtt` blocked indefinitely -- and all it takes is somebody sending
        // anything to the port, which includes a peer's own hole-punch probes.
        let (sa, sb) = loopback_pair();
        let addr_b = sb.local_addr().unwrap();
        let id_a = Identity::generate();
        let id_b = Identity::generate();

        let responder = thread::spawn(move || {
            let link = Link::accept(sb, &id_b, Duration::from_secs(5)).expect("accept");
            // A steady stream of datagrams that are *not* what A is waiting for: no reply, no pong.
            let noise = b"not-a-nearlink-datagram";
            let until = Instant::now() + Duration::from_secs(4);
            while Instant::now() < until {
                let _ = link.send(noise);
                thread::sleep(Duration::from_millis(5));
            }
            link
        });

        let link_a = Link::connect(sa, addr_b, &id_a, Duration::from_secs(5)).expect("connect");
        // Give the noise a moment to start, so the calls below are certainly made while it is arriving.
        thread::sleep(Duration::from_millis(200));

        let started = Instant::now();
        let rtt = link_a.measure_rtt(Duration::from_millis(300));
        assert!(
            rtt.is_err(),
            "no pong is coming, so the measurement must fail rather than hang"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "measure_rtt must return within its timeout even while datagrams keep arriving; took {:?}",
            started.elapsed()
        );

        let started = Instant::now();
        let _ = link_a.recv(Duration::from_millis(300));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "recv must return within its timeout even while datagrams keep arriving; took {:?}",
            started.elapsed()
        );
        responder.join().unwrap();
    }

    #[test]
    fn connect_to_a_dead_address_gives_up_within_budget() {
        // Nothing is listening on this port. The call must return within the budget rather than
        // hang — a connection attempt that hangs is worse than one that fails, because the user
        // cannot tell the difference between "slow" and "broken".
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead = "127.0.0.1:9".parse().unwrap();
        let budget = Duration::from_millis(600);
        let start = Instant::now();
        let result = Link::connect(socket, dead, &Identity::generate(), budget);
        assert!(matches!(result, Err(LinkError::NoPathWithinBudget)));
        assert!(start.elapsed() < budget + Duration::from_millis(600), "must respect its budget");
    }

    #[test]
    fn a_packet_from_a_different_session_does_not_open_a_link() {
        // Stale traffic from an earlier attempt must not be mistaken for this one.
        let sa = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sb = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_a = sa.local_addr().unwrap();
        let addr_b = sb.local_addr().unwrap();
        let foreign = SessionId::random();
        thread::spawn(move || {
            // The responder's socket sends a punch for a session the initiator never started.
            let _ = sb.send_to(&Message::Punch { session: foreign }.encode(), addr_a);
            thread::sleep(Duration::from_millis(400));
        });
        let result = Link::connect(sa, addr_b, &Identity::generate(),
                                   Duration::from_millis(500));
        assert!(matches!(result, Err(LinkError::NoPathWithinBudget)),
                "a foreign session must not satisfy the punch phase");
    }

    #[test]
    fn oversized_payload_is_rejected_at_the_caller() {
        let (sa, sb) = loopback_pair();
        let addr_b = sb.local_addr().unwrap();
        let responder = thread::spawn(move || {
            let link = Link::accept(sb, &Identity::generate(), Duration::from_secs(5)).unwrap();
            let _ = link.recv(Duration::from_millis(200));
        });
        let link = Link::connect(sa, addr_b, &Identity::generate(), Duration::from_secs(5)).unwrap();
        let huge = vec![0u8; MAX_PAYLOAD + 100];
        assert!(link.send(&huge).is_err(), "the engine must not silently fragment");
        let _ = responder.join();
    }

    #[test]
    fn accept_completes_when_the_initiator_opens_with_a_hello() {
        // Regression: the initiator in this project punches first and then handshakes immediately,
        // so the responder's *first* inbound packet is often a Hello rather than a Punch. An earlier
        // `accept` acknowledged that Hello and then waited for a second one that never came, and the
        // run reported "handshake failed: no direct path" on a path that was demonstrably open --
        // for as long as the budget lasted, on every reconnect.
        //
        // This test drives the responder with a Hello as its very first packet and requires the link
        // to come up.
        let (responder_sock, initiator_sock) = loopback_pair();
        let responder_addr = responder_sock.local_addr().unwrap();
        let identity_r = Identity::generate();
        let identity_i = Identity::generate();
        // Capture what we compare against before the identity moves into the responder thread.
        let expected_r = identity_r.public_key();
        let expected_i = identity_i.public_key();

        let responder = thread::spawn(move || {
            Link::accept(responder_sock, &identity_r, Duration::from_secs(5))
        });

        // The initiator: punch once (to open the path, as PunchAttempt does), then handshake.
        let session = SessionId::random();
        initiator_sock.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
        let mut buf = [0u8; 512];
        for _ in 0..20 {
            let _ = initiator_sock.send_to(&Message::Punch { session }.encode(), responder_addr);
            if initiator_sock.recv_from(&mut buf).is_ok() {
                break;
            }
        }
        let link_i = Link::handshake(
            initiator_sock,
            responder_addr,
            &identity_i,
            Duration::from_secs(5),
            session,
        )
        .expect("initiator should complete against a responder that handles a first-packet Hello");

        let link_r = responder.join().unwrap().expect("responder must complete");
        assert_eq!(link_i.peer_identity(), expected_r, "initiator authenticated the responder");
        assert_eq!(link_r.peer_identity(), expected_i, "responder authenticated the initiator");
    }

    #[test]
    fn only_the_claimed_accept_reaches_the_caller() {
        // The residual race this pins: a listener on two address families receives one caller's
        // Hello on both, and the caller keeps the first handshake it completes. An accept that
        // answers before it owns the session therefore lets the caller keep a link the listener
        // never installs -- both ends report Direct and no application byte arrives. The claim has
        // to happen before the answer, so the losing accept never completes its caller's handshake
        // at all. One caller here dials both families, exactly as the SDK's establish() does.
        let responders: Vec<UdpSocket> = (0..2)
            .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
            .collect();
        let responder_addrs: Vec<SocketAddr> = responders
            .iter()
            .map(|socket| socket.local_addr().unwrap())
            .collect();
        let callers: Vec<UdpSocket> = (0..2)
            .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
            .collect();
        let caller_addrs: Vec<SocketAddr> = callers
            .iter()
            .map(|socket| socket.local_addr().unwrap())
            .collect();
        let responder_identities: Vec<Identity> = (0..2).map(|_| Identity::generate()).collect();
        let caller_identities: Vec<Identity> = (0..2).map(|_| Identity::generate()).collect();

        let claimed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut accepts = Vec::new();
        for (socket, identity) in responders.into_iter().zip(responder_identities) {
            let claimed = claimed.clone();
            accepts.push(thread::spawn(move || {
                let claim = || {
                    claimed
                        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                        .is_ok()
                };
                let release = || {
                    claimed.store(false, Ordering::SeqCst);
                };
                let claim = AcceptClaim { claim: &claim, release: &release };
                Link::accept_with_probe_arbitrated(
                    socket,
                    &identity,
                    Duration::from_secs(2),
                    &[],
                    &|| false,
                    PUNCH_INTERVAL,
                    &claim,
                )
            }));
        }
        let mut dials = Vec::new();
        for ((socket, identity), peer) in callers
            .into_iter()
            .zip(caller_identities)
            .zip(responder_addrs.iter().copied())
        {
            dials.push(thread::spawn(move || {
                Link::handshake(socket, peer, &identity, Duration::from_secs(2), SessionId::random())
            }));
        }

        let accepts: Vec<Result<Link, LinkError>> =
            accepts.into_iter().map(|thread| thread.join().unwrap()).collect();
        let dials: Vec<Result<Link, LinkError>> =
            dials.into_iter().map(|thread| thread.join().unwrap()).collect();

        let owner = accepts
            .iter()
            .position(|result| result.is_ok())
            .expect("exactly one accept must own the session");
        let answered = dials
            .iter()
            .position(|result| result.is_ok())
            .expect("only the accepted caller can complete a handshake");
        assert_eq!(
            owner, answered,
            "the caller that completed is not the one the listener claimed"
        );
        assert_eq!(
            accepts[owner].as_ref().unwrap().peer_addr(),
            caller_addrs[owner],
            "the link must belong to the caller whose handshake completed"
        );
        let loser = accepts.iter().position(|result| result.is_err()).unwrap();
        assert!(
            matches!(&accepts[loser], Err(LinkError::SessionClaimed)),
            "the losing accept must report the claim, got {:?}",
            accepts[loser].as_ref().err().map(|error| error.to_string())
        );
        assert!(
            matches!(&dials[loser], Err(LinkError::NoPathWithinBudget)),
            "the unanswered caller must time out rather than complete a second handshake, got {:?}",
            dials[loser].as_ref().err().map(|error| error.to_string())
        );
    }

    #[test]
    fn candidates_are_ordered_v6_first_but_only_as_a_starting_guess() {
        use std::net::{IpAddr, Ipv4Addr};
        let v4 = Candidate { addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 1) };
        let v6 = Candidate { addr: SocketAddr::new(IpAddr::V6("2408:823c::5".parse().unwrap()), 1) };
        let bogus = Candidate { addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1) };
        let ordered = order_candidates(&[v4, v6, bogus]);
        assert_eq!(ordered.len(), 2, "unadvertisable candidates are dropped");
        assert!(ordered[0].addr.is_ipv6(), "v6 goes first");
    }
}
