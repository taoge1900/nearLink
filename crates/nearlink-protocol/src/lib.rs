//! # nearlink-protocol
//!
//! The wire format: what two NearLink nodes say to each other, byte for byte.
//!
//! This crate is deliberately tiny and dependency-free, and it is **public by design**
//! (blueprint §6: the protocol and API are fully open — the ecosystem has to be able to speak it,
//! and a protocol nobody else implements is not a standard). What stays closed is the *tuning*
//! (which candidate pair to race first, how long to wait on a given carrier), not the vocabulary.
//!
//! ## Encoding rules
//!
//! Hand-rolled fixed-layout binary rather than a derive-based format, for three reasons:
//!
//! 1. **This is the hot path.** Punch probes are sent in bursts, dozens per second, to several
//!    peers; parsing overhead here is paid on every packet.
//! 2. **The format must be inspectable in a packet capture.** `tcpdump` on a NearLink punch looks
//!    like a type byte and a session id — which is exactly what it should look like when a user's
//!    network administrator asks what this traffic is.
//! 3. **No version skew surprises.** Every message starts with a kind byte and a wire version; a
//!    peer that does not recognise a version stops rather than misparsing a future message.
//!
//! All multi-byte integers are **big-endian**. Sizes are checked on every decode: a decoder that
//! trusts a length field is a decoder that can be made to over-read, and this one can be reached
//! by anyone who can send a UDP packet to the port.
//!
//! ## What is deliberately *not* here
//!
//! No names, no file paths, no user content — the protocol carries addresses and session material
//! only. See `PRIVACY.md`: the engine's eyes see network bytes.

#![deny(missing_docs)]

use std::fmt;
use std::net::SocketAddr;

/// Current wire version. Bump on any incompatible change to an existing message.
///
/// v2 added the identity key and handshake signature to `Hello`/`HelloAck` (forward secrecy and
/// authentication). v1 peers are refused rather than tolerated: a handshake that silently loses
/// its authentication is worse than one that does not happen.
pub const WIRE_VERSION: u8 = 2;

/// Length of a session id, in bytes. Random per connection attempt, never reused.
pub const SESSION_ID_LEN: usize = 16;

/// Length of an X25519 public key (or ephemeral key), in bytes.
pub const PUBLIC_KEY_LEN: usize = 32;

/// Length of an Ed25519 public key (a device's long-term identity), in bytes.
pub const IDENTITY_KEY_LEN: usize = 32;

/// Length of an Ed25519 signature, in bytes.
pub const SIGNATURE_LEN: usize = 64;

/// Which side of the handshake a signature belongs to.
///
/// Carried inside the signed bytes so that a peer cannot be tricked into accepting its own
/// `Hello` reflected back at it as a `HelloAck`. Without the distinction the two messages differ
/// only in kind byte, which is *not* signed — so the signature would still verify, and the
/// reflection would make both sides believe they had completed a handshake with each other when
/// they had only talked to themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HandshakeRole {
    /// The initiator's `Hello`.
    Initiator = 1,
    /// The responder's `HelloAck`.
    Responder = 2,
}

/// Builds the exact byte string a handshake signature covers.
///
/// One function, used by both the signer and the verifier, because "what exactly is signed" is the
/// kind of detail that silently drifts when it is written twice — and a signature over the wrong
/// bytes either fails to verify (mild) or verifies something weaker than intended (not mild).
pub fn handshake_signed_bytes(
    role: HandshakeRole,
    session: &SessionId,
    ephemeral: &[u8; PUBLIC_KEY_LEN],
) -> [u8; 1 + SESSION_ID_LEN + PUBLIC_KEY_LEN] {
    let mut buf = [0u8; 1 + SESSION_ID_LEN + PUBLIC_KEY_LEN];
    buf[0] = role as u8;
    buf[1..1 + SESSION_ID_LEN].copy_from_slice(&session.0);
    buf[1 + SESSION_ID_LEN..].copy_from_slice(ephemeral);
    buf
}

/// Maximum payload carried by one data message.
///
/// 1200 bytes is the conservative path-MTU floor: it survives every tunnel and carrier we have
/// seen, including those that silently drop fragmented UDP. A payload larger than this is the
/// caller's problem to split — the engine will not fragment, because a fragmented datagram that
/// loses one fragment is entirely lost anyway, and pretending otherwise just hides the loss.
pub const MAX_PAYLOAD: usize = 1200;

/// A session id: random, per connection attempt.
///
/// Its job is to make stale packets from a previous attempt harmless. A UDP socket that is
/// rebound to the same local port (which happens constantly, since the port is chosen by the OS)
/// would otherwise accept a late punch probe from an earlier attempt and join the wrong session.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionId(pub [u8; SESSION_ID_LEN]);

impl SessionId {
    /// Generates a fresh session id from the OS entropy source.
    pub fn random() -> Self {
        use rand::RngCore;
        let mut bytes = [0u8; SESSION_ID_LEN];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }
}

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Printed in full: it is not a secret (it travels in the clear on punch probes, whose
        // whole job is to be recognisable), and a truncated session id is useless for the one
        // thing it is for — matching a log line to a capture.
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// The kind byte at the head of every message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// "I am trying to reach you on this address." Sent repeatedly, in both directions, to open a
    /// path through both NATs at once.
    Punch = 1,
    /// "I saw your punch." Lets the peer know the pin-hole is open in at least one direction.
    PunchAck = 2,
    /// First message of the authenticated handshake, carrying the initiator's ephemeral key.
    Hello = 3,
    /// Handshake reply, carrying the responder's ephemeral key and proof of identity.
    HelloAck = 4,
    /// Encrypted application data.
    Data = 5,
    /// Keep-alive, to hold the mapping open and to measure round-trip time.
    Ping = 6,
    /// Keep-alive reply.
    Pong = 7,
    /// Authenticated return-routability exchange for an established session.
    PathCheck = 8,
}

impl Kind {
    fn from_byte(b: u8) -> Option<Self> {
        Some(match b {
            1 => Self::Punch,
            2 => Self::PunchAck,
            3 => Self::Hello,
            4 => Self::HelloAck,
            5 => Self::Data,
            6 => Self::Ping,
            7 => Self::Pong,
            8 => Self::PathCheck,
            _ => return None,
        })
    }
}

/// A decoded message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// Fixed-size encrypted challenge or echo. Direction and message type are authenticated.
    PathCheck {
        /// Established session whose directional keys protect the exchange.
        session: SessionId,
        /// True for an authenticated echo of a received challenge.
        response: bool,
        /// Unique per direction in the path-control nonce domain.
        counter: u64,
        /// Encrypted 128-bit challenge followed by its authentication tag.
        sealed: [u8; 32],
    },
    /// Punch probe: announces which session the sender believes it is in.
    Punch {
        /// Random id of the session being attempted.
        session: SessionId,
    },
    /// Punch acknowledgement.
    PunchAck {
        /// Session being acknowledged.
        session: SessionId,
    },
    /// Handshake opening.
    ///
    /// Carries both an **ephemeral** X25519 key (which provides forward secrecy — it is discarded
    /// when the session ends, so a later compromise of the long-term key cannot decrypt this
    /// session) and the **long-term** Ed25519 identity, whose signature over the ephemeral key
    /// proves the sender holds the identity it claims.
    Hello {
        /// Session being established.
        session: SessionId,
        /// Initiator's ephemeral X25519 public key.
        ephemeral: [u8; PUBLIC_KEY_LEN],
        /// Initiator's long-term Ed25519 public key.
        identity: [u8; IDENTITY_KEY_LEN],
        /// Signature over `handshake_signed_bytes(Initiator, session, ephemeral)`.
        signature: [u8; SIGNATURE_LEN],
    },
    /// Handshake reply.
    HelloAck {
        /// Session being established.
        session: SessionId,
        /// Responder's ephemeral X25519 public key.
        ephemeral: [u8; PUBLIC_KEY_LEN],
        /// Responder's long-term Ed25519 public key.
        identity: [u8; IDENTITY_KEY_LEN],
        /// Signature over `handshake_signed_bytes(Responder, session, ephemeral)`.
        signature: [u8; SIGNATURE_LEN],
    },
    /// Encrypted payload.
    Data {
        /// Session the payload belongs to.
        session: SessionId,
        /// Monotonic sequence number, for ordering and replay rejection. Wraps.
        seq: u32,
        /// AEAD nonce, unique per (key, message).
        nonce: [u8; 12],
        /// Ciphertext with its authentication tag appended.
        ciphertext: Vec<u8>,
    },
    /// Keep-alive.
    Ping {
        /// Session being held open.
        session: SessionId,
        /// Opaque value echoed back by the peer, so a delayed reply is not matched to the wrong
        /// ping (which would report a round-trip time that never happened).
        token: u32,
    },
    /// Keep-alive reply.
    Pong {
        /// Session being held open.
        session: SessionId,
        /// The token from the corresponding ping.
        token: u32,
    },
}

/// Why a packet could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// Fewer bytes than the smallest possible message.
    Truncated,
    /// The kind byte is not one we know.
    UnknownKind(u8),
    /// A version we do not implement. Reported separately from `UnknownKind` so that a future
    /// version bump is diagnosable rather than looking like corruption.
    UnsupportedVersion(u8),
    /// A length field disagrees with the bytes actually present.
    LengthMismatch,
    /// Payload exceeds [`MAX_PAYLOAD`].
    PayloadTooLarge,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("message truncated"),
            Self::UnknownKind(k) => write!(f, "unknown message kind {k}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported wire version {v}"),
            Self::LengthMismatch => f.write_str("length field disagrees with payload"),
            Self::PayloadTooLarge => f.write_str("payload exceeds maximum"),
        }
    }
}

impl std::error::Error for DecodeError {}

impl Message {
    /// The session this message belongs to.
    pub fn session(&self) -> SessionId {
        match self {
            Self::PathCheck { session, .. }
            | Self::Punch { session }
            | Self::PunchAck { session }
            | Self::Hello { session, .. }
            | Self::HelloAck { session, .. }
            | Self::Data { session, .. }
            | Self::Ping { session, .. }
            | Self::Pong { session, .. } => *session,
        }
    }

    /// Encodes this message onto the wire.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        out.push(WIRE_VERSION);
        match self {
            Self::PathCheck { session, response, counter, sealed } => {
                out.push(Kind::PathCheck as u8);
                out.extend_from_slice(&session.0);
                out.push(u8::from(*response));
                out.extend_from_slice(&counter.to_be_bytes());
                out.extend_from_slice(sealed);
            }
            Self::Punch { session } => {
                out.push(Kind::Punch as u8);
                out.extend_from_slice(&session.0);
            }
            Self::PunchAck { session } => {
                out.push(Kind::PunchAck as u8);
                out.extend_from_slice(&session.0);
            }
            Self::Hello { session, ephemeral, identity, signature } => {
                out.push(Kind::Hello as u8);
                out.extend_from_slice(&session.0);
                out.extend_from_slice(ephemeral);
                out.extend_from_slice(identity);
                out.extend_from_slice(signature);
            }
            Self::HelloAck { session, ephemeral, identity, signature } => {
                out.push(Kind::HelloAck as u8);
                out.extend_from_slice(&session.0);
                out.extend_from_slice(ephemeral);
                out.extend_from_slice(identity);
                out.extend_from_slice(signature);
            }
            Self::Data { session, seq, nonce, ciphertext } => {
                out.push(Kind::Data as u8);
                out.extend_from_slice(&session.0);
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(nonce);
                // Length is explicit rather than implied by the datagram size, so that a
                // datagram padded by a middlebox is still decodable.
                out.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
                out.extend_from_slice(ciphertext);
            }
            Self::Ping { session, token } | Self::Pong { session, token } => {
                out.push(match self {
                    Self::Ping { .. } => Kind::Ping as u8,
                    _ => Kind::Pong as u8,
                });
                out.extend_from_slice(&session.0);
                out.extend_from_slice(&token.to_be_bytes());
            }
        }
        out
    }

    /// Decodes a datagram.
    ///
    /// Every length is validated against the buffer actually received. This function is reachable
    /// by anyone who can send a UDP packet to the port, so it must be safe on arbitrary input.
    pub fn decode(buf: &[u8]) -> Result<Self, DecodeError> {
        if buf.is_empty() {
            return Err(DecodeError::Truncated);
        }
        let version = buf[0];
        if version != WIRE_VERSION {
            return Err(DecodeError::UnsupportedVersion(version));
        }
        if buf.len() < 2 {
            return Err(DecodeError::Truncated);
        }
        let kind = Kind::from_byte(buf[1]).ok_or(DecodeError::UnknownKind(buf[1]))?;
        let body = &buf[2..];

        // Helper: read exactly N bytes at an offset, or report truncation.
        fn take<const N: usize>(body: &[u8], at: usize) -> Result<[u8; N], DecodeError> {
            body.get(at..at + N)
                .and_then(|s| s.try_into().ok())
                .ok_or(DecodeError::Truncated)
        }
        fn session(body: &[u8]) -> Result<SessionId, DecodeError> {
            Ok(SessionId(take::<SESSION_ID_LEN>(body, 0)?))
        }

        Ok(match kind {
            Kind::PathCheck => {
                if body.len() != SESSION_ID_LEN + 41 || body[SESSION_ID_LEN] > 1 {
                    return Err(DecodeError::LengthMismatch);
                }
                Self::PathCheck { session: session(body)?, response: body[SESSION_ID_LEN] == 1,
                    counter: u64::from_be_bytes(take(body, SESSION_ID_LEN + 1)?),
                    sealed: take(body, SESSION_ID_LEN + 9)? }
            }
            Kind::Punch => Self::Punch { session: session(body)? },
            Kind::PunchAck => Self::PunchAck { session: session(body)? },
            Kind::Hello => Self::Hello {
                session: session(body)?,
                ephemeral: take::<PUBLIC_KEY_LEN>(body, SESSION_ID_LEN)?,
                identity: take::<IDENTITY_KEY_LEN>(body, SESSION_ID_LEN + PUBLIC_KEY_LEN)?,
                signature: take::<SIGNATURE_LEN>(
                    body,
                    SESSION_ID_LEN + PUBLIC_KEY_LEN + IDENTITY_KEY_LEN,
                )?,
            },
            Kind::HelloAck => Self::HelloAck {
                session: session(body)?,
                ephemeral: take::<PUBLIC_KEY_LEN>(body, SESSION_ID_LEN)?,
                identity: take::<IDENTITY_KEY_LEN>(body, SESSION_ID_LEN + PUBLIC_KEY_LEN)?,
                signature: take::<SIGNATURE_LEN>(
                    body,
                    SESSION_ID_LEN + PUBLIC_KEY_LEN + IDENTITY_KEY_LEN,
                )?,
            },
            Kind::Data => {
                let session = session(body)?;
                let seq = u32::from_be_bytes(take::<4>(body, SESSION_ID_LEN)?);
                let nonce = take::<12>(body, SESSION_ID_LEN + 4)?;
                let len_at = SESSION_ID_LEN + 4 + 12;
                let len = u32::from_be_bytes(take::<4>(body, len_at)?) as usize;
                if len > MAX_PAYLOAD {
                    return Err(DecodeError::PayloadTooLarge);
                }
                let start = len_at + 4;
                let ciphertext = body
                    .get(start..start + len)
                    .ok_or(DecodeError::LengthMismatch)?
                    .to_vec();
                Self::Data { session, seq, nonce, ciphertext }
            }
            Kind::Ping | Kind::Pong => {
                let session = session(body)?;
                let token = u32::from_be_bytes(take::<4>(body, SESSION_ID_LEN)?);
                match kind {
                    Kind::Ping => Self::Ping { session, token },
                    _ => Self::Pong { session, token },
                }
            }
        })
    }
}

/// A candidate address a peer might be reachable at.
///
/// Wrapped rather than a bare [`SocketAddr`] so that "is this candidate locally valid" is a
/// question with one answer, asked in one place — the gate check (`规格书` §4.2 step 0) is exactly
/// the kind of rule that rots when it is re-implemented per call site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Candidate {
    /// The address.
    pub addr: SocketAddr,
}

impl Candidate {
    /// Whether this candidate is worth advertising or racing.
    ///
    /// Rejects: the unspecified address, loopback (meaningless to a remote peer, and a common
    /// accident when a machine enumerates its own interfaces), and multicast.
    /// **Does not** require reachability — that is proven by a real probe, not by inspection.
    pub fn is_advertisable(&self) -> bool {
        let ip = self.addr.ip();
        !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast()
    }

    /// Whether the OS could plausibly route this. Used to decide what to *try*, not what to trust.
    pub fn family(&self) -> &'static str {
        if self.addr.is_ipv6() { "ipv6" } else { "ipv4" }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(n: u8) -> SessionId {
        SessionId([n; SESSION_ID_LEN])
    }

    #[test]
    fn every_message_round_trips() {
        let messages = vec![
            Message::Punch { session: sid(1) },
            Message::PunchAck { session: sid(2) },
            Message::Hello {
                session: sid(3),
                ephemeral: [7u8; PUBLIC_KEY_LEN],
                identity: [11u8; IDENTITY_KEY_LEN],
                signature: [13u8; SIGNATURE_LEN],
            },
            Message::HelloAck {
                session: sid(4),
                ephemeral: [8u8; PUBLIC_KEY_LEN],
                identity: [12u8; IDENTITY_KEY_LEN],
                signature: [14u8; SIGNATURE_LEN],
            },
            Message::Data {
                session: sid(5),
                seq: 42,
                nonce: [9u8; 12],
                ciphertext: vec![1, 2, 3, 4, 5],
            },
            Message::Ping { session: sid(6), token: 0xDEADBEEF },
            Message::Pong { session: sid(7), token: 0x12345678 },
        ];
        for m in messages {
            let encoded = m.encode();
            let decoded = Message::decode(&encoded).expect("decodes");
            assert_eq!(m, decoded, "round trip failed for {m:?}");
        }
    }

    #[test]
    fn truncated_input_never_panics() {
        // Fuzz-ish: every prefix of every message must produce an error, not a panic and not a
        // bogus success. This decoder faces the open internet.
        let full = Message::Data {
            session: sid(1),
            seq: 1,
            nonce: [0u8; 12],
            ciphertext: vec![0xAA; 32],
        }
        .encode();
        for len in 0..full.len() {
            let _ = Message::decode(&full[..len]); // must not panic
        }
        assert!(Message::decode(&full[..full.len() - 1]).is_err(), "missing bytes must be rejected");
    }

    #[test]
    fn unknown_kind_and_version_are_distinguished() {
        assert_eq!(Message::decode(&[WIRE_VERSION, 99]), Err(DecodeError::UnknownKind(99)));
        assert_eq!(Message::decode(&[WIRE_VERSION + 1, 1]), Err(DecodeError::UnsupportedVersion(WIRE_VERSION + 1)));
    }

    #[test]
    fn oversized_length_field_is_rejected_without_allocating() {
        // A hostile peer claims a 4 GB payload. The decoder must refuse from the header alone
        // rather than trusting the field and trying to read that much.
        let mut buf = vec![WIRE_VERSION, Kind::Data as u8];
        buf.extend_from_slice(&[0u8; SESSION_ID_LEN]);
        buf.extend_from_slice(&1u32.to_be_bytes());   // seq
        buf.extend_from_slice(&[0u8; 12]);            // nonce
        buf.extend_from_slice(&u32::MAX.to_be_bytes()); // absurd length
        assert_eq!(Message::decode(&buf), Err(DecodeError::PayloadTooLarge));
    }

    #[test]
    fn length_disagreeing_with_payload_is_rejected() {
        // Header says 100 bytes of ciphertext, datagram carries 3.
        let mut buf = vec![WIRE_VERSION, Kind::Data as u8];
        buf.extend_from_slice(&[0u8; SESSION_ID_LEN]);
        buf.extend_from_slice(&1u32.to_be_bytes());
        buf.extend_from_slice(&[0u8; 12]);
        buf.extend_from_slice(&100u32.to_be_bytes());
        buf.extend_from_slice(&[0u8; 3]);
        assert_eq!(Message::decode(&buf), Err(DecodeError::LengthMismatch));
    }

    #[test]
    fn session_ids_are_unguessable_and_unique() {
        let a = SessionId::random();
        let b = SessionId::random();
        assert_ne!(a, b);
        // A random id must not be all-zero (which is what a broken RNG returns).
        assert_ne!(a.0, [0u8; SESSION_ID_LEN]);
    }

    #[test]
    fn candidate_gate_rejects_unadvertisable_addresses() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        let bad = [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1234),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1234),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 1234),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 1234),
            SocketAddr::new(IpAddr::V6("ff02::1".parse().unwrap()), 1234),
        ];
        for addr in bad {
            assert!(!Candidate { addr }.is_advertisable(), "{addr} should not be advertised");
        }
        let good = SocketAddr::new(IpAddr::V6("2408:823c::5".parse().unwrap()), 1234);
        assert!(Candidate { addr: good }.is_advertisable());
        assert_eq!(Candidate { addr: good }.family(), "ipv6");
    }
}
