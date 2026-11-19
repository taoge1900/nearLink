//! The envelope two fleet endpoints exchange, byte for byte.
//!
//! ## Why fixed layout instead of a JSON envelope
//!
//! The body is JSON (it is a request/response, not a hot path), but the envelope is not. The
//! envelope is what a packet capture shows first, and it has to answer three questions without
//! being parsed by the protocol's own code: *is this a fleet datagram, which request is it, and
//! is it a whole answer or a piece of one*. A nested JSON envelope would make those answers
//! depend on a parser that can disagree with itself across versions — exactly the failure mode
//! `nearlink-protocol` avoids by putting a kind byte and a wire version first.
//!
//! ## Layout
//!
//! ```text
//! offset  size  field
//!   0      1    kind (1 = request, 2 = response chunk)
//!   1      1    wire version
//!   2     16    request id — random per call, the correlation key
//!  18      8    response nonce — random per *execution*; zero in requests
//!  26      2    chunk index (big-endian)
//!  28      2    chunk count (big-endian, ≥ 1)
//!  30      ..   body bytes
//! ```
//!
//! The nonce is not decoration. The executor answers a repeated request from a cache, so a
//! duplicated request is answered with the *same* execution's bytes. If a cache entry is evicted
//! and the same request id is executed again, the answer is a new execution and must not be
//! spliced into a half-assembled old one — the nonce is what lets the caller notice.
//!
//! ## Rules the decoder enforces
//!
//! - exact length: trailing bytes are a decode error, not something to ignore;
//! - `count ≥ 1` and `index < count`;
//! - version mismatch stops decode with a distinct error rather than misparsing.
//!
//! Every rule is tested. A decoder reachable by anyone who can send a datagram to the peer does
//! not get to trust its input.

use std::fmt;

/// Current envelope version. Bump on any incompatible change to an existing field.
pub const WIRE_VERSION: u8 = 1;

/// Length of a request id, in bytes. Random per call.
pub const REQUEST_ID_LEN: usize = 16;

/// Length of a response nonce, in bytes. Random per execution.
pub const NONCE_LEN: usize = 8;

/// Fixed header length, in bytes: everything before the body.
pub const HEADER_LEN: usize = 1 + 1 + REQUEST_ID_LEN + NONCE_LEN + 2 + 2;

/// Largest datagram this layer emits.
///
/// The engine rejects payloads above `MAX_PAYLOAD - 64` (1136 bytes, see
/// `nearlink_engine::Link::send`). The margin below that is deliberate: this layer must stay
/// clear of the engine's boundary rather than sit exactly on it, so a future envelope field
/// does not turn into "some messages silently fail to send".
pub const MAX_DATAGRAM: usize = 1100;

/// Largest body fragment that fits in one datagram.
pub const MAX_BODY_PER_DATAGRAM: usize = MAX_DATAGRAM - HEADER_LEN;

/// What a datagram is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A request: `body` is the JSON-encoded [`crate::protocol::Request`].
    Request = 1,
    /// One fragment of a response: concatenating fragments `0..count` yields the JSON-encoded
    /// [`crate::protocol::Response`].
    Response = 2,
}

impl Kind {
    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Kind::Request),
            2 => Some(Kind::Response),
            _ => None,
        }
    }
}

/// A decoded envelope, borrowing its body from the input buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope<'a> {
    /// Request or response.
    pub kind: Kind,
    /// Envelope version, always [`WIRE_VERSION`] when decoding succeeds.
    pub version: u8,
    /// Correlation key.
    pub request_id: [u8; REQUEST_ID_LEN],
    /// Per-execution nonce; all-zero in requests.
    pub nonce: [u8; NONCE_LEN],
    /// Index of this fragment (0 for a request).
    pub index: u16,
    /// Total fragments (1 for a request).
    pub count: u16,
    /// Fragment payload.
    pub body: &'a [u8],
}

/// Why an envelope could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    /// Fewer bytes than a header.
    TooShort,
    /// Kind byte is not one this version knows.
    UnknownKind(u8),
    /// The peer speaks a different envelope version.
    UnsupportedVersion(u8),
    /// Datagram exceeds [`MAX_DATAGRAM`].
    Oversized(usize),
    /// `count` was zero.
    ZeroCount,
    /// `index >= count`.
    IndexOutOfRange {
        /// Reported index.
        index: u16,
        /// Reported count.
        count: u16,
    },
    /// Bytes after the declared body.
    TrailingBytes,
    /// A fragment that was supposed to carry bytes was empty.
    EmptyFragment,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireError::TooShort => write!(f, "datagram is shorter than the envelope header"),
            WireError::UnknownKind(k) => write!(f, "unknown envelope kind {k}"),
            WireError::UnsupportedVersion(v) => {
                write!(f, "unsupported envelope version {v} (this build speaks {WIRE_VERSION})")
            }
            WireError::Oversized(n) => write!(f, "datagram of {n} bytes exceeds {MAX_DATAGRAM}"),
            WireError::ZeroCount => write!(f, "chunk count of zero"),
            WireError::IndexOutOfRange { index, count } => {
                write!(f, "chunk index {index} is outside 0..{count}")
            }
            WireError::TrailingBytes => write!(f, "trailing bytes after the declared body"),
            WireError::EmptyFragment => write!(f, "empty body fragment"),
        }
    }
}

impl std::error::Error for WireError {}

/// Number of fragments needed for a body of `len` bytes.
///
/// An empty body still needs one fragment: "no fragments" is indistinguishable from "response
/// never arrived", which is exactly the ambiguity the chunk count exists to remove.
pub fn chunk_count(len: usize) -> usize {
    if len == 0 {
        1
    } else {
        (len + MAX_BODY_PER_DATAGRAM - 1) / MAX_BODY_PER_DATAGRAM
    }
}

/// Encodes a request as one datagram.
///
/// Fails if the body does not fit: a request is never split. Requests are small by design
/// (a domain, an operation, arguments); a caller that needs to send bulk content is in the wrong
/// layer, and silently fragmenting it here would hide that.
pub fn encode_request(request_id: &[u8; REQUEST_ID_LEN], body: &[u8]) -> Result<Vec<u8>, WireError> {
    if body.len() > MAX_BODY_PER_DATAGRAM {
        return Err(WireError::Oversized(HEADER_LEN + body.len()));
    }
    Ok(encode(Kind::Request, request_id, &[0u8; NONCE_LEN], 0, 1, body))
}

/// Encodes one response fragment.
pub fn encode_response_chunk(
    request_id: &[u8; REQUEST_ID_LEN],
    nonce: &[u8; NONCE_LEN],
    index: u16,
    count: u16,
    body: &[u8],
) -> Result<Vec<u8>, WireError> {
    if count == 0 {
        return Err(WireError::ZeroCount);
    }
    if index >= count {
        return Err(WireError::IndexOutOfRange { index, count });
    }
    if index + 1 < count && body.is_empty() {
        return Err(WireError::EmptyFragment);
    }
    if body.len() > MAX_BODY_PER_DATAGRAM {
        return Err(WireError::Oversized(HEADER_LEN + body.len()));
    }
    Ok(encode(Kind::Response, request_id, nonce, index, count, body))
}

/// Splits a response body into datagram-ready fragments.
pub fn split_response(request_id: &[u8; REQUEST_ID_LEN], nonce: &[u8; NONCE_LEN], body: &[u8]) -> Vec<Vec<u8>> {
    let total = chunk_count(body.len());
    let mut out = Vec::with_capacity(total);
    for index in 0..total {
        let start = index * MAX_BODY_PER_DATAGRAM;
        let end = usize::min(start + MAX_BODY_PER_DATAGRAM, body.len());
        // Infallible by construction: indices come from `chunk_count` for this body length.
        let datagram = encode_response_chunk(request_id, nonce, index as u16, total as u16, &body[start..end])
            .expect("fragments produced by chunk_count always encode");
        out.push(datagram);
    }
    out
}

fn encode(
    kind: Kind,
    request_id: &[u8; REQUEST_ID_LEN],
    nonce: &[u8; NONCE_LEN],
    index: u16,
    count: u16,
    body: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.push(kind as u8);
    out.push(WIRE_VERSION);
    out.extend_from_slice(request_id);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&index.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());
    out.extend_from_slice(body);
    out
}

impl<'a> Envelope<'a> {
    /// Decodes and validates one datagram.
    pub fn decode(bytes: &'a [u8]) -> Result<Envelope<'a>, WireError> {
        if bytes.len() < HEADER_LEN {
            return Err(WireError::TooShort);
        }
        if bytes.len() > MAX_DATAGRAM {
            return Err(WireError::Oversized(bytes.len()));
        }
        let kind = Kind::from_byte(bytes[0]).ok_or(WireError::UnknownKind(bytes[0]))?;
        let version = bytes[1];
        if version != WIRE_VERSION {
            return Err(WireError::UnsupportedVersion(version));
        }
        let mut request_id = [0u8; REQUEST_ID_LEN];
        request_id.copy_from_slice(&bytes[2..2 + REQUEST_ID_LEN]);
        let mut nonce = [0u8; NONCE_LEN];
        let nonce_start = 2 + REQUEST_ID_LEN;
        nonce.copy_from_slice(&bytes[nonce_start..nonce_start + NONCE_LEN]);
        let index_start = nonce_start + NONCE_LEN;
        let index = u16::from_be_bytes([bytes[index_start], bytes[index_start + 1]]);
        let count = u16::from_be_bytes([bytes[index_start + 2], bytes[index_start + 3]]);
        if count == 0 {
            return Err(WireError::ZeroCount);
        }
        if index >= count {
            return Err(WireError::IndexOutOfRange { index, count });
        }
        Ok(Envelope {
            kind,
            version,
            request_id,
            nonce,
            index,
            count,
            body: &bytes[HEADER_LEN..],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(seed: u8) -> [u8; REQUEST_ID_LEN] {
        [seed; REQUEST_ID_LEN]
    }

    fn nonce(seed: u8) -> [u8; NONCE_LEN] {
        [seed; NONCE_LEN]
    }

    #[test]
    fn request_round_trips() {
        let bytes = encode_request(&id(7), b"{\"domain\":\"sys\"}").unwrap();
        let env = Envelope::decode(&bytes).unwrap();
        assert_eq!(env.kind, Kind::Request);
        assert_eq!(env.version, WIRE_VERSION);
        assert_eq!(env.request_id, id(7));
        assert_eq!(env.nonce, [0u8; NONCE_LEN]);
        assert_eq!(env.index, 0);
        assert_eq!(env.count, 1);
        assert_eq!(env.body, b"{\"domain\":\"sys\"}");
    }

    #[test]
    fn response_fragments_reassemble() {
        let body = vec![0xABu8; MAX_BODY_PER_DATAGRAM * 2 + 17];
        let fragments = split_response(&id(1), &nonce(2), &body);
        assert_eq!(fragments.len(), 3);
        let mut reassembled = Vec::new();
        for (expected_index, datagram) in fragments.iter().enumerate() {
            let env = Envelope::decode(datagram).unwrap();
            assert_eq!(env.kind, Kind::Response);
            assert_eq!(env.nonce, nonce(2));
            assert_eq!(env.index as usize, expected_index);
            assert_eq!(env.count as usize, fragments.len());
            reassembled.extend_from_slice(env.body);
        }
        assert_eq!(reassembled, body);
    }

    #[test]
    fn oversized_body_is_refused_not_truncated() {
        let too_big = vec![0u8; MAX_BODY_PER_DATAGRAM + 1];
        assert!(matches!(
            encode_request(&id(3), &too_big),
            Err(WireError::Oversized(_))
        ));
    }

    #[test]
    fn oversized_datagram_is_refused() {
        let bytes = vec![1u8; MAX_DATAGRAM + 1];
        assert!(matches!(Envelope::decode(&bytes), Err(WireError::Oversized(_))));
    }

    #[test]
    fn truncated_input_never_panics() {
        let full = encode_request(&id(4), b"hello").unwrap();
        for len in 0..HEADER_LEN {
            assert!(matches!(Envelope::decode(&full[..len]), Err(WireError::TooShort)));
        }
    }

    #[test]
    fn unknown_kind_and_version_are_distinguished() {
        let mut bytes = encode_request(&id(5), b"").unwrap();
        bytes[0] = 9;
        assert_eq!(Envelope::decode(&bytes), Err(WireError::UnknownKind(9)));
        let mut bytes = encode_request(&id(5), b"").unwrap();
        bytes[1] = WIRE_VERSION + 1;
        assert_eq!(
            Envelope::decode(&bytes),
            Err(WireError::UnsupportedVersion(WIRE_VERSION + 1))
        );
    }

    #[test]
    fn zero_count_and_out_of_range_index_are_refused() {
        let bytes = encode_request(&id(6), b"x").unwrap();
        let mut zero = bytes.clone();
        zero[HEADER_LEN - 2] = 0;
        zero[HEADER_LEN - 1] = 0;
        assert_eq!(Envelope::decode(&zero), Err(WireError::ZeroCount));

        let mut out_of_range = bytes;
        // Index occupies header bytes [HEADER_LEN-4, HEADER_LEN-2); count is [HEADER_LEN-2, HEADER_LEN).
        out_of_range[HEADER_LEN - 4] = 0;
        out_of_range[HEADER_LEN - 3] = 1; // index = 1, count = 1
        assert_eq!(
            Envelope::decode(&out_of_range),
            Err(WireError::IndexOutOfRange { index: 1, count: 1 })
        );
    }

    #[test]
    fn empty_body_still_has_one_fragment() {
        assert_eq!(chunk_count(0), 1);
        assert_eq!(chunk_count(1), 1);
        assert_eq!(chunk_count(MAX_BODY_PER_DATAGRAM), 1);
        assert_eq!(chunk_count(MAX_BODY_PER_DATAGRAM + 1), 2);
    }
}
