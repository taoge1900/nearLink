//! The remote side's serving loop.
//!
//! [`Executor::handle`] takes one inbound datagram and returns the datagrams to send back. It
//! owns no socket: the caller owns the transport. That separation is what makes the whole
//! request path testable without a network — an invariant this workspace has paid for twice
//! already, in the probe tooling and in the acceptance harness.
//!
//! ## Deduplication, and exactly what it covers
//!
//! Requests are delivered at-least-once (the channel repeats a request whose answer did not
//! complete). Repeating a request must not run a command twice, so answers are cached by
//! request id and a repeat is answered from the cache without dispatching. The cache is
//! bounded; the oldest entry is evicted first.
//!
//! Two honest limits, both documented rather than papered over:
//!
//! - **A simultaneous duplicate can still execute twice.** The cache is checked and filled
//!   around the dispatch without holding a lock across it, because holding one would let one
//!   slow command block every peer the host serves. The [`crate::channel::Channel`] serializes
//!   calls per peer, so retries — the actual source of duplicates — arrive after the first
//!   attempt has finished. A caller that bypasses the channel and fires the same id concurrently
//!   gets no protection.
//! - **Eviction re-opens the window.** With the default cache of [`DEFAULT_CACHE_ENTRIES`], a
//!   burst of more than that many distinct requests between a request and its retry means the
//!   retry executes again. For a host driving a fleet one call at a time, this is not reachable
//!   in practice; it is stated so nobody has to discover it.

use crate::backend::Backends;
use crate::protocol::{code, Request, Response, MAX_RESPONSE_BYTES};
use crate::wire::{split_response, Envelope, Kind, NONCE_LEN};
use rand::RngCore;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

/// How many completed requests the executor remembers for retry answers.
pub const DEFAULT_CACHE_ENTRIES: usize = 64;

struct Cached {
    nonce: [u8; NONCE_LEN],
    body: Vec<u8>,
}

/// Remote-side dispatcher.
pub struct Executor {
    backends: Backends,
    cache_capacity: usize,
    cache_order: Mutex<VecDeque<[u8; 16]>>,
    cache: Mutex<HashMap<[u8; 16], Cached>>,
}

impl Executor {
    /// Builds an executor over a set of backends.
    pub fn new(backends: Backends) -> Self {
        Self::with_capacity(backends, DEFAULT_CACHE_ENTRIES)
    }

    /// Builds an executor with an explicit retry-cache size.
    pub fn with_capacity(backends: Backends, cache_capacity: usize) -> Self {
        Self {
            backends,
            cache_capacity: cache_capacity.max(1),
            cache_order: Mutex::new(VecDeque::new()),
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// The domains this executor can serve.
    pub fn domains(&self) -> Vec<&'static str> {
        self.backends.domains()
    }

    /// Handles one inbound datagram, returning the datagrams to send back.
    ///
    /// Unrecognisable input returns no datagrams: an unversioned or non-fleet datagram on a
    /// shared port is not an error the sender can be told about, and answering it would turn
    /// the executor into a reflector.
    pub fn handle(&self, datagram: &[u8]) -> Vec<Vec<u8>> {
        let Ok(envelope) = Envelope::decode(datagram) else {
            return Vec::new();
        };
        if envelope.kind != Kind::Request {
            return Vec::new();
        }
        if let Some(cached) = self.cached(&envelope.request_id) {
            return split_response(&envelope.request_id, &cached.nonce, &cached.body);
        }

        let response = match serde_json::from_slice::<Request>(envelope.body) {
            Ok(request) => self.dispatch(&request),
            Err(e) => Response::error(code::BAD_REQUEST, format!("request body: {e}")),
        };
        let mut body = match serde_json::to_vec(&response) {
            Ok(body) => body,
            Err(e) => serde_json::to_vec(&Response::error(
                code::INTERNAL,
                format!("could not serialize the response: {e}"),
            ))
            .unwrap_or_default(),
        };
        if body.len() > MAX_RESPONSE_BYTES {
            body = serde_json::to_vec(&Response::error(
                code::PAYLOAD_TOO_LARGE,
                format!(
                    "result would be {} bytes; the limit is {MAX_RESPONSE_BYTES}",
                    body.len()
                ),
            ))
            .unwrap_or_default();
        }

        let mut nonce = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce);
        self.remember(envelope.request_id, nonce, body.clone());
        split_response(&envelope.request_id, &nonce, &body)
    }

    fn dispatch(&self, request: &Request) -> Response {
        match self.backends.dispatch(&request.domain, &request.op, &request.args) {
            Ok(data) => Response::success(data),
            Err(error) => Response::failure(error),
        }
    }

    fn cached(&self, request_id: &[u8; 16]) -> Option<Cached> {
        let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.get(request_id).map(|entry| Cached {
            nonce: entry.nonce,
            body: entry.body.clone(),
        })
    }

    fn remember(&self, request_id: [u8; 16], nonce: [u8; NONCE_LEN], body: Vec<u8>) {
        let mut order = self.cache_order.lock().unwrap_or_else(|e| e.into_inner());
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.insert(request_id, Cached { nonce, body }).is_none() {
            order.push_back(request_id);
        }
        while order.len() > self.cache_capacity {
            if let Some(oldest) = order.pop_front() {
                cache.remove(&oldest);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{Backend, Backends};
    use crate::grants::Policy;
    use crate::protocol::RemoteError;
    use crate::wire::encode_request;
    use serde_json::{json, Value};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn id(seed: u8) -> [u8; 16] {
        [seed; 16]
    }

    fn request_datagram(request_id: [u8; 16], body: &str) -> Vec<u8> {
        encode_request(&request_id, body.as_bytes()).unwrap()
    }

    fn decode_response(datagrams: &[Vec<u8>]) -> Response {
        let mut body = Vec::new();
        for datagram in datagrams {
            let envelope = Envelope::decode(datagram).unwrap();
            assert_eq!(envelope.kind, Kind::Response);
            body.extend_from_slice(envelope.body);
        }
        serde_json::from_slice(&body).unwrap()
    }

    fn sys_executor() -> Executor {
        let policy: Policy = serde_json::from_str(r#"{"sys":{}}"#).unwrap();
        Executor::new(Backends::from_policy(&policy).unwrap())
    }

    #[test]
    fn a_granted_request_succeeds() {
        let executor = sys_executor();
        let out = executor.handle(&request_datagram(id(1), r#"{"domain":"sys","op":"info"}"#));
        let response = decode_response(&out);
        assert!(response.ok);
        assert!(response.data.unwrap().get("os").is_some());
    }

    #[test]
    fn an_ungranted_domain_is_a_typed_refusal() {
        let executor = sys_executor();
        let out = executor.handle(&request_datagram(id(2), r#"{"domain":"term","op":"exec"}"#));
        let response = decode_response(&out);
        assert!(!response.ok);
        assert_eq!(response.error.unwrap().code, code::DENIED);
    }

    #[test]
    fn malformed_json_is_a_bad_request() {
        let executor = sys_executor();
        let out = executor.handle(&request_datagram(id(3), "{not json"));
        let response = decode_response(&out);
        assert_eq!(response.error.unwrap().code, code::BAD_REQUEST);
    }

    #[test]
    fn non_request_datagrams_get_no_answer() {
        let executor = sys_executor();
        assert!(executor.handle(&[0u8; 4]).is_empty());
        let mut bytes = request_datagram(id(4), "{}");
        bytes[0] = Kind::Response as u8;
        assert!(executor.handle(&bytes).is_empty());
    }

    #[test]
    fn a_repeated_request_is_answered_from_cache_without_reexecuting() {
        struct Counting(Arc<AtomicUsize>);
        impl Backend for Counting {
            fn handle(&self, _op: &str, _args: &Value) -> Result<Value, RemoteError> {
                let n = self.0.fetch_add(1, Ordering::SeqCst);
                Ok(json!({ "call": n }))
            }
        }
        let calls = Arc::new(AtomicUsize::new(0));
        let mut backends = Backends::empty();
        backends.insert(crate::grants::Domain::Sys, Box::new(Counting(calls.clone())));
        let executor = Executor::new(backends);

        let body = r#"{"domain":"sys","op":"once"}"#;
        let first = decode_response(&executor.handle(&request_datagram(id(5), body)));
        let second = decode_response(&executor.handle(&request_datagram(id(5), body)));
        assert_eq!(first, second, "a retry must return the same answer");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "the operation ran once");
    }

    #[test]
    fn an_oversized_result_is_refused_not_truncated() {
        struct Huge;
        impl Backend for Huge {
            fn handle(&self, _op: &str, _args: &Value) -> Result<Value, RemoteError> {
                Ok(json!({ "blob": "x".repeat(MAX_RESPONSE_BYTES + 1) }))
            }
        }
        let mut backends = Backends::empty();
        backends.insert(crate::grants::Domain::Sys, Box::new(Huge));
        let executor = Executor::new(backends);
        let response = decode_response(&executor.handle(&request_datagram(id(6), r#"{"domain":"sys","op":"blob"}"#)));
        assert_eq!(response.error.unwrap().code, code::PAYLOAD_TOO_LARGE);
    }

    #[test]
    fn a_response_larger_than_one_datagram_is_split() {
        struct Many;
        impl Backend for Many {
            fn handle(&self, _op: &str, _args: &Value) -> Result<Value, RemoteError> {
                Ok(json!({ "items": (0..400).collect::<Vec<_>>() }))
            }
        }
        let mut backends = Backends::empty();
        backends.insert(crate::grants::Domain::Sys, Box::new(Many));
        let executor = Executor::new(backends);
        let out = executor.handle(&request_datagram(id(7), r#"{"domain":"sys","op":"many"}"#));
        assert!(out.len() > 1, "expected fragmentation");
        let response = decode_response(&out);
        assert_eq!(response.data.unwrap()["items"].as_array().unwrap().len(), 400);
    }
}
