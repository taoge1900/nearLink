//! Turning a datagram transport into request/response calls.
//!
//! ## The two facts this layer is built on
//!
//! A NearLink link is an **unreliable datagram** channel: the engine deliberately does not
//! repair loss, and a datagram larger than what one packet carries is refused rather than
//! fragmented. Both facts are correct for a connection engine. A *request* however needs the
//! opposite: it must arrive, and its answer may not fit in one datagram.
//!
//! So this layer supplies exactly the minimum that makes request/response work:
//!
//! - **Responses are fragmented** by [`crate::wire`], reassembled here;
//! - **Requests are repeated** every [`DEFAULT_RETRY`] until the answer is complete or the
//!   caller's deadline expires. Repetition is safe because the executor answers a repeated
//!   request from its cache — see [`crate::executor`] for exactly what that covers.
//!
//! Nothing else is repaired. There is no window, no pacing, no acknowledgement stream: that is
//! the reliable stream's job (task 19-A) and duplicating a weaker version of it here is how two
//! competing reliability stacks appear in one product.
//!
//! ## One call in flight per peer
//!
//! A [`Channel`] serializes calls with a mutex. Two concurrent calls would otherwise read each
//! other's datagrams off the same link, and the id filter that discards stale datagrams would
//! discard live ones. Concurrency in this design is *across peers* (see [`crate::hub`]), which
//! is the axis that matters for a fleet.

use crate::protocol::{Request, Response};
use crate::wire::{encode_request, Envelope, Kind, NONCE_LEN, REQUEST_ID_LEN};
use rand::RngCore;
use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How often an unanswered request is repeated.
pub const DEFAULT_RETRY: Duration = Duration::from_millis(250);

/// A datagram transport: one peer's link, as this layer needs it.
///
/// Implemented for the SDK's `Connection`. Implement it for anything else that can carry
/// bounded datagrams to exactly one peer — a test pipe, a future transport — and the whole
/// fleet stack works over it unchanged.
pub trait Datagram: Send + Sync {
    /// Sends one datagram. The implementation must not split or reorder.
    fn send(&self, datagram: &[u8]) -> Result<(), String>;
    /// Waits up to `timeout` for one datagram. `Ok(None)` means the timeout elapsed; a quiet
    /// link is normal, not an error.
    fn recv(&self, timeout: Duration) -> Result<Option<Vec<u8>>, String>;
}

/// Anything that can perform a request against one peer.
///
/// The hub is written against this, not against [`Channel`], so a test can supply a scripted
/// peer and a future transport can supply its own call implementation.
pub trait FleetLink: Send + Sync {
    /// Performs `request`, waiting at most `timeout`.
    fn call(&self, request: &Request, timeout: Duration) -> Result<Response, CallError>;
}

/// Why a call did not produce a [`Response`].
///
/// A remote *refusal* is not here: it is a `Ok(Response { ok: false, .. })`, because the peer
/// answered. This type is only for "no answer of any kind".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    /// The transport failed.
    Link(String),
    /// The deadline expired with the answer incomplete.
    Timeout,
    /// The peer's bytes did not form a valid response.
    Protocol(String),
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CallError::Link(message) => write!(f, "link: {message}"),
            CallError::Timeout => write!(f, "timed out waiting for the peer"),
            CallError::Protocol(message) => write!(f, "protocol: {message}"),
        }
    }
}

impl std::error::Error for CallError {}

/// Request/response over one [`Datagram`] link.
pub struct Channel<D: Datagram> {
    link: D,
    retry: Duration,
    gate: Mutex<()>,
}

impl<D: Datagram> Channel<D> {
    /// Wraps a link with the default retry interval.
    pub fn new(link: D) -> Self {
        Self {
            link,
            retry: DEFAULT_RETRY,
            gate: Mutex::new(()),
        }
    }

    /// Changes the retry interval.
    pub fn with_retry(mut self, retry: Duration) -> Self {
        // A zero interval would busy-loop the sender; a sub-millisecond one is indistinguishable
        // from it on a real link.
        self.retry = retry.max(Duration::from_millis(5));
        self
    }

    /// Access to the underlying link (for tests and for callers that need link metrics).
    pub fn link(&self) -> &D {
        &self.link
    }
}

struct Assembly {
    nonce: [u8; NONCE_LEN],
    count: u16,
    parts: Vec<Option<Vec<u8>>>,
    received: usize,
}

impl<D: Datagram> FleetLink for Channel<D> {
    fn call(&self, request: &Request, timeout: Duration) -> Result<Response, CallError> {
        let body = serde_json::to_vec(request)
            .map_err(|e| CallError::Protocol(format!("could not encode the request: {e}")))?;
        let mut request_id = [0u8; REQUEST_ID_LEN];
        rand::thread_rng().fill_bytes(&mut request_id);
        let datagram = encode_request(&request_id, &body)
            .map_err(|e| CallError::Protocol(format!("request does not fit one datagram: {e}")))?;

        // One in flight per peer: see the module docs.
        let _gate = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        let deadline = Instant::now() + timeout;
        let mut last_sent = Instant::now();
        self.link.send(&datagram).map_err(CallError::Link)?;

        let mut assembly: Option<Assembly> = None;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(CallError::Timeout);
            }
            if last_sent.elapsed() >= self.retry {
                self.link.send(&datagram).map_err(CallError::Link)?;
                last_sent = Instant::now();
            }
            let until_retry = self.retry.saturating_sub(last_sent.elapsed());
            let until_deadline = deadline.saturating_duration_since(now);
            let wait = until_retry.min(until_deadline).max(Duration::from_millis(1));

            let Some(bytes) = self.link.recv(wait).map_err(CallError::Link)? else {
                continue;
            };
            let envelope = match Envelope::decode(&bytes) {
                Ok(envelope) => envelope,
                // A malformed datagram for a shared port is not ours to interpret; drop it and
                // keep waiting rather than failing the call on someone else's bytes.
                Err(_) => continue,
            };
            if envelope.kind != Kind::Response || envelope.request_id != request_id {
                continue;
            }
            let reset = match &assembly {
                None => true,
                Some(current) if current.nonce != envelope.nonce => {
                    // The executor executed again (its cache evicted the first answer). Splicing
                    // two executions would produce a valid-looking mixture of both; start over.
                    true
                }
                Some(current) if current.count != envelope.count => {
                    return Err(CallError::Protocol(format!(
                        "chunk count changed mid-answer: {} then {}",
                        current.count, envelope.count
                    )));
                }
                Some(_) => false,
            };
            if reset {
                assembly = Some(Assembly {
                    nonce: envelope.nonce,
                    count: envelope.count,
                    parts: vec![None; envelope.count as usize],
                    received: 0,
                });
            }
            let current = match &mut assembly {
                Some(current) => current,
                None => continue,
            };
            let index = envelope.index as usize;
            if current.parts[index].is_none() {
                current.parts[index] = Some(envelope.body.to_vec());
                current.received += 1;
            }
            if current.received == current.parts.len() {
                let mut completed = Vec::new();
                for part in &current.parts {
                    if let Some(bytes) = part {
                        completed.extend_from_slice(bytes);
                    }
                }
                return serde_json::from_slice::<Response>(&completed)
                    .map_err(|e| CallError::Protocol(format!("response body: {e}")));
            }
        }
    }
}

/// The SDK's direct link is a datagram channel already; this makes it one in this crate's terms.
///
/// The link is blocking by design (see the SDK docs), so this adapter adds no runtime. The
/// caller decides which thread a call runs on.
impl Datagram for nearlink_sdk::Connection {
    fn send(&self, datagram: &[u8]) -> Result<(), String> {
        nearlink_sdk::Connection::send(self, datagram).map_err(|e| e.to_string())
    }

    fn recv(&self, timeout: Duration) -> Result<Option<Vec<u8>>, String> {
        nearlink_sdk::Connection::recv(self, timeout).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executor::Executor;
    use crate::grants::Policy;
    use crate::backend::Backends;
    use std::collections::VecDeque;
    use std::sync::{Arc, Condvar};

    /// A two-way in-memory datagram pipe.
    #[derive(Default)]
    struct Pipe {
        inbox: Mutex<VecDeque<Vec<u8>>>,
        signal: Condvar,
    }

    impl Pipe {
        fn push(&self, datagram: Vec<u8>) {
            self.inbox.lock().unwrap().push_back(datagram);
            self.signal.notify_all();
        }
    }

    struct End {
        mine: Arc<Pipe>,
        peer: Arc<Pipe>,
    }

    impl Datagram for End {
        fn send(&self, datagram: &[u8]) -> Result<(), String> {
            self.peer.push(datagram.to_vec());
            Ok(())
        }

        fn recv(&self, timeout: Duration) -> Result<Option<Vec<u8>>, String> {
            let deadline = Instant::now() + timeout;
            let mut inbox = self.mine.inbox.lock().unwrap();
            loop {
                if let Some(datagram) = inbox.pop_front() {
                    return Ok(Some(datagram));
                }
                let now = Instant::now();
                if now >= deadline {
                    return Ok(None);
                }
                let (guard, _) = self
                    .mine
                    .signal
                    .wait_timeout(inbox, deadline - now)
                    .map_err(|_| "pipe poisoned".to_string())?;
                inbox = guard;
            }
        }
    }

    /// A client end and a server end.
    fn pipe_pair() -> (End, End) {
        let client_inbox = Arc::new(Pipe::default());
        let server_inbox = Arc::new(Pipe::default());
        let client = End {
            mine: client_inbox.clone(),
            peer: server_inbox.clone(),
        };
        let server = End {
            mine: server_inbox,
            peer: client_inbox,
        };
        (client, server)
    }

    fn sys_executor() -> Executor {
        let policy: Policy = serde_json::from_str(r#"{"sys":{}}"#).unwrap();
        Executor::new(Backends::from_policy(&policy).unwrap())
    }

    fn spawn_serving(server: End, executor: Arc<Executor>, stop: Arc<std::sync::atomic::AtomicBool>) {
        std::thread::spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                match server.recv(Duration::from_millis(20)) {
                    Ok(Some(datagram)) => {
                        for reply in executor.handle(&datagram) {
                            let _ = server.send(&reply);
                        }
                    }
                    Ok(None) => {}
                    Err(_) => break,
                }
            }
        });
    }

    #[test]
    fn a_call_round_trips_over_a_datagram_pipe() {
        let (client, server) = pipe_pair();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        spawn_serving(server, Arc::new(sys_executor()), stop.clone());

        let channel = Channel::new(client).with_retry(Duration::from_millis(50));
        let response = channel
            .call(&Request::new("sys", "info", serde_json::Value::Null), Duration::from_secs(3))
            .unwrap();
        assert!(response.ok);
        assert!(response.data.unwrap().get("os").is_some());
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    #[test]
    fn a_large_answer_is_reassembled() {
        struct Many;
        impl crate::backend::Backend for Many {
            fn handle(
                &self,
                _op: &str,
                _args: &serde_json::Value,
            ) -> Result<serde_json::Value, crate::protocol::RemoteError> {
                Ok(serde_json::json!({ "items": (0..500).collect::<Vec<_>>() }))
            }
        }
        let mut backends = Backends::empty();
        backends.insert(crate::grants::Domain::Sys, Box::new(Many));
        let (client, server) = pipe_pair();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        spawn_serving(server, Arc::new(Executor::new(backends)), stop.clone());

        let channel = Channel::new(client).with_retry(Duration::from_millis(50));
        let response = channel
            .call(&Request::new("sys", "many", serde_json::Value::Null), Duration::from_secs(3))
            .unwrap();
        assert_eq!(response.data.unwrap()["items"].as_array().unwrap().len(), 500);
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    #[test]
    fn a_silent_peer_times_out() {
        let (client, _server) = pipe_pair();
        let channel = Channel::new(client).with_retry(Duration::from_millis(20));
        let started = Instant::now();
        let err = channel
            .call(&Request::new("sys", "info", serde_json::Value::Null), Duration::from_millis(200))
            .unwrap_err();
        assert_eq!(err, CallError::Timeout);
        assert!(started.elapsed() >= Duration::from_millis(180));
    }

    #[test]
    fn a_remote_refusal_is_still_an_answer() {
        let (client, server) = pipe_pair();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        spawn_serving(server, Arc::new(sys_executor()), stop.clone());

        let channel = Channel::new(client).with_retry(Duration::from_millis(50));
        let response = channel
            .call(&Request::new("term", "exec", serde_json::Value::Null), Duration::from_secs(3))
            .unwrap();
        assert!(!response.ok);
        assert_eq!(response.error.unwrap().code, crate::protocol::code::DENIED);
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    #[test]
    fn a_request_too_large_for_one_datagram_is_refused_locally() {
        let (client, _server) = pipe_pair();
        let channel = Channel::new(client);
        let mut request = Request::new("term", "exec", serde_json::Value::Null);
        request.args = serde_json::json!({ "blob": "x".repeat(crate::wire::MAX_DATAGRAM) });
        let err = channel.call(&request, Duration::from_millis(100)).unwrap_err();
        assert!(matches!(err, CallError::Protocol(_)));
    }
}
