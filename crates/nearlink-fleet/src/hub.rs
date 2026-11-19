//! Fan-out: one request, many machines, one row per machine.
//!
//! ## Why the result is a matrix and not an `Ok`/`Err`
//!
//! Requirement 08's red line is explicit: a batch must not report "failed" because one machine
//! was down, and must not swallow a partial failure. An agent that receives "the operation
//! failed" for a ten-machine rollout has learned nothing it can act on — it cannot tell whether
//! to retry, which machine to fix, or whether nine machines are already in the new state. Each
//! peer therefore gets its own [`PeerOutcome`], carrying the *kind* of failure:
//!
//! - [`PeerResult::Ok`] — the peer answered successfully;
//! - [`PeerResult::Remote`] — the peer answered with a structured refusal (policy, bad args,
//!   non-zero exit…). The peer is healthy; the operation was not;
//! - [`PeerResult::Timeout`] — no complete answer in time;
//! - [`PeerResult::Unreachable`] — the transport failed;
//! - [`PeerResult::NotRegistered`] — the caller named a peer this hub does not have.
//!
//! ## Concurrency, and what it is bounded by
//!
//! Because the links are blocking, fan-out uses a worker pool over [`std::thread::scope`]:
//! `max_concurrency` threads pull peers off a queue. Concurrency is across peers, and each
//! peer's own channel serializes calls to it (see [`crate::channel`]), which is the right axis
//! for a fleet: N machines in parallel, one conversation per machine.

use crate::channel::{CallError, FleetLink};
use crate::protocol::{code, RemoteError, Request, Response};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// What happened at one peer.
#[derive(Debug, Clone, PartialEq)]
pub enum PeerResult {
    /// The peer answered successfully.
    Ok(Value),
    /// The peer answered with a refusal.
    Remote(RemoteError),
    /// The answer did not complete in time.
    Timeout,
    /// The transport to this peer failed.
    Unreachable(String),
    /// This hub has no such peer.
    NotRegistered,
}

impl PeerResult {
    /// Stable status name, for logs and for agent branching.
    pub fn status(&self) -> &'static str {
        match self {
            PeerResult::Ok(_) => "ok",
            PeerResult::Remote(_) => "remote_error",
            PeerResult::Timeout => "timeout",
            PeerResult::Unreachable(_) => "unreachable",
            PeerResult::NotRegistered => "not_registered",
        }
    }
}

/// One peer's row.
#[derive(Debug, Clone, PartialEq)]
pub struct PeerOutcome {
    /// The peer's name, as the caller used it.
    pub peer: String,
    /// What happened.
    pub result: PeerResult,
    /// Wall time spent on this peer.
    pub elapsed_ms: u64,
}

impl PeerOutcome {
    /// Machine-readable form.
    pub fn to_json(&self) -> Value {
        let mut row = json!({
            "peer": self.peer,
            "status": self.result.status(),
            "elapsed_ms": self.elapsed_ms,
        });
        match &self.result {
            PeerResult::Ok(data) => row["data"] = data.clone(),
            PeerResult::Remote(error) => row["error"] = json!({ "code": error.code, "message": error.message }),
            PeerResult::Unreachable(message) => row["detail"] = json!(message),
            PeerResult::Timeout | PeerResult::NotRegistered => {}
        }
        row
    }

    /// Whether this row is the outcome the caller hoped for.
    pub fn is_ok(&self) -> bool {
        matches!(self.result, PeerResult::Ok(_))
    }
}

/// A batch's outcome.
#[derive(Debug, Clone, PartialEq)]
pub struct FleetReport {
    /// One row per requested peer, in the order the caller listed them.
    pub outcomes: Vec<PeerOutcome>,
    /// When the batch started, in Unix milliseconds.
    pub started_unix_ms: u64,
}

impl FleetReport {
    /// Rows that succeeded.
    pub fn succeeded(&self) -> Vec<&PeerOutcome> {
        self.outcomes.iter().filter(|row| row.is_ok()).collect()
    }

    /// Rows that did not.
    pub fn failed(&self) -> Vec<&PeerOutcome> {
        self.outcomes.iter().filter(|row| !row.is_ok()).collect()
    }

    /// Counts by status name.
    pub fn counts(&self) -> BTreeMap<&'static str, usize> {
        let mut counts = BTreeMap::new();
        for row in &self.outcomes {
            *counts.entry(row.result.status()).or_insert(0) += 1;
        }
        counts
    }

    /// Machine-readable form: the summary an agent reads first, plus every row.
    pub fn to_json(&self) -> Value {
        let counts = self.counts();
        json!({
            "started_unix_ms": self.started_unix_ms,
            "total": self.outcomes.len(),
            "succeeded": self.succeeded().len(),
            "failed": self.failed().len(),
            "counts": counts,
            "outcomes": self.outcomes.iter().map(PeerOutcome::to_json).collect::<Vec<_>>(),
        })
    }
}

/// The controller side: a named set of peers and a fan-out.
pub struct FleetHub {
    peers: BTreeMap<String, Arc<dyn FleetLink>>,
    max_concurrency: usize,
}

impl Default for FleetHub {
    fn default() -> Self {
        Self::new(4)
    }
}

impl FleetHub {
    /// Builds a hub that contacts at most `max_concurrency` peers at once.
    pub fn new(max_concurrency: usize) -> Self {
        Self {
            peers: BTreeMap::new(),
            max_concurrency: max_concurrency.max(1),
        }
    }

    /// Registers (or replaces) a peer. Returns the link it replaced, if any.
    pub fn add_peer(&mut self, name: impl Into<String>, link: Arc<dyn FleetLink>) -> Option<Arc<dyn FleetLink>> {
        self.peers.insert(name.into(), link)
    }

    /// Removes a peer.
    pub fn remove_peer(&mut self, name: &str) -> Option<Arc<dyn FleetLink>> {
        self.peers.remove(name)
    }

    /// Registered peer names, sorted.
    pub fn peers(&self) -> Vec<String> {
        self.peers.keys().cloned().collect()
    }

    /// Fans `request` out to every named peer.
    ///
    /// Names are de-duplicated; an unknown name still gets a row ([`PeerResult::NotRegistered`])
    /// rather than an error, so the caller's matrix always has one row per name it asked for.
    pub fn fan_out(&self, peers: &[String], request: &Request, timeout: Duration) -> FleetReport {
        let started_unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        let mut requested: Vec<String> = Vec::with_capacity(peers.len());
        for name in peers {
            if !requested.contains(name) {
                requested.push(name.clone());
            }
        }

        let queue = Mutex::new(VecDeque::from(requested.clone()));
        let collected = Mutex::new(Vec::with_capacity(requested.len()));
        let workers = usize::min(self.max_concurrency, requested.len().max(1));

        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| loop {
                    let next = {
                        let mut queue = queue.lock().unwrap_or_else(|e| e.into_inner());
                        queue.pop_front()
                    };
                    let Some(peer) = next else {
                        break;
                    };
                    let outcome = self.call_one(&peer, request, timeout);
                    collected
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(outcome);
                });
            }
        });

        let mut rows = collected.into_inner().unwrap_or_else(|e| e.into_inner());
        // Deterministic order: the caller's order, not the completion order. A matrix whose row
        // order varies between runs is a matrix a human cannot diff.
        rows.sort_by_key(|row: &PeerOutcome| {
            requested
                .iter()
                .position(|name| name == &row.peer)
                .unwrap_or(usize::MAX)
        });

        FleetReport {
            outcomes: rows,
            started_unix_ms,
        }
    }

    /// Convenience: the fleet snapshot — `sys.info` at every peer.
    ///
    /// This is requirement 08's "the group at a glance": what each machine is, so the agent can
    /// decide which of them the artifact belongs on.
    pub fn snapshot(&self, peers: &[String], timeout: Duration) -> FleetReport {
        self.fan_out(peers, &Request::new("sys", "info", Value::Null), timeout)
    }

    /// Contacts a single peer.
    pub fn call_one(&self, peer: &str, request: &Request, timeout: Duration) -> PeerOutcome {
        let Some(link) = self.peers.get(peer) else {
            return PeerOutcome {
                peer: peer.to_string(),
                result: PeerResult::NotRegistered,
                elapsed_ms: 0,
            };
        };
        let started = Instant::now();
        let result = match link.call(request, timeout) {
            Ok(Response { ok: true, data, .. }) => {
                PeerResult::Ok(data.unwrap_or(Value::Null))
            }
            Ok(Response { ok: false, error, .. }) => PeerResult::Remote(error.unwrap_or_else(|| {
                RemoteError::new(code::INTERNAL, "the peer reported failure without a code")
            })),
            Err(CallError::Timeout) => PeerResult::Timeout,
            Err(CallError::Link(message)) => PeerResult::Unreachable(message),
            Err(CallError::Protocol(message)) => {
                PeerResult::Unreachable(format!("protocol: {message}"))
            }
        };
        PeerOutcome {
            peer: peer.to_string(),
            result,
            elapsed_ms: started.elapsed().as_millis() as u64,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    enum Script {
        Ok,
        Refuse,
        Fail,
        Sleep(Duration),
    }

    struct Scripted {
        script: Script,
        inflight: Arc<AtomicUsize>,
        peak: Arc<AtomicUsize>,
    }

    impl FleetLink for Scripted {
        fn call(&self, _request: &Request, timeout: Duration) -> Result<Response, CallError> {
            let inflight = self.inflight.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(inflight, Ordering::SeqCst);
            let outcome = match self.script {
                Script::Ok => Ok(Response::success(json!({ "answered": true }))),
                Script::Refuse => Ok(Response::error("forbidden", "not allowed here")),
                Script::Fail => Err(CallError::Link("connection reset".into())),
                Script::Sleep(duration) => {
                    if duration >= timeout {
                        std::thread::sleep(timeout);
                        Err(CallError::Timeout)
                    } else {
                        std::thread::sleep(duration);
                        Ok(Response::success(json!({ "slept_ms": duration.as_millis() as u64 })))
                    }
                }
            };
            self.inflight.fetch_sub(1, Ordering::SeqCst);
            outcome
        }
    }

    struct Harness {
        hub: FleetHub,
        inflight: Arc<AtomicUsize>,
        peak: Arc<AtomicUsize>,
    }

    impl Harness {
        fn new() -> Self {
            Self {
                hub: FleetHub::new(8),
                inflight: Arc::new(AtomicUsize::new(0)),
                peak: Arc::new(AtomicUsize::new(0)),
            }
        }

        fn peer(&mut self, name: &str, script: Script) -> &mut Self {
            self.hub.add_peer(
                name,
                Arc::new(Scripted {
                    script,
                    inflight: self.inflight.clone(),
                    peak: self.peak.clone(),
                }),
            );
            self
        }
    }

    fn request() -> Request {
        Request::new("sys", "info", Value::Null)
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_matrix_keeps_every_kind_of_outcome() {
        let mut h = Harness::new();
        h.peer("good", Script::Ok)
            .peer("refusing", Script::Refuse)
            .peer("broken", Script::Fail);
        let report = h.hub.fan_out(&names(&["good", "refusing", "broken", "ghost"]), &request(), Duration::from_millis(500));

        assert_eq!(report.outcomes.len(), 4);
        assert_eq!(report.outcomes[0].result, PeerResult::Ok(json!({ "answered": true })));
        assert_eq!(
            report.outcomes[1].result,
            PeerResult::Remote(RemoteError::new("forbidden", "not allowed here"))
        );
        assert!(matches!(report.outcomes[2].result, PeerResult::Unreachable(_)));
        assert_eq!(report.outcomes[3].result, PeerResult::NotRegistered);
        assert_eq!(report.succeeded().len(), 1);
        assert_eq!(report.failed().len(), 3);
    }

    #[test]
    fn one_slow_peer_does_not_hold_up_the_others() {
        let mut h = Harness::new();
        h.hub = FleetHub::new(4);
        h.peer("slow", Script::Sleep(Duration::from_millis(50)))
            .peer("fast-a", Script::Ok)
            .peer("fast-b", Script::Ok)
            .peer("dead", Script::Sleep(Duration::from_secs(10)));

        let started = Instant::now();
        let report = h
            .hub
            .fan_out(&names(&["slow", "fast-a", "fast-b", "dead"]), &request(), Duration::from_millis(150));
        let elapsed = started.elapsed();

        assert_eq!(report.outcomes[0].result.status(), "ok");
        assert_eq!(report.outcomes[1].result.status(), "ok");
        assert_eq!(report.outcomes[2].result.status(), "ok");
        assert_eq!(report.outcomes[3].result.status(), "timeout");
        // The slowest peer bounded the batch, not the sum of all of them.
        assert!(elapsed < Duration::from_millis(600), "batch took {elapsed:?}");
    }

    #[test]
    fn peers_really_run_concurrently() {
        let mut h = Harness::new();
        h.hub = FleetHub::new(4);
        for name in ["a", "b", "c", "d"] {
            h.peer(name, Script::Sleep(Duration::from_millis(120)));
        }
        let started = Instant::now();
        let report = h
            .hub
            .fan_out(&names(&["a", "b", "c", "d"]), &request(), Duration::from_secs(3));
        let elapsed = started.elapsed();
        assert_eq!(report.succeeded().len(), 4);
        assert!(h.peak.load(Ordering::SeqCst) >= 2, "workers did not overlap");
        assert!(elapsed < Duration::from_millis(400), "serial execution: {elapsed:?}");
    }

    #[test]
    fn concurrency_is_capped() {
        let mut h = Harness::new();
        h.hub = FleetHub::new(2);
        for name in ["a", "b", "c", "d"] {
            h.peer(name, Script::Sleep(Duration::from_millis(80)));
        }
        h.hub
            .fan_out(&names(&["a", "b", "c", "d"]), &request(), Duration::from_secs(3));
        assert!(h.peak.load(Ordering::SeqCst) <= 2);
    }

    #[test]
    fn repeated_names_get_one_row() {
        let mut h = Harness::new();
        h.peer("a", Script::Ok);
        let report = h.hub.fan_out(&names(&["a", "a", "a"]), &request(), Duration::from_millis(500));
        assert_eq!(report.outcomes.len(), 1);
    }

    #[test]
    fn the_report_serializes_with_a_readable_summary() {
        let mut h = Harness::new();
        h.peer("good", Script::Ok).peer("broken", Script::Fail);
        let report = h
            .hub
            .fan_out(&names(&["good", "broken"]), &request(), Duration::from_millis(500));
        let json = report.to_json();
        assert_eq!(json["total"], 2);
        assert_eq!(json["succeeded"], 1);
        assert_eq!(json["failed"], 1);
        assert_eq!(json["counts"]["ok"], 1);
        assert_eq!(json["counts"]["unreachable"], 1);
        assert_eq!(json["outcomes"][0]["peer"], "good");
    }

    #[test]
    fn snapshot_asks_for_system_info() {
        let mut h = Harness::new();
        h.peer("a", Script::Ok);
        let report = h.hub.snapshot(&names(&["a"]), Duration::from_millis(500));
        assert!(report.outcomes[0].is_ok());
    }
}
