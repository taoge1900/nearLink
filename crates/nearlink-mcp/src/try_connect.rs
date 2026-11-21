//! `POST /api/v1/try-connect`: one real dial, described structurally (task 23 ③).
//!
//! The endpoint exists so an assistant can say "I changed the strategy; did it help?" and get an
//! answer instead of reading logs. Two properties keep that power from being a liability: only
//! one dial runs at a time, and a caller must wait out a cooldown between dials. A diagnosis tool
//! that could be turned into a packet flood against a peer would be worse than no tool.
//!
//! The dial itself is the SDK's own `Connection::connect`: real punch, real handshake. This
//! module adds the waiting, the classification and the gate — not a second network path.

use nearlink_sdk::{ConnectOptions, Connection, Error, LinkState};
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A dial that did not run: either one is already running, or the last one is too recent.
#[derive(Debug)]
pub struct Busy {
    /// How long the caller should wait before asking again.
    pub retry_after_ms: u64,
    /// Which gate refused: a dial already running, or the cooldown.
    pub reason: &'static str,
}

/// What one dial did, in a shape an assistant can act on.
#[derive(Debug, Serialize)]
pub struct DialOutcome {
    /// Whether a link was established.
    pub ok: bool,
    /// `direct` when a peer-to-peer path won; absent when no path was established.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<&'static str>,
    /// Stable class, not a sentence: `no-candidates`, `no-direct-path`, `timeout`,
    /// `signaling`, `peer-offline`, `identity-mismatch`, `composition`, `local-socket`,
    /// `identity`, `dial-failed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<&'static str>,
    /// Wall-clock time of the attempt, so a model can compare strategies.
    pub elapsed_ms: u64,
    /// Human-readable detail for the model to translate; never the only signal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocker: Option<String>,
}

const COOLDOWN: Duration = Duration::from_secs(10);
const MAX_TIMEOUT: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(25);

/// Single-concurrency plus cooldown, with time passed in so the policy is testable without a
/// real dial and a real clock.
#[derive(Default)]
struct DialGate {
    last_started: Option<Instant>,
    running: bool,
}

impl DialGate {
    fn try_begin(&mut self, now: Instant) -> Result<(), Busy> {
        if self.running {
            return Err(Busy {
                retry_after_ms: COOLDOWN.as_millis() as u64,
                reason: "a dial is already running",
            });
        }
        if let Some(last) = self.last_started {
            let elapsed = now.saturating_duration_since(last);
            if elapsed < COOLDOWN {
                return Err(Busy {
                    retry_after_ms: (COOLDOWN - elapsed).as_millis() as u64,
                    reason: "cooldown after the previous dial",
                });
            }
        }
        self.running = true;
        self.last_started = Some(now);
        Ok(())
    }

    fn finish(&mut self) {
        self.running = false;
    }
}

fn gate() -> &'static Mutex<DialGate> {
    static GATE: Mutex<DialGate> = Mutex::new(DialGate {
        last_started: None,
        running: false,
    });
    &GATE
}

/// Run one dial, or refuse because one is running / the cooldown has not elapsed.
pub fn try_connect(
    peer: &str,
    candidates: &[SocketAddr],
    timeout: Option<Duration>,
) -> Result<DialOutcome, Busy> {
    let started = Instant::now();
    {
        let mut gate = gate().lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        gate.try_begin(started)?;
    }
    let outcome = dial(peer, candidates, timeout, started);
    gate().lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .finish();
    Ok(outcome)
}

fn dial(
    peer: &str,
    candidates: &[SocketAddr],
    timeout: Option<Duration>,
    started: Instant,
) -> DialOutcome {
    let budget = timeout.unwrap_or(ConnectOptions::default().direct_timeout).min(MAX_TIMEOUT);
    let options = ConnectOptions {
        direct_timeout: budget,
        ..ConnectOptions::default()
    };
    let connection = match Connection::connect(peer, candidates, options) {
        Ok(connection) => connection,
        Err(error) => return failed(started, classify(&error), error.to_string()),
    };
    // The connect call returns immediately; the punch and handshake run on a background thread.
    // Wait for a terminal state, not just for "not punching", so a failure is reported as one.
    let deadline = started + budget + Duration::from_millis(250);
    loop {
        match connection.state() {
            LinkState::Direct => {
                return DialOutcome {
                    ok: true,
                    path: Some("direct"),
                    error_code: None,
                    elapsed_ms: elapsed(started),
                    blocker: None,
                }
            }
            LinkState::Relay => {
                return DialOutcome {
                    ok: true,
                    path: Some("relay"),
                    error_code: None,
                    elapsed_ms: elapsed(started),
                    blocker: None,
                }
            }
            LinkState::Disconnected => {
                return failed(started, "no-direct-path", "every candidate failed".into())
            }
            LinkState::Punching => {}
        }
        if Instant::now() >= deadline {
            return failed(
                started,
                "timeout",
                format!("no terminal state within {} ms", budget.as_millis()),
            );
        }
        std::thread::sleep(POLL);
    }
}

fn failed(started: Instant, code: &'static str, blocker: String) -> DialOutcome {
    DialOutcome {
        ok: false,
        path: None,
        error_code: Some(code),
        elapsed_ms: elapsed(started),
        blocker: Some(blocker),
    }
}

fn elapsed(started: Instant) -> u64 {
    started.elapsed().as_millis() as u64
}

fn classify(error: &Error) -> &'static str {
    match error {
        Error::NoCandidates => "no-candidates",
        Error::NoDirectPath => "no-direct-path",
        Error::NotConnected => "dial-failed",
        Error::PayloadTooLarge => "dial-failed",
        Error::Signaling(_) => "signaling",
        Error::PeerOffline => "peer-offline",
        Error::IdentityMismatch => "identity-mismatch",
        Error::Identity(_) => "identity",
        Error::Composition(_) => "composition",
        Error::LocalSocket(_) => "local-socket",
    }
}

#[cfg(test)]
mod tests {
    use super::{DialGate, COOLDOWN};
    use std::time::{Duration, Instant};

    #[test]
    fn a_second_dial_during_the_cooldown_is_refused_with_a_retry_hint() {
        let mut gate = DialGate::default();
        let now = Instant::now();
        gate.try_begin(now).expect("first dial");
        gate.finish();

        let busy = gate.try_begin(now + Duration::from_millis(1)).expect_err("cooldown");
        assert_eq!(busy.reason, "cooldown after the previous dial");
        assert!(busy.retry_after_ms > 9_000, "{}", busy.retry_after_ms);

        gate.try_begin(now + COOLDOWN + Duration::from_millis(1))
            .expect("cooldown elapsed");
    }

    #[test]
    fn a_running_dial_blocks_a_second_one() {
        let mut gate = DialGate::default();
        let now = Instant::now();
        gate.try_begin(now).expect("first dial");
        let busy = gate.try_begin(now).expect_err("a dial is already running");
        assert_eq!(busy.reason, "a dial is already running");
        assert_eq!(busy.retry_after_ms, COOLDOWN.as_millis() as u64);
    }

    #[test]
    fn the_gate_reopens_after_a_finished_dial_and_the_cooldown() {
        let mut gate = DialGate::default();
        let now = Instant::now();
        gate.try_begin(now).expect("first");
        gate.finish();
        assert!(gate.try_begin(now + COOLDOWN).is_ok());
    }
}
