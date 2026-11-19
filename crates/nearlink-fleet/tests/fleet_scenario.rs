//! The requirement-08 scenario, end to end, without a network.
//!
//! Requirements 08's working picture: the source lives on one controller machine, and the agent
//! there must drive a group of remote machines. This test builds that picture out of real
//! [`Channel`]s, real [`Executor`]s and real policies, connected by in-memory pipes — so the
//! assertions are about the product semantics (a per-machine matrix, structural refusals), not
//! about sockets.
//!
//! The transport is swapped out because the point being tested is *not* "does UDP work on this
//! machine" (the engine's own tests and the two-machine acceptance runs cover that); it is "does
//! one request, sent to four differently-configured machines, produce four correct rows".

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use nearlink_fleet::backend::Backends;
use nearlink_fleet::channel::{Channel, Datagram, FleetLink};
use nearlink_fleet::executor::Executor;
use nearlink_fleet::grants::Policy;
use nearlink_fleet::hub::{FleetHub, PeerResult};
use nearlink_fleet::protocol::Request;
use serde_json::{json, Value};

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

fn pipe_pair() -> (End, End) {
    let controller = Arc::new(Pipe::default());
    let host = Arc::new(Pipe::default());
    let controller_end = End {
        mine: controller.clone(),
        peer: host.clone(),
    };
    let host_end = End {
        mine: host,
        peer: controller,
    };
    (controller_end, host_end)
}

/// Starts a host with `policy` and returns the controller's end of its link.
fn start_host(policy: &str) -> (Arc<dyn FleetLink>, Arc<AtomicBool>) {
    let policy = Policy::from_json_str(policy).expect("test policy parses");
    let backends = Backends::from_policy(&policy).expect("test policy builds");
    let executor = Arc::new(Executor::new(backends));
    let (controller, host) = pipe_pair();
    let stop = Arc::new(AtomicBool::new(false));
    let host_stop = stop.clone();
    std::thread::spawn(move || {
        while !host_stop.load(Ordering::SeqCst) {
            match host.recv(Duration::from_millis(20)) {
                Ok(Some(datagram)) => {
                    for reply in executor.handle(&datagram) {
                        let _ = host.send(&reply);
                    }
                }
                Ok(None) => {}
                Err(_) => break,
            }
        }
    });
    let channel = Channel::new(controller).with_retry(Duration::from_millis(40));
    (Arc::new(channel), stop)
}

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

#[test]
fn the_group_at_a_glance_and_a_per_machine_matrix() {
    // A build host that can run allowlisted programs, a plain test machine, and a machine whose
    // policy is read-only.
    let (build, stop_build) = start_host(
        r#"{
            "sys": {},
            "term": { "allow_programs": [], "default_timeout_ms": 2000 }
        }"#,
    );
    let (plain, stop_plain) = start_host(r#"{ "sys": {} }"#);
    // A machine that is registered but not answering (offline, path not punched, …).
    let (offline, _offline_end) = pipe_pair();
    let offline_channel: Arc<dyn FleetLink> =
        Arc::new(Channel::new(offline).with_retry(Duration::from_millis(40)));

    let mut hub = FleetHub::new(4);
    hub.add_peer("build-host", build);
    hub.add_peer("plain-test", plain);
    hub.add_peer("offline", offline_channel);

    // 1. The snapshot: every machine that answers is described, the offline one is a row too.
    let snapshot = hub.snapshot(&names(&["build-host", "plain-test", "offline"]), Duration::from_millis(300));
    assert_eq!(snapshot.outcomes.len(), 3);
    assert_eq!(snapshot.outcomes[0].result.status(), "ok");
    assert_eq!(snapshot.outcomes[1].result.status(), "ok");
    assert_eq!(snapshot.outcomes[2].result.status(), "timeout");
    let host_info = match &snapshot.outcomes[0].result {
        PeerResult::Ok(info) => info.clone(),
        other => panic!("expected system info, got {other:?}"),
    };
    assert!(host_info.get("os").is_some());

    // The human-readable summary an agent starts from.
    let summary = snapshot.to_json();
    assert_eq!(summary["total"], 3);
    assert_eq!(summary["succeeded"], 2);
    assert_eq!(summary["failed"], 1);
    assert_eq!(summary["counts"]["timeout"], 1);

    // 2. A command the group is asked to run: the build host refuses (empty allowlist — the
    //    default even though `term` is granted), the plain machine does not grant the domain at
    //    all, the offline machine never answers. Three rows, three different reasons.
    let exec = Request::new("term", "exec", json!({ "program": "any-program", "args": [] }));
    let report = hub.fan_out(&names(&["build-host", "plain-test", "offline"]), &exec, Duration::from_millis(300));
    assert_eq!(report.outcomes[0].result.status(), "remote_error");
    assert_eq!(report.outcomes[1].result.status(), "remote_error");
    assert_eq!(report.outcomes[2].result.status(), "timeout");

    let codes: Vec<String> = report
        .outcomes
        .iter()
        .filter_map(|row| match &row.result {
            PeerResult::Remote(error) => Some(error.code.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(codes, vec!["forbidden".to_string(), "denied".to_string()]);
    // `denied` (domain not granted) and `forbidden` (program not allowlisted) are different
    // answers, which is the whole point of the taxonomy.

    // 3. A file read from the read-only machine is refused by domain, not by accident.
    let read = Request::new("fs", "read", Value::Null);
    let report = hub.call_one("plain-test", &read, Duration::from_millis(300));
    assert_eq!(report.result.status(), "remote_error");

    stop_build.store(true, Ordering::SeqCst);
    stop_plain.store(true, Ordering::SeqCst);
}

#[test]
fn one_machine_failing_does_not_stop_the_rest() {
    let (a, stop_a) = start_host(r#"{ "sys": {} }"#);
    let (b, stop_b) = start_host(r#"{ "sys": {} }"#);
    let (dead, _dead_end) = pipe_pair();

    let mut hub = FleetHub::new(3);
    hub.add_peer("a", a);
    hub.add_peer("dead", Arc::new(Channel::new(dead)));
    hub.add_peer("b", b);

    let report = hub.snapshot(
        &names(&["a", "dead", "b"]),
        Duration::from_millis(200),
    );
    assert_eq!(report.outcomes.len(), 3);
    assert_eq!(report.outcomes[0].result.status(), "ok");
    assert_eq!(report.outcomes[1].result.status(), "timeout");
    assert_eq!(report.outcomes[2].result.status(), "ok");
    // Row order follows the caller's list, not completion order.
    assert_eq!(report.outcomes[2].peer, "b");

    stop_a.store(true, Ordering::SeqCst);
    stop_b.store(true, Ordering::SeqCst);
}

#[test]
fn an_unknown_peer_name_still_gets_a_row() {
    let (a, stop_a) = start_host(r#"{ "sys": {} }"#);
    let mut hub = FleetHub::new(2);
    hub.add_peer("a", a);
    let report = hub.snapshot(&names(&["a", "nope"]), Duration::from_millis(200));
    assert_eq!(report.outcomes[1].result, PeerResult::NotRegistered);
    assert_eq!(report.to_json()["counts"]["not_registered"], 1);
    stop_a.store(true, Ordering::SeqCst);
}

#[test]
fn a_value_survives_a_round_trip_unchanged() {
    let (host, stop) = start_host(r#"{ "sys": {} }"#);
    let mut hub = FleetHub::new(1);
    hub.add_peer("host", host);
    let outcome = hub.call_one("host", &Request::new("sys", "info", Value::Null), Duration::from_secs(2));
    let info = match outcome.result {
        PeerResult::Ok(info) => info,
        other => panic!("expected info, got {other:?}"),
    };
    assert_eq!(info["os"], std::env::consts::OS);
    assert_eq!(info["arch"], std::env::consts::ARCH);
    stop.store(true, Ordering::SeqCst);
}
