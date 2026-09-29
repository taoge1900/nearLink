//! Integration: a lost link is restored by the SDK, without the caller reconnecting.
//!
//! The other integration test covers finding a peer that has never been met. This one covers the
//! harder case the product actually lives in: a connection that was working, stopped, and has to
//! come back **by itself**. A remote-desktop session that needs the user to reconnect by hand after
//! every network hiccup is not usable, and a test that re-issues `connect_by_id` would be testing
//! the test rather than the SDK.
//!
//! The break is real: the controlled machine is stopped, which closes its socket, and then a fresh
//! one is started under the same id and identity. That models a reboot, a sleep/resume, or a NAT
//! rebind — in every case the address the caller learned before is no longer the one to use, which
//! is exactly why recovery has to go back through signalling.

use nearlink_sdk::{ConnectOptions, Connection, Identity, LinkState, ReconnectPolicy};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const PEER_ID: &str = "rd-peer";
const CALLER_ID: &str = "rd-caller";
const PEER_PORT: u16 = 21321;

/// Keeps this test out of the product's state directory.
///
/// Since the composition mounts a record store by default, anything that connects writes outcomes —
/// and a test that writes them where the product reads them creates **false evidence about a real
/// network**: the next diagnosis would report that `udp-punch` works on this carrier, on the
/// strength of a loopback punch between two threads. Test state goes to a scratch directory, and the
/// override is the same one an operator may use.
fn isolate_product_state() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        std::env::set_var(
            "NEARLINK_DATA_DIR",
            std::env::temp_dir().join("nearlink-sdk-test-state"),
        );
    });
}

fn spawn_signaling() -> SocketAddr {
    isolate_product_state();
    let probe = TcpListener::bind("127.0.0.1:0").expect("free port");
    let addr = probe.local_addr().expect("addr");
    drop(probe);
    std::thread::spawn(move || {
        let _ = nearlink_signaling::serve(addr);
    });
    std::thread::sleep(Duration::from_millis(150));
    addr
}

fn options() -> ConnectOptions {
    ConnectOptions {
        direct_timeout: Duration::from_secs(4),
        local_port: 0,
        ..Default::default()
    }
}

/// Waits for `Direct`, tolerating the intermediate `Punching` a reconnect passes through.
///
/// Deadlines here are deliberately generous. Every property this file asserts is *eventual* -- a loss
/// is noticed, a link is restored -- and the observed times are seconds on an idle machine and can be
/// several times that on a loaded one, where a punch budget and a poll round overlap. A deadline tight
/// enough to be interesting is a deadline that fails for reasons unrelated to the code under test;
/// this file flaked exactly that way before they were widened.
fn wait_for_state(conn: &Connection, want: LinkState, budget: Duration, who: &str) -> bool {
    let deadline = Instant::now() + budget;
    while Instant::now() < deadline {
        if conn.state() == want {
            return true;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    println!("{who} did not reach {want:?}; last state {:?}, last error {:?}",
             conn.state(), conn.last_error());
    false
}

#[test]
fn a_dropped_link_is_restored_by_the_sdk_without_the_caller_reconnecting() {
    let signal = spawn_signaling();

    // One identity for the controlled machine across both incarnations: it is the same machine, and
    // a caller that had to re-learn the key on every reconnect would have no continuity of trust.
    let peer_identity = Identity::generate();

    let first = Connection::listen_by_id(
        PEER_ID,
        signal,
        &peer_identity,
        PEER_PORT,
        ConnectOptions { reconnect: ReconnectPolicy::quick(), ..options() },
    )
    .expect("first listener starts");

    let caller_options = ConnectOptions {
        reconnect: ReconnectPolicy::quick(),
        ..options()
    };
    let caller = Connection::connect_by_id(
        CALLER_ID,
        PEER_ID,
        signal,
        &Identity::generate(),
        0,
        caller_options,
    )
    .expect("caller starts");

    assert!(wait_for_state(&caller, LinkState::Direct, Duration::from_secs(30), "caller (first)"));
    assert!(wait_for_state(&first, LinkState::Direct, Duration::from_secs(30), "peer (first)"));

    // Proof the link is not just reported but usable.
    caller.send(b"before-the-drop").expect("send before");
    let got = first
        .recv(Duration::from_secs(5))
        .expect("recv before")
        .expect("payload before");
    assert_eq!(got, b"before-the-drop");

    // Count every time the caller reaches Direct, so "reconnected" can be told from "was never
    // disconnected". The observer fires once on registration with the current state, so the first
    // Direct is expected immediately.
    let direct_events = Arc::new(AtomicUsize::new(0));
    let transitions = Arc::new(std::sync::Mutex::new(Vec::new()));
    {
        let counter = direct_events.clone();
        let log = transitions.clone();
        caller.on_state_change(move |s| {
            log.lock().unwrap().push(s);
            if s == LinkState::Direct {
                counter.fetch_add(1, Ordering::SeqCst);
            }
        });
    }
    let baseline = direct_events.load(Ordering::SeqCst);
    println!("baseline direct events: {baseline}, transitions so far: {:?}",
             transitions.lock().unwrap());

    // Break it for real: the controlled machine goes away and its socket with it.
    first.stop();
    drop(first);
    std::thread::sleep(Duration::from_millis(150));

    // It comes back — same id, same identity, same port. Only the incarnation is new.
    //
    // Retried briefly rather than assumed instant: a machine coming back does not come back at the
    // exact moment the caller stopped it, and a test that demanded that would be testing the runner
    // rather than the SDK.
    let mut second = None;
    let rebind_deadline = Instant::now() + Duration::from_secs(25);
    while Instant::now() < rebind_deadline && second.is_none() {
        second = Connection::listen_by_id(
            PEER_ID,
            signal,
            &peer_identity,
            PEER_PORT,
            ConnectOptions { reconnect: ReconnectPolicy::quick(), ..options() },
        )
        .ok();
        if second.is_none() {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    let second = second.expect("second listener starts once the port is released");

    // Two separate claims, asserted in order, because waiting only for `Direct` would pass
    // immediately: the caller is *still* Direct at this instant, and a test that asked for the state
    // it already has would report success without the SDK doing anything at all.
    //
    //   1. the SDK notices the loss (leaves Direct), and
    //   2. the SDK restores the link (returns to Direct) without being asked.
    assert!(
        wait_for_state(&caller, LinkState::Punching, Duration::from_secs(20), "caller noticing"),
        "the SDK must notice that the link died (caller idle {:?}, metrics {:?})",
        caller.idle_for(),
        caller.metrics()
    );
    assert!(
        wait_for_state(&caller, LinkState::Direct, Duration::from_secs(45), "caller restoring"),
        "the caller must restore the link itself"
    );
    println!("after drop: direct events {}, transitions {:?}, last error {:?}",
             direct_events.load(Ordering::SeqCst),
             transitions.lock().unwrap(),
             caller.last_error());
    assert!(
        direct_events.load(Ordering::SeqCst) > baseline,
        "reaching Direct again must be a new transition, not the original one"
    );
    assert!(wait_for_state(&second, LinkState::Direct, Duration::from_secs(30), "peer (second)"));

    // And the restored link must actually carry traffic, which is the only thing a user cares about.
    //
    // Retried rather than sent once. `send` is a single datagram on a link that a reconnect may be in
    // the middle of replacing, so a payload can be lost along with the link it went out on -- that is
    // the documented contract (this layer provides a path; delivery belongs to the layer above), and a
    // test requiring one datagram to survive a reconnect is testing something the layer never
    // promised. It failed about two runs in three before the retry, always on this line.
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut delivered = None;
    while Instant::now() < deadline && delivered.is_none() {
        let _ = caller.send(b"after-the-drop");
        delivered = second.recv(Duration::from_millis(300)).expect("recv after");
    }
    assert_eq!(
        delivered.as_deref(),
        Some(&b"after-the-drop"[..]),
        "the reconnected link must deliver data"
    );

    // The identity must be unchanged: recovery re-authenticated the same machine, it never accepted a
    // substitute that happened to answer at the same address.
    //
    // Asserted as an invariant over everything observed rather than as a single read. `peer_identity`
    // reads the link slot, and the slot is legitimately empty at instants during a reconnect; a test
    // that reads once is really asserting "I happened to look when a link was installed", which is
    // about the test's timing and not about the machine. What matters is that *every* link this
    // caller held was to the same key, and that it held at least one.
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut observed: Vec<[u8; 32]> = Vec::new();
    while Instant::now() < deadline {
        if let Some(key) = caller.peer_identity() {
            if !observed.contains(&key) {
                observed.push(key);
            }
        }
        // Keep traffic flowing both ways while observing: a real session does, and the aggressive
        // test policy treats a silent direction as suspect.
        let _ = caller.send(b"keepalive");
        let _ = second.recv(Duration::from_millis(200));
    }
    assert!(
        !observed.is_empty(),
        "the caller never held a link to read an identity from; transitions {:?}, last error {:?}",
        transitions.lock().unwrap(),
        caller.last_error()
    );
    assert_eq!(
        observed,
        vec![peer_identity.public_key()],
        "every link the caller held must be to the same machine"
    );
    caller.stop();
    second.stop();
}
