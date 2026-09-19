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

fn spawn_signaling() -> SocketAddr {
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

    assert!(wait_for_state(&caller, LinkState::Direct, Duration::from_secs(12), "caller (first)"));
    assert!(wait_for_state(&first, LinkState::Direct, Duration::from_secs(12), "peer (first)"));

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
    let rebind_deadline = Instant::now() + Duration::from_secs(15);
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
        wait_for_state(&caller, LinkState::Punching, Duration::from_secs(15), "caller noticing"),
        "the SDK must notice that the link died"
    );
    assert!(
        wait_for_state(&caller, LinkState::Direct, Duration::from_secs(30), "caller restoring"),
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
    assert!(wait_for_state(&second, LinkState::Direct, Duration::from_secs(12), "peer (second)"));

    // And the restored link must actually carry traffic, which is the only thing a user cares about.
    caller.send(b"after-the-drop").expect("send after");
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut delivered = None;
    while Instant::now() < deadline && delivered.is_none() {
        delivered = second.recv(Duration::from_millis(300)).expect("recv after");
    }
    assert_eq!(
        delivered.as_deref(),
        Some(&b"after-the-drop"[..]),
        "the reconnected link must deliver data"
    );

    // The identity must be unchanged: recovery re-authenticated the same machine, it did not accept
    // a substitute that happened to answer at the same address.
    assert_eq!(caller.peer_identity(), Some(peer_identity.public_key()));
    caller.stop();
    second.stop();
}
