//! Integration: two peers that have never met find each other through a signalling server.
//!
//! This is the test that covers the path the product actually uses — `Connect(PeerID)` — as opposed
//! to the unit tests, which hand the engine addresses directly. The difference matters: the extra
//! steps here (publish, look up, verify the identity that comes back) are where the interesting
//! mistakes live.

use nearlink_sdk::{ConnectOptions, Connection, Identity, LinkState};
use std::net::{SocketAddr, TcpListener};
use std::time::{Duration, Instant};

fn options() -> ConnectOptions {
    ConnectOptions {
        direct_timeout: Duration::from_secs(4),
        local_port: 0,
        ..Default::default()
    }
}

/// Starts a signalling server on a free loopback port.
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

fn wait_for_direct(conn: &Connection, who: &str) -> LinkState {
    let deadline = Instant::now() + Duration::from_secs(12);
    while conn.state() == LinkState::Punching && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(40));
    }
    let state = conn.state();
    println!("{who} ended as {state:?}");
    if state != LinkState::Direct {
        println!("  {who} last_error: {:?}", conn.last_error());
    }
    state
}

#[test]
fn two_peers_find_each_other_by_id_and_exchange_authenticated_data() {
    let signal = spawn_signaling();
    println!("signalling on {signal}");

    let listener_identity = Identity::generate();
    let listener = Connection::listen_by_id(
        "listener-peer",
        signal,
        &listener_identity,
        21301,
        options(),
    )
    .expect("listener starts");
    println!("listener registered");

    let caller_identity = Identity::generate();
    let caller =
        Connection::connect_by_id("caller-peer", "listener-peer", signal, &caller_identity, 0, options())
            .expect("caller starts");
    println!("caller started");

    let caller_state = wait_for_direct(&caller, "caller");
    let listener_state = wait_for_direct(&listener, "listener");
    assert_eq!(caller_state, LinkState::Direct, "caller must reach a direct link");
    assert_eq!(listener_state, LinkState::Direct, "listener must reach a direct link");

    // The identities the handshake produced must be the ones the signalling service published —
    // this is what a compromised signalling server cannot forge.
    assert_eq!(
        caller.peer_identity(),
        Some(listener_identity.public_key()),
        "caller must authenticate the listener"
    );
    assert_eq!(
        listener.peer_identity(),
        Some(caller_identity.public_key()),
        "listener must authenticate the caller"
    );

    caller.send(b"ping").expect("send");
    let got = listener.recv(Duration::from_secs(5)).expect("recv").expect("payload");
    assert_eq!(got, b"ping");
}

#[test]
fn connecting_to_an_unregistered_id_reports_offline_not_an_error() {
    // A user typing an id that is not online must get a distinguishable answer, or every typo
    // looks like a service outage.
    let signal = spawn_signaling();
    let result = Connection::connect_by_id(
        "caller-peer",
        "nobody-home",
        signal,
        &Identity::generate(),
        0,
        options(),
    );
    match result {
        Err(nearlink_sdk::Error::PeerOffline) => {}
        other => panic!("expected PeerOffline, got {other:?}"),
    }
}