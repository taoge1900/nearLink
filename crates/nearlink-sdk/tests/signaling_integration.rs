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

/// Starts a signalling server on a free loopback port.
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

    // Retried, because `send` is a single datagram over UDP with no retransmission. One datagram
    // that is lost -- or that arrives while the liveness probe is reading and is handed to the next
    // `recv` rather than this one -- must not fail a test about whether two peers can talk at all.
    // An application that needs delivery guarantees gets them from the session layer above; this
    // layer promises a path, not a queue.
    //
    // This test flaked before the retry was added, only under a full-suite run and never in
    // isolation, which is exactly the signature of a dropped single packet rather than a logic bug.
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut got = None;
    while Instant::now() < deadline && got.is_none() {
        caller.send(b"ping").expect("send");
        got = listener.recv(Duration::from_millis(500)).expect("recv");
    }
    assert_eq!(
        got.as_deref(),
        Some(&b"ping"[..]),
        "the payload never arrived within the deadline; state {:?}/{:?}, errors {:?}/{:?}",
        caller.state(),
        listener.state(),
        caller.last_error(),
        listener.last_error()
    );
}

#[test]
fn a_peer_that_asks_for_any_port_still_publishes_a_real_one() {
    // `local_port: 0` means "let the OS choose", which is right for a socket and wrong for an
    // advertised candidate: candidates are the address this machine outbound-routes from with a port
    // stamped on, so passing 0 through publishes `address:0` -- and nothing can punch at port 0. That
    // silently removes the half of hole punching where the *peer* sends first, which is precisely the
    // half a machine behind a NAT depends on. Observed in the wild as a zero-port candidate list.
    let signal = spawn_signaling();

    let listener = Connection::listen_by_id(
        "any-port-peer",
        signal,
        &Identity::generate(),
        0,
        options(),
    )
    .expect("listener starts");

    // Ask the service what it was told, rather than trusting the code path that told it.
    let mut client = nearlink_signaling::Client::connect(signal).expect("client");
    let registration = match client.lookup("any-port-peer").expect("lookup") {
        nearlink_signaling::Response::Peer { registration } => registration,
        other => panic!("expected the peer to be registered, got {other:?}"),
    };
    assert!(
        !registration.candidates.is_empty(),
        "a machine that can be reached must publish somewhere to be reached"
    );
    for candidate in &registration.candidates {
        assert_ne!(
            candidate.port(),
            0,
            "published {candidate} with port 0: a peer cannot punch at it, so this machine cannot be              reached from behind a NAT"
        );
    }
    listener.stop();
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