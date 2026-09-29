//! End-to-end demo: signalling, discovery, punching, encrypted exchange — the whole path.
//!
//! ```text
//! cargo run --example connect_by_id
//! ```
//!
//! Self-contained on purpose: it starts a signalling server, brings up a listener and a caller,
//! and has them find each other **by ID** — which is the product's actual promise
//! (`Connect(PeerID)`), not the lowered bar of "hand it two addresses".
//!
//! What this proves: the signalling service introduces two peers that have never met; the engine
//! punches between them; the handshake authenticates each to the other; and the identities that
//! come out the far end are the ones the signalling service named, not whoever raced to answer.
//!
//! What it still does **not** prove: NAT traversal. Both peers are on this machine, so the path
//! between them crosses no NAT. The punching *strategy* is exactly what loopback cannot exercise.

use nearlink_sdk::{ConnectOptions, Connection, Identity, LinkState};
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::{Duration, Instant};

const CALLER_ID: &str = "111222333";
const LISTENER_ID: &str = "987654321";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A demo writes no product state: outcomes recorded here would later be read back as evidence
    // about a network that was never involved. The same override an operator may use.
    std::env::set_var("NEARLINK_DATA_DIR", std::env::temp_dir().join("nearlink-demo-state"));

    let signal_addr = spawn_signaling_server();
    println!("signalling server on {signal_addr}");

    let options = ConnectOptions {
        direct_timeout: Duration::from_secs(4),
        local_port: 0,
        ..Default::default()
    };

    // The machine that is "there": publishes itself under an id and waits.
    let listener_identity = Identity::generate();
    let listener = Connection::listen_by_id(
        LISTENER_ID,
        signal_addr,
        &listener_identity,
        21234,
        options.clone(),
    )?;
    println!("listener {LISTENER_ID} registered, waiting");

    // Diagnostic: what did the listener actually publish? If the answer is empty or unusable, the
    // caller has nowhere to punch, and that is a different bug from a punch that fails.
    {
        use nearlink_signaling::Client;
        let mut probe = Client::connect(signal_addr)?;
        match probe.lookup(LISTENER_ID)? {
            nearlink_signaling::Response::Peer { registration } => {
                println!("  published candidates: {:?}", registration.candidates);
            }
            other => println!("  lookup returned {other:?}"),
        }
    }

    // Re-register with a loopback candidate, and say why, because this is the single most
    // misleading thing about testing peer-to-peer code on one machine.
    //
    // The listener's *real* candidates are its routable addresses, and a punch toward them is
    // dropped by the host firewall: inbound UDP to a port no rule allows is blocked by default on
    // Windows. Loopback is exempt from that, so it exercises the signalling, the punch, the
    // handshake and the encryption — everything except the firewall rule that a real deployment
    // needs. Without this substitution the demo would fail for a reason that has nothing to do
    // with the code under test, which is exactly how a working implementation gets "fixed" until
    // it breaks.
    {
        use nearlink_signaling::{Client, Registration};
        let mut c = Client::connect(signal_addr)?;
        c.register(&Registration {
            peer_id: LISTENER_ID.into(),
            identity: listener_identity.public_key().to_vec(),
            candidates: vec!["127.0.0.1:21234".parse().expect("valid loopback addr")],
        })?;
        println!("  (re-registered with a loopback candidate — see the comment in this example)");
    }

    // The machine that reaches out: knows only the id and the server.
    let caller_identity = Identity::generate();
    let caller = Connection::connect_by_id(
        CALLER_ID,
        LISTENER_ID,
        signal_addr,
        &caller_identity,
        0,
        options,
    )?;
    caller.on_state_change(|s| println!("  caller state -> {s:?}"));
    listener.on_state_change(|s| println!("  listener state -> {s:?}"));
    println!("caller {CALLER_ID} looking up {LISTENER_ID}");

    wait_for_direct(&caller, "caller")?;
    wait_for_direct(&listener, "listener")?;
    println!("\nboth ends report DIRECT\n");

    // Drive the listener on its own thread from here on.
    //
    // The engine is not self-driving: keep-alives are answered inside `recv`, so a peer that stops
    // reading also stops answering — and the other side's round-trip measurement then times out
    // with no clue why. Every real application runs a loop like this one; the SDK deliberately
    // does not hide a thread the caller can neither see nor stop.
    let listener = Arc::new(listener);
    let listener_for_thread = listener.clone();
    let listener_thread = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            match listener_for_thread.recv(Duration::from_millis(300)) {
                Ok(Some(payload)) => {
                    println!("listener received: {}", String::from_utf8_lossy(&payload))
                }
                Ok(None) => {}
                Err(e) => {
                    println!("listener stopped: {e}");
                    break;
                }
            }
        }
    });

    // The property the signalling server cannot fake: each end learns the other's long-term
    // identity from the handshake, and it must match what the server published.
    let caller_sees = caller.peer_identity().expect("caller has a peer identity");
    let listener_sees = listener.peer_identity().expect("listener has a peer identity");
    assert_eq!(caller_sees, listener_identity.public_key(), "caller must see the listener's real key");
    assert_eq!(listener_sees, caller_identity.public_key(), "listener must see the caller's real key");
    println!("identity check: each side authenticated the other ✓");

    match caller.measure_rtt(Duration::from_secs(2)) {
        Ok(rtt) => println!("round trip: {rtt:?}"),
        Err(e) => println!("round-trip measurement failed: {e}"),
    }

    caller.send(b"hello from the caller")?;
    std::thread::sleep(Duration::from_millis(400));
    listener.send(b"hello from the listener")?;
    match caller.recv(Duration::from_secs(5))? {
        Some(payload) => println!("caller received: {}", String::from_utf8_lossy(&payload)),
        None => println!("caller received nothing"),
    }
    let _ = listener_thread.join();

    let m = caller.metrics();
    println!(
        "\ncaller metrics: rtt={:?} ipv6={} sent={} received={} rejected={}",
        m.rtt_ms, m.is_ipv6, m.sent, m.received, m.rejected
    );
    Ok(())
}

/// Starts a signalling server on a free loopback port.
///
/// Binds first to learn a free port, then hands the address to `serve`. There is a race between
/// releasing and rebinding; on a machine running this demo nothing else competes for the port, and
/// a failure here is loud rather than silent.
fn spawn_signaling_server() -> SocketAddr {
    let probe = TcpListener::bind("127.0.0.1:0").expect("a free port");
    let addr = probe.local_addr().expect("local addr");
    drop(probe);
    std::thread::spawn(move || {
        let _ = nearlink_signaling::serve(addr);
    });
    // Give the accept loop a moment to start; without it the first register can race the bind.
    std::thread::sleep(Duration::from_millis(200));
    addr
}

fn wait_for_direct(conn: &Connection, who: &str) -> Result<(), Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(15);
    while conn.state() == LinkState::Punching && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    match conn.state() {
        LinkState::Direct => Ok(()),
        other => {
            eprintln!("{who}: link ended as {other:?}");
            Err(format!("{who} could not reach DIRECT").into())
        }
    }
}
