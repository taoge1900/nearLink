//! Two-process punch demo: the smallest thing that proves the engine connects.
//!
//! Run it twice, in two terminals — this is deliberately *two processes*, not two threads, because
//! the whole point is that no shared memory or shared state makes it work. What connects them is
//! the wire protocol and nothing else.
//!
//! ```text
//! # terminal 1
//! cargo run --example punch_demo -- listen 21118
//!
//! # terminal 2
//! cargo run --example punch_demo -- connect 127.0.0.1:21118
//! ```
//!
//! What this proves: punching, the handshake, key agreement and encrypted transport all work
//! between independent processes.
//!
//! What it does **not** prove: NAT traversal. Both ends are on this machine, so there is no NAT to
//! cross — the punching strategy (which candidate first, how long to wait on each) is exactly the
//! part loopback cannot exercise. That needs two machines behind different NATs.

use nearlink_sdk::{ConnectOptions, Connection, LinkState};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A demo writes no product state: outcomes recorded here would later be read back as evidence
    // about a network that was never involved. The same override an operator may use.
    std::env::set_var("NEARLINK_DATA_DIR", std::env::temp_dir().join("nearlink-demo-state"));

    let args: Vec<String> = std::env::args().skip(1).collect();
    let role = args.first().map(String::as_str).unwrap_or("");

    let result = match (role, args.get(1)) {
        ("listen", Some(port)) => {
            let port: u16 = port.parse().unwrap_or_else(|_| usage(&format!("bad port: {port}")));
            // A short budget: this demo is watched by a human, and a demo that takes two minutes
            // to decide it cannot connect teaches the watcher nothing.
            let conn = Connection::listen("demo", port, connect_options())?;
            println!("listening on *:{port} (udp)");
            run_session(&conn, "pong-from-listener")
        }
        ("connect", Some(addr)) => {
            let addr: SocketAddr = addr
                .parse()
                .unwrap_or_else(|_| usage(&format!("bad address: {addr}")));
            let conn = Connection::connect("demo", &[addr], connect_options())?;
            println!("connecting to {addr}");
            run_session(&conn, "ping-from-connector")
        }
        _ => usage("expected `listen <port>` or `connect <addr>`"),
    };

    if let Err(e) = result {
        eprintln!("failed: {e}");
        std::process::exit(1);
    }
    Ok(())
}

fn connect_options() -> ConnectOptions {
    ConnectOptions {
        // Sized for a two-machine test driven through a chat bridge, where starting the far end
        // costs several seconds of HTTP round trips. On a LAN this would be absurdly generous; here
        // it is the difference between "the test cannot be run" and "the test runs".
        direct_timeout: Duration::from_secs(90),
        local_port: 0,
        ..Default::default()
    }
}

/// Waits for the link, exchanges one message each way, reports the measured path.
fn run_session(conn: &Connection, first_message: &str) -> Result<(), Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(100);
    while conn.state() == LinkState::Punching && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    match conn.state() {
        LinkState::Direct => println!("link is DIRECT"),
        other => {
            println!("link ended as {other:?} — no direct path was found");
            return Err("no direct path".into());
        }
    }

    // Measure before moving data, so the number describes an idle path rather than one that is
    // being loaded by the transfer we just started.
    match conn.measure_rtt(Duration::from_secs(2)) {
        Ok(rtt) => println!("round trip: {rtt:?}"),
        Err(e) => println!("round-trip measurement failed: {e}"),
    }

    conn.send(first_message.as_bytes())?;
    println!("sent: {first_message}");

    match conn.recv(Duration::from_secs(5))? {
        Some(payload) => println!("received: {}", String::from_utf8_lossy(&payload)),
        None => println!("received: nothing (timed out)"),
    }

    let m = conn.metrics();
    println!(
        "metrics: rtt={:?} ipv6={} sent={} received={} rejected={}",
        m.rtt_ms, m.is_ipv6, m.sent, m.received, m.rejected
    );
    Ok(())
}

fn usage(problem: &str) -> ! {
    eprintln!(
        "punch_demo: {problem}\n\n\
         USAGE:\n  \
         punch_demo listen <port>     wait for a peer\n  \
         punch_demo connect <addr>    punch toward a peer\n\n\
         EXAMPLE:\n  \
         punch_demo listen 21118\n  \
         punch_demo connect 127.0.0.1:21118"
    );
    std::process::exit(2);
}
