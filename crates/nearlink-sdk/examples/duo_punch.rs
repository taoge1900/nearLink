//! Bidirectional punch: both sides probe outward at the same time.
//!
//! ```text
//! # machine A (behind a router that drops inbound IPv6)
//! duo_punch 21401 [240e:...:b]:21401 initiator
//!
//! # machine B
//! duo_punch 21401 [2408:...:5413]:21401 responder
//! ```
//!
//! ## Why both sides must probe
//!
//! The one-sided version — one peer knocks, the other waits — only works if the waiting peer can
//! accept inbound traffic. On a network whose router drops inbound IPv6, it can not, and the
//! attempt fails even though both machines have routable addresses and both can send.
//!
//! Probing *outward from both ends* is what makes that case work: each side's own outbound packet
//! opens a mapping on its own router, and the other side's probes then arrive through the hole that
//! was just opened. Neither router needed a configuration change, and neither side needed to be
//! reachable in the first place. This is the whole trick of NAT traversal, and it is why "can you
//! ping it" is the wrong question to ask before trying.
//!
//! ## Timing is the protocol
//!
//! The two ends must be probing during overlapping windows. A router's mapping expires in tens of
//! seconds if nothing uses it, so one side starting a minute before the other means every probe
//! arrives at a closed hole. Here that is handled by giving each side a generous window and having
//! them probe continuously throughout it.

use nearlink_engine::{Identity, Link, Message, SessionId};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const PROBE_INTERVAL: Duration = Duration::from_millis(200);

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A demo writes no product state: outcomes recorded here would later be read back as evidence
    // about a network that was never involved. The same override an operator may use.
    std::env::set_var("NEARLINK_DATA_DIR", std::env::temp_dir().join("nearlink-demo-state"));

    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 3 {
        eprintln!("usage: duo_punch <local_port> <peer_addr> <initiator|responder>");
        std::process::exit(2);
    }
    let local_port: u16 = args[0].parse()?;
    let peer: SocketAddr = args[1].parse().map_err(|e| format!("bad peer addr: {e}"))?;
    let is_initiator = match args[2].as_str() {
        "initiator" => true,
        "responder" => false,
        other => return Err(format!("role must be initiator or responder, got {other}").into()),
    };

    let identity = Identity::generate();
    println!("identity public key: {}", hex(&identity.public_key()));
    println!("role: {}", if is_initiator { "initiator" } else { "responder" });

    let socket = UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), local_port))?;
    println!("bound [::]:{local_port}");

    // Phase 1: open both holes. Continuous probes in both directions during one shared window.
    let session = SessionId::random();
    println!("punching toward {peer} (both sides must be running now)");
    let opened = punch_both_ways(&socket, peer, session, Duration::from_secs(60));
    if !opened {
        eprintln!("no packet arrived from {peer} within the window");
        eprintln!("if the peer was running, its probes are being dropped before reaching us");
        std::process::exit(1);
    }
    println!("a packet arrived from {peer} — the path is open");

    // Phase 2: handshake over the hole we just opened. The initiator drives it; the responder
    // learns the session from the Hello rather than inventing one, which is what lets the two
    // sides agree without a shared clock or a signalling service.
    let link = if is_initiator {
        Link::handshake(socket, peer, &identity, Duration::from_secs(20), session)?
    } else {
        Link::accept(socket, &identity, Duration::from_secs(20))?
    };

    println!("link is DIRECT to {}", link.peer_addr());
    println!("peer identity: {}", hex(&link.peer_identity()));
    match link.measure_rtt(Duration::from_secs(3)) {
        Ok(rtt) => println!("round trip: {rtt:?}"),
        Err(e) => println!("round-trip measurement failed: {e}"),
    }

    let msg = if is_initiator { b"ping-from-initiator" } else { b"pong-from-responder" };
    link.send(msg)?;
    match link.recv(Duration::from_secs(10))? {
        Some(payload) => println!("received: {}", String::from_utf8_lossy(&payload)),
        None => println!("received nothing"),
    }
    let m = link.metrics();
    println!("metrics: rtt={:?} ipv6={} sent={} received={}", m.rtt_ms, m.is_ipv6, m.sent, m.received);
    Ok(())
}

/// Probes outward while listening, until a packet arrives from `peer` or the window closes.
///
/// Accepts *any* packet from the peer's address, not only a session match: at this stage the two
/// sides have independent session ids, and what a punch proves is "packets get through", not "our
/// session ids agree". Requiring a match here would make the two ends unable to open a hole at all,
/// which is a subtle way to build something that only works when it is not needed.
fn punch_both_ways(
    socket: &UdpSocket,
    peer: SocketAddr,
    session: SessionId,
    window: Duration,
) -> bool {
    let _ = socket.set_read_timeout(Some(PROBE_INTERVAL));
    let probe = Message::Punch { session }.encode();
    let deadline = Instant::now() + window;
    let mut sent = 0u32;
    let mut buf = [0u8; 2048];

    while Instant::now() < deadline {
        if socket.send_to(&probe, peer).is_ok() {
            sent += 1;
        }
        match socket.recv_from(&mut buf) {
            Ok((_n, from)) => {
                if from.ip() == peer.ip() {
                    println!("  after {sent} probes out, a packet came back from {from}");
                    return true;
                }
            }
            Err(_) => {}
        }
    }
    println!("  sent {sent} probes, none came back");
    false
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
