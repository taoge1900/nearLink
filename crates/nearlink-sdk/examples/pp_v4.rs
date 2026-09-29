//! Persistent punch: keep trying until the path opens, then hold it and prove it stays up.
//!
//! ## Why this exists next to `duo_punch`
//!
//! `duo_punch` gives the attempt a 60-second window and reports failure when it expires. On the
//! two machines this was written for, that verdict was wrong — or rather, it was the verdict for
//! *60 seconds*, not for the network. The evidence: Tailscale connects the same two machines
//! directly over IPv6, and `tailscale netcheck` shows it has **no port-mapping capability at all**
//! (`PortMapping:` empty) with the same blocked inbound. What it has that a 60-second test does not
//! is **time**: it is resident, handshaking continuously, and it is not asking "did it work yet".
//!
//! A one-shot punch has to be lucky inside a single window. A resident one only has to be lucky
//! once. Where both sides' inbound is blocked upstream, the path exists only while both routers'
//! state tables happen to hold the pair — so the right strategy is to keep probing until that
//! moment arrives, not to draw conclusions about the network from a short sample.
//!
//! ## What it reports
//!
//! Every milestone is timestamped and appended to a log file, so a run answers *when* the path
//! opened, how long it took, and whether it stayed open. A test that only prints "connected" says
//! nothing about stability, and stability is the actual objective.
//!
//! ```text
//! persistent_punch <local_port> <peer_addr> <initiator|responder> [runtime_secs] [interval_ms]
//! ```

use nearlink_engine::{Identity, Link, Message, SessionId};
use std::fs::OpenOptions;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

macro_rules! say {
    ($log:expr, $($a:tt)*) => {{
        let line = format!("[{}] {}", hhmmss(), format!($($a)*));
        println!("{line}");
        if let Some(f) = $log.as_mut() {
            let _ = writeln!(f, "{line}");
            let _ = f.flush();
        }
    }};
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A demo writes no product state: outcomes recorded here would later be read back as evidence
    // about a network that was never involved. The same override an operator may use.
    std::env::set_var("NEARLINK_DATA_DIR", std::env::temp_dir().join("nearlink-demo-state"));

    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 3 {
        eprintln!(
            "usage: persistent_punch <local_port> <peer_addr> <initiator|responder> \
             [runtime_secs] [interval_ms]"
        );
        std::process::exit(2);
    }
    let local_port: u16 = args[0].parse()?;
    let peer: SocketAddr = args[1].parse().map_err(|e| format!("bad peer addr: {e}"))?;
    let is_initiator = match args[2].as_str() {
        "initiator" => true,
        "responder" => false,
        o => return Err(format!("role must be initiator or responder, got {o}").into()),
    };
    let runtime = Duration::from_secs(args.get(3).and_then(|s| s.parse().ok()).unwrap_or(1800));
    let interval = Duration::from_millis(args.get(4).and_then(|s| s.parse().ok()).unwrap_or(250));

    let role = if is_initiator { "init" } else { "resp" };
    let log_path = format!("C:/Users/admin/neardesk-test/persist-v4-{role}.log");
    let mut log = OpenOptions::new().create(true).append(true).open(&log_path).ok();

    let identity = Identity::generate();
    say!(
        log,
        "=== start role={role} local=:{local_port} peer={peer} runtime={runtime:?} interval={interval:?} ==="
    );
    say!(log, "my identity: {}", hex(&identity.public_key()));

    // Bind in the peer's address family.
    //
    // Hardcoding IPv6 here was a real mistake: it meant the whole IPv6 investigation never tested
    // the IPv4 path at all, and both of these machines turned out to have public IPv4 with ordinary
    // cone NAT (`MappingVariesByDestIP: false` on both). A punching attempt that cannot even be
    // aimed at the other family is not a test of the network.
    let bind_addr: SocketAddr = if peer.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), local_port)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), local_port)
    };
    let socket = UdpSocket::bind(bind_addr)?;
    socket.set_read_timeout(Some(interval))?;
    say!(log, "bound {bind_addr}");

    // ---- Phase 1: keep probing until something comes back --------------------------------
    let session = SessionId::random();
    let probe = Message::Punch { session }.encode();
    let start = Instant::now();
    let deadline = start + runtime;
    let mut sent: u64 = 0;
    let mut buf = [0u8; 2048];
    let mut opened: Option<Instant> = None;
    let mut next_report = Instant::now() + Duration::from_secs(30);

    while Instant::now() < deadline {
        if socket.send_to(&probe, peer).is_ok() {
            sent += 1;
        }
        if let Ok((n, from)) = socket.recv_from(&mut buf) {
            if from.ip() == peer.ip() {
                opened = Some(Instant::now());
                say!(
                    log,
                    "PATH OPEN after {:?} ({} probes): {} bytes from {}",
                    start.elapsed(),
                    sent,
                    n,
                    from
                );
                break;
            }
        }
        if Instant::now() >= next_report {
            say!(
                log,
                "still probing: {} probes, {:?} elapsed, nothing from {} yet",
                sent,
                start.elapsed(),
                peer.ip()
            );
            next_report = Instant::now() + Duration::from_secs(30);
        }
    }

    let Some(opened_at) = opened else {
        say!(
            log,
            "=== gave up: no packet from {} in {:?} after {} probes ===",
            peer.ip(),
            runtime,
            sent
        );
        say!(
            log,
            "NOTE: that is a statement about {:?} of trying, not about the network",
            runtime
        );
        std::process::exit(1);
    };

    // ---- Phase 2: handshake over the hole -------------------------------------------------
    let link = if is_initiator {
        match Link::handshake(socket, peer, &identity, Duration::from_secs(60), session) {
            Ok(l) => l,
            Err(e) => {
                say!(log, "handshake FAILED after the path opened: {e}");
                std::process::exit(1);
            }
        }
    } else {
        match Link::accept(socket, &identity, Duration::from_secs(60)) {
            Ok(l) => l,
            Err(e) => {
                say!(log, "accept FAILED after the path opened: {e}");
                std::process::exit(1);
            }
        }
    };
    say!(
        log,
        "LINK UP: peer={} identity={}",
        link.peer_addr(),
        hex(&link.peer_identity())
    );
    match link.measure_rtt(Duration::from_secs(10)) {
        Ok(rtt) => say!(log, "round trip: {rtt:?}"),
        Err(e) => say!(log, "rtt measurement failed: {e}"),
    }

    // ---- Phase 3: hold it and prove it stays up -------------------------------------------
    let hold = runtime.min(Duration::from_secs(600));
    let hold_until = opened_at + hold;
    let mut seq: u64 = 0;
    let mut received: u64 = 0;
    let mut failures: u32 = 0;
    let mut next_health = Instant::now() + Duration::from_secs(30);
    while Instant::now() < hold_until {
        seq += 1;
        let payload = format!("{}#{seq}", if is_initiator { "ping" } else { "pong" });
        if let Err(e) = link.send(payload.as_bytes()) {
            failures += 1;
            if failures <= 3 || failures % 10 == 0 {
                say!(log, "send failed x{failures}: {e}");
            }
        }
        match link.recv(Duration::from_millis(400)) {
            Ok(Some(data)) => {
                received += 1;
                failures = 0;
                if received <= 3 || received % 50 == 0 {
                    say!(log, "recv #{received}: {}", String::from_utf8_lossy(&data));
                }
            }
            Ok(None) => {}
            Err(e) => say!(log, "recv error: {e}"),
        }
        if Instant::now() >= next_health {
            let m = link.metrics();
            say!(
                log,
                "HEALTH held={:?} sent={} recv={} rtt={:?} rejected={} failures={}",
                opened_at.elapsed(),
                m.sent,
                received,
                m.rtt_ms,
                m.rejected,
                failures
            );
            next_health = Instant::now() + Duration::from_secs(30);
        }
        std::thread::sleep(Duration::from_millis(150));
    }

    let m = link.metrics();
    say!(
        log,
        "=== done: held {:?}, recv={} sent={} rejected={} ===",
        opened_at.elapsed(),
        received,
        m.sent,
        m.rejected
    );
    if received == 0 {
        say!(log, "RESULT: path opened but no data came back -- half-open, not usable");
        std::process::exit(1);
    }
    say!(
        log,
        "RESULT: STABLE -- path opened and carried traffic for {:?}",
        opened_at.elapsed()
    );
    Ok(())
}

/// HH:MM:SS in UTC, without pulling in a date library.
fn hhmmss() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
        % 86_400;
    format!("{:02}:{:02}:{:02}", secs / 3600, (secs % 3600) / 60, secs % 60)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
