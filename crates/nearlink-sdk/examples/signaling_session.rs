//! A long-running session between two machines that find each other only by id.
//!
//! This is the product's own shape: neither end is told where the other is. The controlled machine
//! publishes itself under an id and waits; the caller looks the id up and punches. Recovery from a
//! lost link is the SDK's job, not this program's — if the two ends reconnect, they do it because
//! `ReconnectPolicy` asked for it, with no help from here.
//!
//! That distinction is the point of running this at all. The file-based sessions elsewhere in this
//! repository pass coordinates between machines by hand, which is a stand-in for a signalling
//! service; a session that recovers without one is the claim worth testing.
//!
//! Usage:
//!
//!     signaling_session <caller|peer> <signal-host:port> <my-id> <peer-id> <local-port> <secs>
//!
//! Environment:
//!
//!     SESSION_LOG   where to append the log (default: stdout only)

use nearlink_sdk::{ConnectOptions, Connection, Error, Identity, LinkState, ReconnectPolicy};
use std::io::Write;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const HEARTBEAT: Duration = Duration::from_millis(500);

fn stamp() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let secs = now % 86_400;
    format!("{:02}:{:02}:{:02}", secs / 3600, (secs % 3600) / 60, secs % 60)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A demo writes no product state: outcomes recorded here would later be read back as evidence
    // about a network that was never involved. The same override an operator may use.
    std::env::set_var("NEARLINK_DATA_DIR", std::env::temp_dir().join("nearlink-demo-state"));

    let args: Vec<String> = std::env::args().skip(1).collect();
    // `serve` runs the rendezvous itself, in-process. It is here rather than only in the
    // `nearlink-signal` binary because the machine that can be reached from outside is sometimes
    // only permitted to receive on the program that has already been allowed through its firewall --
    // and a test that cannot start its own rendezvous ends up measuring the firewall instead.
    // `sniff` prints every datagram that arrives on a port, with its source and first bytes. It
    // exists because "the punch timed out" has two very different causes -- nothing arriving, or
    // arriving and not being answered -- and they are indistinguishable from the outside. Running
    // it as this binary matters: a diagnostic listener under a program name no firewall rule covers
    // would be blocked, and the block would read as "nothing arrives", which is one of the two
    // answers it is supposed to distinguish.
    if args.first().map(String::as_str) == Some("sniff") {
        let port: u16 = args[1].parse()?;
        let sock = std::net::UdpSocket::bind(SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            port,
        ))?;
        println!("[{}] sniffing udp {port}", stamp());
        let mut buf = [0u8; 2048];
        loop {
            match sock.recv_from(&mut buf) {
                Ok((n, from)) => {
                    let head: String =
                        buf[..n.min(24)].iter().map(|b| format!("{b:02x}")).collect();
                    println!("[{}] {n} bytes from {from}: {head}", stamp());
                }
                Err(e) => println!("[{}] recv error: {e}", stamp()),
            }
        }
    }

    // Checked before `role` is bound, because the arity check below would otherwise reject it: the
    // rendezvous needs one argument, not six.
    if args.first().map(String::as_str) == Some("serve") {
        let addr: SocketAddr = args[1].parse()?;
        println!("[{}] signalling rendezvous on {addr}", stamp());
        return nearlink_signaling::serve(addr).map_err(Into::into);
    }

    if args.len() < 6 {
        eprintln!("usage: signaling_session <caller|peer> <signal-host:port> <my-id> <peer-id> <local-port> <secs>");
        std::process::exit(2);
    }
    let role = args[0].clone();
    let signal: SocketAddr = args[1].parse()?;
    let my_id = args[2].clone();
    let peer_id = args[3].clone();
    let local_port: u16 = args[4].parse().unwrap_or(0);
    let runtime = Duration::from_secs(args[5].parse().unwrap_or(600));

    // `--trace` turns on the SDK's per-round listening trace. Set here rather than by the launcher
    // because environment plumbing through a remote shell is exactly the kind of thing that fails
    // silently: `set VAR=1 && program` did not take effect through the collaboration hub, and the
    // variable's absence looks identical to the trace finding nothing.
    if std::env::args().any(|a| a == "--trace") {
        std::env::set_var("NEARLINK_LISTEN_TRACE", "1");
    }

    let log_path = std::env::var("SESSION_LOG").unwrap_or_else(|_| "signaling-session.log".into());
    let mut log = std::fs::OpenOptions::new().create(true).append(true).open(&log_path).ok();
    macro_rules! say {
        ($($a:tt)*) => {{
            let line = format!("[{}] {}", stamp(), format!($($a)*));
            println!("{line}");
            if let Some(f) = log.as_mut() { let _ = writeln!(f, "{line}"); let _ = f.flush(); }
        }};
    }

    say!("=== signaling_session start role={role} signal={signal} me={my_id} peer={peer_id} port={local_port} runtime={runtime:?} ===");

    // One identity across runs, persisted next to the session log.
    //
    // A machine keeps its key when it reboots; a test that generated a fresh one on every start would
    // be modelling a different machine each time, and the peer is right to refuse it -- the identity
    // a reconnect presents is pinned to the one first authenticated, precisely so that a compromised
    // signalling service cannot rotate in a substitute. Observed as a reconnect that opened a path
    // and then failed the handshake, over and over, against a peer that had simply restarted.
    let identity_path = std::env::var("SESSION_IDENTITY").unwrap_or_else(|_| "identity.pkcs8".into());
    let identity = match std::fs::read(&identity_path) {
        Ok(bytes) => match Identity::from_pkcs8(&bytes) {
            Ok(id) => id,
            // A corrupt file is replaced rather than fatal: this is a test program, and refusing to
            // start because a scratch file went bad would help nobody.
            Err(_) => Identity::generate(),
        },
        Err(_) => {
            let id = Identity::generate();
            let _ = std::fs::write(&identity_path, id.to_pkcs8());
            id
        }
    };
    let _ = std::fs::write(&identity_path, identity.to_pkcs8());
    say!("identity {}", hex(&identity.public_key()));

    let options = ConnectOptions {
        // Linux/macOS lookalike budget: a public path with two NATs can take seconds, and giving up
        // early here would report a network problem that is really an impatience problem.
        direct_timeout: Duration::from_secs(20),
        local_port,
        // The subject of this program. `forever` because the controlled machine is expected to sit
        // still for days and a session that stops recovering after N drops is not usable.
        reconnect: ReconnectPolicy::forever(),
        // Optional seventh argument: pin the source address. Required on this host, which holds
        // three global IPv6 addresses and lets the OS choose among them otherwise -- see
        // `ConnectOptions::local_addr`.
        local_addr: std::env::args().nth(7).and_then(|a| a.parse().ok()),
        // No caller-pinned cadence: this example exercises the strategy layer's own resolution.
        punch_interval_ms: None,
    };

    let conn = match role.as_str() {
        // `my_id`, not `peer_id`: the listener publishes *itself* so callers can find it. Passing
        // the peer's id here registers this machine under the caller's name, and the caller's lookup
        // for its own peer id then finds nothing -- reported as PeerOffline, which points at the
        // network rather than at the argument.
        "peer" => Connection::listen_by_id(&my_id, signal, &identity, local_port, options)?,
        "caller" => {
            // Retried while the peer is simply not registered yet. `PeerOffline` there means "not
            // yet" rather than "never": the other machine may still be booting, and a caller that
            // gave up the moment the far end was mid-startup would be unusable -- as would a test
            // that depended on which side was launched first.
            let give_up = Instant::now() + Duration::from_secs(180);
            loop {
                match Connection::connect_by_id(
                    &my_id,
                    &peer_id,
                    signal,
                    &identity,
                    local_port,
                    options.clone(),
                ) {
                    Ok(c) => break c,
                    Err(Error::PeerOffline) if Instant::now() < give_up => {
                        say!("peer not registered yet; retrying");
                        std::thread::sleep(Duration::from_secs(3));
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
        other => {
            eprintln!("role must be caller or peer, got {other}");
            std::process::exit(2);
        }
    };

    let directs = Arc::new(AtomicU64::new(0));
    let transitions: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    {
        let directs = directs.clone();
        let transitions = transitions.clone();
        conn.on_state_change(move |s| {
            if s == LinkState::Direct {
                directs.fetch_add(1, Ordering::SeqCst);
            }
            let text = format!("{s:?}");
            transitions.lock().unwrap().push(text.clone());
            // Printed from the observer rather than polled, so a transient state cannot be missed
            // between samples -- a reconnect that flashed past would otherwise be invisible.
            println!("[{}] state -> {text}", stamp());
        });
    }

    let start = Instant::now();
    let deadline = start + runtime;
    let mut sent: u64 = 0;
    let mut received: u64 = 0;
    let mut misses: u64 = 0;
    let mut consecutive_misses: u32 = 0;
    let mut next_beat = Instant::now() + HEARTBEAT;
    let mut next_health = Instant::now() + Duration::from_secs(60);
    let mut rtt_min: Option<u128> = None;
    let mut rtt_max: Option<u128> = None;
    let mut seen_direct = false;

    while Instant::now() < deadline {
        // Reading is not optional: keep-alives are answered inside `recv`, so an end that stops
        // reading stops answering, and its peer will -- correctly -- decide the link is dead.
        match conn.recv(Duration::from_millis(100)) {
            Ok(Some(_)) => {
                received += 1;
                consecutive_misses = 0;
            }
            Ok(None) => {}
            Err(_) => {
                // Not fatal and not even surprising: it means there is no link at this instant,
                // which is exactly what a reconnect is for.
            }
        }

        if conn.state() == LinkState::Direct {
            if !seen_direct {
                seen_direct = true;
                if let Ok(rtt) = conn.measure_rtt(Duration::from_secs(2)) {
                    let ms = rtt.as_millis();
                    rtt_min = Some(rtt_min.map_or(ms, |m: u128| m.min(ms)));
                    rtt_max = Some(rtt_max.map_or(ms, |m: u128| m.max(ms)));
                    say!("first link up, rtt {rtt:?}");
                }
            }

            if Instant::now() >= next_beat {
                next_beat = Instant::now() + HEARTBEAT;
                match conn.send(format!("hb#{sent}").as_bytes()) {
                    Ok(()) => sent += 1,
                    Err(_) => {
                        misses += 1;
                        consecutive_misses += 1;
                    }
                }
            }
        } else {
            seen_direct = false;
        }

        if Instant::now() >= next_health {
            next_health = Instant::now() + Duration::from_secs(60);
            say!(
                "HEALTH state={:?} sent={sent} recv={received} misses={misses} directs={}",
                conn.state(),
                directs.load(Ordering::SeqCst)
            );
        }
    }

    // Unconditional, and printed even when the run was a failure: "is it stable" is the question,
    // and a summary that only appears on success answers it by omission.
    say!("=== SUMMARY ===");
    say!("role                 : {role}");
    say!("direct episodes      : {}", directs.load(Ordering::SeqCst));
    say!("state transitions    : {:?}", transitions.lock().unwrap());
    say!("heartbeats sent/recv : {sent}/{received}");
    say!("send failures        : {misses}");
    say!("consecutive misses   : {consecutive_misses}");
    say!("rtt range            : {rtt_min:?} .. {rtt_max:?} ms");
    if sent > 0 {
        say!("delivery rate        : {:.1}%", received as f64 / sent as f64 * 100.0);
    }
    say!(
        "last error           : {:?}",
        conn.last_error().unwrap_or_else(|| "<none>".to_string())
    );
    conn.stop();
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Kept so the compiler does not warn about an unused import when the error type is only used in
/// matching above; it documents which SDK errors this program expects to see.
#[allow(dead_code)]
fn is_offline(e: &Error) -> bool {
    matches!(e, Error::PeerOffline)
}
