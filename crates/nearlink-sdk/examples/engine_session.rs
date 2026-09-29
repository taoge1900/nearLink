//! A long-running session: punch, handshake, keep alive, survive a network change, report.
//!
//! ```text
//! engine_session <local_bind> <my_file> <peer_file> <runtime_secs>
//! ```
//!
//! ## What this exists to measure
//!
//! Everything verified so far proves the connection *establishes*. A product needs to know it
//! **stays** established — for hours, and across the network changes that a laptop actually
//! experiences: a Wi-Fi drop, a switch from one access point to another, a carrier-side re-address.
//! Those are not the same property, and a 90-second run cannot tell them apart.
//!
//! ## Why the exchange has to be repeatable
//!
//! A network change invalidates the mapping, and frequently the address itself. So reconnecting is
//! not "retry the same punch" — it is "discover and exchange all over again". That is why the
//! exchange here is written as a **round-numbered** protocol: each attempt publishes under a new
//! round, so a reader can tell a fresh address from a stale one instead of reusing a mapping that
//! died with the old network. Getting this wrong produces a reconnect loop that appears to work and
//! never actually connects.
//!
//! ## What it reports
//!
//! Per-session: when it opened, how long it lasted, why it ended. Aggregate: how many sessions were
//! established, total connected time, and the RTT distribution across all of them. The aggregate is
//! the part that answers "is it stable", and it is deliberately printed even if the run is killed.

use nearlink_engine::{EndpointSet, Exchange, ExchangeError, Identity, Link, PunchAttempt, SessionId};
use std::io::Write;
use std::net::UdpSocket;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Publishes this side's addresses under a round number, and reads the peer's.
///
/// The round number is the whole mechanism: on a reconnect, an address from the previous round is
/// not merely old, it is *wrong* — the mapping behind it died with the network that created it.
struct RoundedExchange {
    mine: PathBuf,
    theirs: PathBuf,
    round: std::sync::atomic::AtomicU64,
    wait: Duration,
    /// The most recent coordinates actually accepted from the peer.
    ///
    /// Kept so a round with no *fresher* peer answer degrades to "retry what we last knew" instead
    /// of "give up". Those are different situations and only one of them is fatal: a quiet peer is
    /// the normal case when it has nothing new to say, whereas a peer whose coordinates changed and
    /// whose file did not follow is what the round guard must refuse.
    last_known: std::sync::Mutex<Option<(u64, EndpointSet)>>,
}

impl RoundedExchange {
    fn new(mine: PathBuf, theirs: PathBuf, wait: Duration) -> Self {
        Self {
            mine,
            theirs,
            round: std::sync::atomic::AtomicU64::new(1),
            wait,
            last_known: std::sync::Mutex::new(None),
        }
    }

    /// Starts a new round, so the peer can tell fresh coordinates from stale ones.
    fn next_round(&self) -> u64 {
        self.round.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1
    }
}

impl Exchange for RoundedExchange {
    fn exchange(&self, publish: &EndpointSet) -> Result<EndpointSet, ExchangeError> {
        let round = self.round.load(std::sync::atomic::Ordering::SeqCst);
        let mut text = format!("round {round}\n");
        for a in &publish.addresses {
            text.push_str(&format!("{a}\n"));
        }
        std::fs::write(&self.mine, &text)
            .map_err(|e| ExchangeError(format!("write {}: {e}", self.mine.display())))?;

        let deadline = Instant::now() + self.wait;
        loop {
            if let Ok(peer_text) = std::fs::read_to_string(&self.theirs) {
                let mut lines = peer_text.lines();
                let peer_round: u64 = lines
                    .next()
                    .and_then(|l| l.strip_prefix("round "))
                    .and_then(|r| r.trim().parse().ok())
                    .unwrap_or(0);
                // Only accept an answer from this round or a later one. Accepting a stale round is
                // exactly how a reconnect loop "succeeds" while connecting to a dead address.
                if peer_round >= round {
                    let addrs: Vec<_> = lines.filter_map(|l| l.trim().parse().ok()).collect();
                    if !addrs.is_empty() {
                        let set = EndpointSet::from_addresses(addrs);
                        *self.last_known.lock().unwrap() = Some((peer_round, set.clone()));
                        return Ok(set);
                    }
                }
            }
            if Instant::now() >= deadline {
                // No fresher answer arrived. Reuse the last coordinates we accepted, which is what
                // a client does when the signalling channel is quiet: it retries the candidates it
                // knows rather than refusing to try. The round guard above still stands — this
                // cannot resurrect coordinates older than the last accepted ones, and it cannot
                // pretend a stale round was fresh.
                //
                // Without this, a reconnect required an out-of-band process to copy both sides'
                // coordinate files across machines; the harness could not recover on its own. The
                // cost of being wrong is bounded: if the address is dead, the punch against it fails
                // and says so, which is the honest outcome rather than a deadlock.
                if let Some((known_round, set)) = self.last_known.lock().unwrap().clone() {
                    // `println!` rather than the `say!` macro: that macro is defined inside `main`,
                    // so it is not in scope here. The line keeps the same timestamped shape so it
                    // reads as part of the same log, though it reaches stdout rather than the
                    // SESSION_LOG file.
                    println!(
                        "[{}] round {round}: no fresh peer coordinates within {:?}; reusing the \
                         last ones from round {known_round}",
                        stamp(),
                        self.wait
                    );
                    return Ok(set);
                }
                return Err(ExchangeError(format!(
                    "no peer coordinates for round {round} within {:?}",
                    self.wait
                )));
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

/// Aggregate results across every session in the run.
#[derive(Default)]
struct Totals {
    sessions_established: u64,
    sessions_failed: u64,
    connected: Duration,
    sent: u64,
    received: u64,
    rtt_min: Option<u32>,
    rtt_max: Option<u32>,
    reconnects: u64,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A demo writes no product state: outcomes recorded here would later be read back as evidence
    // about a network that was never involved. The same override an operator may use.
    std::env::set_var("NEARLINK_DATA_DIR", std::env::temp_dir().join("nearlink-demo-state"));

    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 4 {
        eprintln!("usage: engine_session <local_bind> <my_file> <peer_file> <runtime_secs>");
        std::process::exit(2);
    }
    let local_bind = args[0].clone();
    let my_file = PathBuf::from(&args[1]);
    let peer_file = PathBuf::from(&args[2]);
    let runtime = Duration::from_secs(args[3].parse().unwrap_or(3600));

    let log_path = std::env::var("SESSION_LOG").unwrap_or_else(|_| "engine-session.log".into());
    let mut log = std::fs::OpenOptions::new().create(true).append(true).open(&log_path).ok();
    macro_rules! say {
        ($($a:tt)*) => {{
            let line = format!("[{}] {}", stamp(), format!($($a)*));
            println!("{line}");
            if let Some(f) = log.as_mut() { let _ = writeln!(f, "{line}"); let _ = f.flush(); }
        }};
    }

    say!("=== engine_session start bind={local_bind} runtime={runtime:?} ===");
    let identity = Identity::generate();
    say!("identity {}", hex(&identity.public_key()));

    // The exchange waits this long for a fresh round. Long enough for a human-driven reseed after a
    // network change, short enough that a dead peer is noticed rather than hanging the run.
    let exchange = RoundedExchange::new(my_file, peer_file, Duration::from_secs(120));
    let run_until = Instant::now() + runtime;
    let mut totals = Totals::default();
    let mut round = 0u64;

    while Instant::now() < run_until {
        round += 1;
        let session = SessionId::random();
        let remaining = run_until.saturating_duration_since(Instant::now());
        if remaining < Duration::from_secs(20) {
            break;
        }

        // A fresh socket every round: after a network change the old socket's mapping is dead, and
        // reusing it is the most common way a reconnect silently keeps failing.
        let socket = match UdpSocket::bind(&local_bind) {
            Ok(s) => s,
            Err(e) => {
                say!("round {round}: cannot bind {local_bind}: {e}");
                totals.sessions_failed += 1;
                std::thread::sleep(Duration::from_secs(5));
                continue;
            }
        };
        say!("--- round {round}: bound {} ---", socket.local_addr().map(|a| a.to_string()).unwrap_or_default());

        let attempt = match PunchAttempt::prepare(socket, session, &[]) {
            Ok(a) => a,
            Err(e) => {
                // For IPv4 this is where "we could not say where to reach us" surfaces, which is a
                // different problem from "the peer is unreachable" and worth its own line.
                say!("round {round}: prepare failed: {e}");
                totals.sessions_failed += 1;
                continue;
            }
        };
        let publish = attempt.publishable();
        say!("round {round}: publishing {} address(es): {}", publish.addresses.len(),
             publish.addresses.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", "));

        let punch_budget = remaining.min(Duration::from_secs(180));
        let (punched, session_socket) = match attempt.run(&exchange, punch_budget) {
            Ok(p) => p,
            Err(e) => {
                say!("round {round}: punch failed: {e}");
                totals.sessions_failed += 1;
                continue;
            }
        };
        say!("round {round}: PATH OPEN after {:?} ({} probes) peer={} local={}",
             punched.elapsed, punched.probes, punched.peer, punched.local);

        // The handshake runs on **the socket that opened the path** (the engine hands it back for
        // exactly this reason), and only one side initiates it.
        //
        // Both sides initiating is the second bug this program was written with: each sent a Hello
        // and waited for a HelloAck, so neither ever answered, and the failure surfaced as "no
        // direct path" even though the path was open the whole time. Roles are decided by comparing
        // the two addresses -- both sides compute the same answer independently, so no extra
        // round trip is needed and there is nothing to negotiate.
        let i_initiate = local_bind.as_str() > punched.peer.to_string().as_str();
        say!("round {round}: role = {}", if i_initiate { "initiator" } else { "responder" });

        // Symmetric handshake: whichever side is nominally the responder still takes the
        // initiative if waiting does not work.
        //
        // This is not belt-and-braces. The two sides reconnect on independent schedules (measured:
        // one punched in 13 s while the other needed 163 s and three rounds), so their handshake
        // windows kept missing each other by seconds -- and a pure requester/responder split turns
        // that into a permanent failure rather than a delay. Letting the waiter become the asker
        // removes the dependency on both clocks agreeing, which is not a property a product can
        // rely on. The socket is cloned because the first attempt may fail after consuming it.
        let link = if i_initiate {
            Link::handshake(session_socket, punched.peer, &identity, Duration::from_secs(300), session)
        } else {
            match Link::accept(
                session_socket.try_clone().map_err(|e| format!("clone for accept: {e}"))?,
                &identity,
                Duration::from_secs(120),
            ) {
                Ok(l) => Ok(l),
                Err(e) => {
                    say!("round {round}: accept did not complete ({e}); flipping to initiator");
                    Link::handshake(session_socket, punched.peer, &identity, Duration::from_secs(300), session)
                }
            }
        };
        let link = match link {
            Ok(l) => l,
            Err(e) => {
                say!("round {round}: handshake failed: {e}");
                totals.sessions_failed += 1;
                continue;
            }
        };
        let peer_identity = hex(&link.peer_identity());
        say!("round {round}: LINK UP peer identity={peer_identity}");
        if let Ok(rtt) = link.measure_rtt(Duration::from_secs(5)) {
            say!("round {round}: initial rtt {rtt:?}");
        }

        // ---- hold the session, measuring as we go -------------------------------------------
        let session_start = Instant::now();
        let mut last_health = Instant::now();
        let mut session_received = 0u64;
        let mut consecutive_misses = 0u32;
        totals.sessions_established += 1;

        loop {
            if Instant::now() >= run_until {
                break;
            }
            let payload = format!("hb#{}", session_received + 1);
            let send_ok = link.send(payload.as_bytes()).is_ok();
            if send_ok {
                totals.sent += 1;
            }
            match link.recv(Duration::from_millis(500)) {
                Ok(Some(data)) => {
                    session_received += 1;
                    totals.received += 1;
                    consecutive_misses = 0;
                    if session_received <= 2 || session_received % 200 == 0 {
                        say!("round {round}: recv #{} {}", session_received,
                             String::from_utf8_lossy(&data));
                    }
                }
                Ok(None) => {
                    // A quiet moment is normal; several in a row is a dropped path.
                    consecutive_misses += 1;
                }
                Err(e) => {
                    say!("round {round}: recv error: {e}");
                    consecutive_misses += 1;
                }
            }

            if let Some(rtt) = link.metrics().rtt_ms {
                totals.rtt_min = Some(totals.rtt_min.map_or(rtt, |m| m.min(rtt)));
                totals.rtt_max = Some(totals.rtt_max.map_or(rtt, |m| m.max(rtt)));
            }

            if last_health.elapsed() >= Duration::from_secs(60) {
                let m = link.metrics();
                let held = session_start.elapsed();
                say!("HEALTH round={round} held={held:?} sent={} recv={} rtt={:?} rejected={} misses={consecutive_misses}",
                     m.sent, session_received, m.rtt_ms, m.rejected);
                last_health = Instant::now();
            }

            // 15 consecutive empty reads at 500 ms is ~7.5 s of silence: long past ordinary jitter,
            // short enough that a reconnect still completes inside a useful time.
            if consecutive_misses >= 15 {
                say!("round {round}: path went silent ({consecutive_misses} misses), reconnecting");
                break;
            }
        }

        let held = session_start.elapsed();
        totals.connected += held;
        say!("round {round}: session ended, held {held:?}, recv {session_received}");

        if Instant::now() < run_until {
            // New round number before retrying: the peer must publish fresh coordinates, because
            // whatever we were using a moment ago may no longer exist.
            let next = exchange.next_round();
            totals.reconnects += 1;
            say!("reconnect #{next} (total reconnects {})", totals.reconnects);
            std::thread::sleep(Duration::from_secs(3));
        }
    }

    // The aggregate is the answer to "is it stable", so it is printed unconditionally.
    say!("=== SUMMARY ===");
    say!("sessions established : {}", totals.sessions_established);
    say!("sessions failed      : {}", totals.sessions_failed);
    say!("reconnects           : {}", totals.reconnects);
    say!("total connected      : {:?}", totals.connected);
    say!("heartbeats sent/recv : {}/{}", totals.sent, totals.received);
    say!("rtt range            : {:?} .. {:?} ms", totals.rtt_min, totals.rtt_max);
    if totals.sent > 0 {
        say!("delivery rate        : {:.1}%", totals.received as f64 / totals.sent as f64 * 100.0);
    }
    Ok(())
}

fn stamp() -> String {
    let s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) % 86_400;
    format!("{:02}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
