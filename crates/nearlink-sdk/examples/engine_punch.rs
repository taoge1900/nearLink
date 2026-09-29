//! Two-machine punch driven entirely by the engine.
//!
//! ```text
//! engine_punch <local_bind> <my_file> <peer_file> <budget_secs>
//!   local_bind  e.g. [::]:21420  or  0.0.0.0:21420
//! ```
//!
//! Unlike the earlier examples in this directory, this one contains **no punching logic**. STUN
//! discovery, the address exchange, the liveness gate and the mapping refresh all live in
//! `nearlink-engine`; this file only supplies the two environment-specific pieces the engine
//! deliberately leaves to its caller:
//!
//!  * **which local socket to bind** — a product picks this from its configuration, a LAN session
//!    from a command line;
//!  * **how to reach the peer** — here a pair of files, in the product a signalling service.
//!
//! The file exchange is not a shortcut around the design; it *is* the exchange step, which the
//! engine requires to happen while the socket is alive and therefore calls from inside the punch.

use nearlink_engine::{EndpointSet, Exchange, ExchangeError, PunchAttempt, SessionId};
use std::net::UdpSocket;
use std::path::PathBuf;
use std::time::Duration;

/// Hands this side's addresses to the peer through a file, and reads theirs.
///
/// The exchange must be **bidirectional and concurrent**: both sides publish before either reads,
/// otherwise each waits for the other forever. That is why the files are written first and only
/// then polled -- and it is the same shape a signalling service has to provide.
struct FileExchange {
    mine: PathBuf,
    theirs: PathBuf,
    wait: Duration,
}

impl Exchange for FileExchange {
    fn exchange(&self, publish: &EndpointSet) -> Result<EndpointSet, ExchangeError> {
        let text = publish
            .addresses
            .iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&self.mine, text)
            .map_err(|e| ExchangeError(format!("cannot write {}: {e}", self.mine.display())))?;
        println!("published {} address(es) to {}", publish.addresses.len(), self.mine.display());
        for a in &publish.addresses {
            println!("  {a}");
        }

        println!("waiting for the peer's addresses in {}", self.theirs.display());
        let deadline = std::time::Instant::now() + self.wait;
        loop {
            if let Ok(text) = std::fs::read_to_string(&self.theirs) {
                let addrs: Vec<_> = text
                    .lines()
                    .filter_map(|l| l.trim().parse().ok())
                    .collect();
                if !addrs.is_empty() {
                    println!("peer published {} address(es)", addrs.len());
                    for a in &addrs {
                        println!("  {a}");
                    }
                    return Ok(EndpointSet::from_addresses(addrs));
                }
            }
            if std::time::Instant::now() >= deadline {
                return Err(ExchangeError(format!(
                    "no peer addresses in {} within {:?}",
                    self.theirs.display(),
                    self.wait
                )));
            }
            std::thread::sleep(Duration::from_millis(300));
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A demo writes no product state: outcomes recorded here would later be read back as evidence
    // about a network that was never involved. The same override an operator may use.
    std::env::set_var("NEARLINK_DATA_DIR", std::env::temp_dir().join("nearlink-demo-state"));

    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 4 {
        eprintln!("usage: engine_punch <local_bind> <my_file> <peer_file> <budget_secs>");
        std::process::exit(2);
    }
    let local_bind = args[0].clone();
    let my_file = PathBuf::from(&args[1]);
    let peer_file = PathBuf::from(&args[2]);
    let budget = Duration::from_secs(args[3].parse().unwrap_or(120));

    let socket = UdpSocket::bind(&local_bind)
        .map_err(|e| format!("cannot bind {local_bind}: {e}"))?;
    let local = socket.local_addr()?;
    println!("bound {local}");

    let exchange = FileExchange {
        mine: my_file,
        theirs: peer_file,
        wait: budget,
    };

    let session = SessionId::random();
    // The engine does the rest: STUN discovery for IPv4 (so the published address is the NAT
    // mapping, never the local port), or the local address for IPv6.
    let attempt = PunchAttempt::prepare(socket, session, &[])?;
    println!("prepared; will publish:");
    for a in &attempt.publishable().addresses {
        println!("  {a}");
    }

    match attempt.run(&exchange, budget) {
        Ok((punched, _socket)) => {
            println!(
                "PATH OPEN after {:?} ({} probes)",
                punched.elapsed, punched.probes
            );
            println!("  peer  = {}", punched.peer);
            println!("  local = {}  <- which of our addresses is live", punched.local);
            match punched.mapping {
                Some(m) => println!(
                    "  mapping = {m}  (port-preserving: {})",
                    m.is_port_preserving()
                ),
                None => println!("  mapping = none (direct IPv6 path, no NAT)"),
            }
            Ok(())
        }
        Err(e) => {
            eprintln!("punch failed: {e}");
            std::process::exit(1);
        }
    }
}
