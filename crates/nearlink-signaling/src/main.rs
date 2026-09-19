//! Runs a NearLink signalling server.
//!
//! ```text
//! nearlink-signal                 # listen on 0.0.0.0:21116
//! nearlink-signal 127.0.0.1:9000  # or somewhere specific
//! ```
//!
//! It is a stateless-in-spirit service: peers, keys and addresses live in memory and expire, and
//! nothing is written to disk. Running it is meant to be as uneventful as running a DNS resolver
//! — see the crate docs for why it cannot do anything more interesting than introduce peers.

use std::net::SocketAddr;

/// Default port. 21116 is the same one RustDesk's rendezvous uses, chosen so that an operator
/// migrating from that stack does not have to relearn which port to open.
const DEFAULT_ADDR: &str = "0.0.0.0:21116";

fn main() {
    let arg = std::env::args().nth(1);
    let addr: SocketAddr = match arg.as_deref() {
        Some("--help") | Some("-h") => {
            println!(
                "nearlink-signal [ADDR]\n\n\
                 Runs a NearLink signalling server (introduces peers; never sees their traffic).\n\n\
                 ADDR defaults to {DEFAULT_ADDR}"
            );
            return;
        }
        Some(other) => match other.parse() {
            Ok(addr) => addr,
            Err(e) => {
                eprintln!("nearlink-signal: bad address {other:?}: {e}");
                std::process::exit(2);
            }
        },
        None => DEFAULT_ADDR.parse().expect("default address is valid"),
    };

    if let Err(e) = nearlink_signaling::serve(addr) {
        eprintln!("nearlink-signal: could not serve on {addr}: {e}");
        std::process::exit(1);
    }
}
