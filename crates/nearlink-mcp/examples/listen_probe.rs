//! A reachable peer for verifying `try-connect` end to end.
//!
//! Waits for one inbound link on a loopback port and exits as soon as it is direct, so an
//! acceptance script can assert that a dial succeeds, not only that a dead candidate fails.

use nearlink_sdk::{ConnectOptions, Connection, LinkState};

fn main() {
    let port: u16 = std::env::args()
        .nth(1)
        .and_then(|value| value.parse().ok())
        .unwrap_or(21521);
    let connection = match Connection::listen("try-connect-probe", port, ConnectOptions::default()) {
        Ok(connection) => connection,
        Err(error) => {
            eprintln!("could not listen on {port}: {error}");
            std::process::exit(2);
        }
    };
    println!("listening on {port}");
    loop {
        match connection.state() {
            LinkState::Direct | LinkState::Relay => {
                println!("connected");
                std::process::exit(0);
            }
            LinkState::Disconnected => {
                eprintln!("disconnected before a peer arrived");
                std::process::exit(1);
            }
            LinkState::Punching => std::thread::sleep(std::time::Duration::from_millis(50)),
        }
    }
}
