//! Prove the signalling path end to end: two peers find each other by ID and punch.
//!
//! ```text
//! nearlink-signal 127.0.0.1:21116 &
//! id_pair host --id pc9950 --signal 127.0.0.1:21116 --port 0
//! id_pair call --id tao --peer-id pc9950 --signal 127.0.0.1:21116
//! ```
//!
//! This is the first foundation of the user's three ("互相建立连接"): no address is exchanged by
//! hand, the signalling server only introduces, and the link itself is still punched and
//! authenticated end to end. The payload is deliberately trivial — a byte in, a byte out — because
//! what is being tested is discovery, not the fleet protocol.

use nearlink_sdk::{ConnectOptions, Connection, Identity, LinkState};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(role) = args.first() else { usage() };
    let result = match role.as_str() {
        "host" => host(&args),
        "call" => call(&args),
        other => Err(format!("unknown role {other:?}")),
    };
    if let Err(error) = result {
        eprintln!("id_pair: {error}");
        std::process::exit(1);
    }
}

fn usage() -> ! {
    eprintln!(
        "usage:\n  id_pair host --id NAME --signal ADDR [--port N] [--wait SECONDS]\n  \
         id_pair call --id NAME --peer-id NAME --signal ADDR [--timeout SECONDS]"
    );
    std::process::exit(2);
}

fn arg(args: &[String], name: &str) -> Option<String> {
    let index = args.iter().position(|a| a == name)?;
    args.get(index + 1).cloned()
}

fn wait_direct(connection: &Connection, seconds: u64) -> bool {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    while Instant::now() < deadline {
        match connection.state() {
            LinkState::Direct => return true,
            LinkState::Disconnected => {}
            _ => {}
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

fn host(args: &[String]) -> Result<(), String> {
    let id = arg(args, "--id").ok_or("--id is required")?;
    let signal: SocketAddr = arg(args, "--signal")
        .ok_or("--signal is required")?
        .parse()
        .map_err(|e| format!("bad --signal: {e}"))?;
    let port: u16 = arg(args, "--port").unwrap_or_else(|| "0".into()).parse().map_err(|e| format!("bad --port: {e}"))?;
    let wait: u64 = arg(args, "--wait").unwrap_or_else(|| "600".into()).parse().map_err(|e| format!("bad --wait: {e}"))?;
    let identity = Identity::generate();
    let connection = Connection::listen_by_id(id.clone(), signal, &identity, port, ConnectOptions::default())
        .map_err(|e| e.to_string())?;
    println!("host {id} registered with {signal}; waiting for a caller");
    if !wait_direct(&connection, wait) {
        return Err(format!("no peer reached {id} within {wait}s"));
    }
    println!("host {id}: direct path established");
    loop {
        match connection.recv(Duration::from_millis(500)) {
            Ok(Some(bytes)) => {
                println!("host received {:?}", String::from_utf8_lossy(&bytes));
                let reply = b"pong";
                connection.send(reply).map_err(|e| e.to_string())?;
            }
            Ok(None) => {}
            Err(error) => return Err(format!("link lost: {error}")),
        }
    }
}

fn call(args: &[String]) -> Result<(), String> {
    let id = arg(args, "--id").ok_or("--id is required")?;
    let peer_id = arg(args, "--peer-id").ok_or("--peer-id is required")?;
    let signal: SocketAddr = arg(args, "--signal")
        .ok_or("--signal is required")?
        .parse()
        .map_err(|e| format!("bad --signal: {e}"))?;
    let timeout: u64 = arg(args, "--timeout").unwrap_or_else(|| "10".into()).parse().map_err(|e| format!("bad --timeout: {e}"))?;
    let identity = Identity::generate();
    let connection = Connection::connect_by_id(id, peer_id.clone(), signal, &identity, 0, ConnectOptions::default())
        .map_err(|e| e.to_string())?;
    if !wait_direct(&connection, timeout) {
        return Err(format!("no direct path to {peer_id} within {timeout}s: {:?}", connection.last_error()));
    }
    println!("call: direct path to {peer_id}");
    connection.send(b"ping").map_err(|e| e.to_string())?;
    let deadline = Instant::now() + Duration::from_secs(timeout);
    while Instant::now() < deadline {
        match connection.recv(Duration::from_millis(200)) {
            Ok(Some(bytes)) => {
                println!("call received {:?}", String::from_utf8_lossy(&bytes));
                return Ok(());
            }
            Ok(None) => {}
            Err(error) => return Err(format!("link lost: {error}")),
        }
    }
    Err("no reply".into())
}
