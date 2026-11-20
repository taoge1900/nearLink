//! A real two-process acceptance harness for the fleet layer.
//!
//! Three roles, because the matrix needs all three answers:
//!
//! ```text
//! cargo run --release --example fleet_pair -- host   --port 41000 --policy '{"sys":{}}'
//! cargo run --release --example fleet_pair -- silent --port 41001
//! cargo run --release --example fleet_pair -- controller \
//!     --peer lan=127.0.0.1:41000 --peer silent=127.0.0.1:41001 --peer ghost=127.0.0.1:41009
//! ```
//!
//! - `host` completes the handshake and serves the granted domains;
//! - `silent` completes the handshake and then reads (so the link stays alive) but never answers,
//!   which is a genuine timeout rather than a failed dial;
//! - `ghost` is an address with nothing listening, which is a genuine unreachable row.
//!
//! The point is that one dead machine must not hide the two live ones — this is the manual form
//! of the matrix assertions in `hub.rs`, run over the real engine (UDP, handshake, encryption)
//! instead of an in-memory pipe.

use nearlink_fleet::channel::Channel;
use nearlink_fleet::executor::Executor;
use nearlink_fleet::grants::Policy;
use nearlink_fleet::hub::FleetHub;
use nearlink_fleet::backend::Backends;
use nearlink_fleet::protocol::Request;
use nearlink_sdk::{ConnectOptions, Connection, LinkState};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(mode) = args.first() else {
        usage();
    };
    match mode.as_str() {
        "host" => serve(&args, flag(&args, "--port").expect("--port"), false),
        "silent" => serve(&args, flag(&args, "--port").expect("--port"), true),
        "controller" => controller(&args),
        other => {
            eprintln!("unknown role {other:?}");
            usage();
        }
    }
}

fn usage() -> ! {
    eprintln!(
        "usage:\n  fleet_pair host --port N [--policy <json>]\n  fleet_pair silent --port N\n  \
         fleet_pair controller --peer name=addr [--peer name=addr ...] [--exec] [--timeout ms]"
    );
    std::process::exit(2);
}

fn flag(args: &[String], name: &str) -> Option<u16> {
    let index = args.iter().position(|a| a == name)?;
    args.get(index + 1).and_then(|v| v.parse().ok())
}

fn text_flag(args: &[String], name: &str) -> Option<String> {
    let index = args.iter().position(|a| a == name)?;
    args.get(index + 1).cloned()
}

fn wait_direct(connection: &Connection, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match connection.state() {
            LinkState::Direct => return true,
            LinkState::Disconnected => return false,
            _ => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    false
}

fn serve(args: &[String], port: u16, silent: bool) {
    let connection = Connection::listen("controller", port, ConnectOptions::default())
        .unwrap_or_else(|e| panic!("listen on {port}: {e}"));
    // Long by default: this is a manual harness and the other side may be a person reading a
    // message before typing a command. A short wait here turns "nobody connected yet" into a
    // misleading failure.
    let wait_seconds = flag(args, "--wait").unwrap_or(600) as u64;
    eprintln!("[{port}] listening; waiting up to {wait_seconds}s for the controller's handshake");
    if !wait_direct(&connection, Duration::from_secs(wait_seconds)) {
        eprintln!("[{port}] no handshake within {wait_seconds}s");
        std::process::exit(3);
    }
    eprintln!("[{port}] direct path established");

    if silent {
        // Read so the peer's keep-alives are answered and the link is not declared dead; never
        // answer a request, which is what makes the controller's row a timeout.
        loop {
            let _ = connection.recv(Duration::from_millis(200));
        }
    }

    let policy = text_flag(args, "--policy").unwrap_or_else(|| r#"{"sys":{}}"#.to_string());
    let policy = Policy::from_json_str(&policy).unwrap_or_else(|e| panic!("policy: {e}"));
    let executor = Executor::new(Backends::from_policy(&policy).expect("policy builds"));
    eprintln!("[{port}] domains: {:?}", executor.domains());

    loop {
        match connection.recv(Duration::from_millis(200)) {
            Ok(Some(datagram)) => {
                for reply in executor.handle(&datagram) {
                    let _ = connection.send(&reply);
                }
            }
            Ok(None) => {}
            Err(e) => {
                eprintln!("[{port}] link lost: {e}");
                std::process::exit(4);
            }
        }
    }
}

fn controller(args: &[String]) {
    let mut peers: Vec<(String, String)> = Vec::new();
    let mut index = 0;
    while index < args.len() {
        if args[index] == "--peer" {
            if let Some(value) = args.get(index + 1) {
                if let Some((name, address)) = value.split_once('=') {
                    peers.push((name.to_string(), address.to_string()));
                }
            }
            index += 2;
            continue;
        }
        index += 1;
    }
    if peers.is_empty() {
        usage();
    }
    let timeout_ms = flag(args, "--timeout").unwrap_or(3000) as u64;
    let timeout = Duration::from_millis(timeout_ms);

    let mut connections: Vec<(String, Connection)> = Vec::new();
    for (name, address) in &peers {
        let Ok(address) = address.parse::<SocketAddr>() else {
            eprintln!("bad address for {name}: {address}");
            std::process::exit(2);
        };
        match Connection::connect(name.clone(), &[address], ConnectOptions::default()) {
            Ok(connection) => connections.push((name.clone(), connection)),
            Err(e) => eprintln!("dial {name} ({address}): {e}"),
        }
    }

    // Give every dial a chance to finish before the batch: a peer that is merely slow to
    // handshake would otherwise be reported as unreachable, which is the matrix lying.
    let total = Instant::now();
    for (name, connection) in &connections {
        let ready = wait_direct(connection, timeout);
        eprintln!(
            "dial {name}: {} after {:?}",
            if ready { "direct" } else { "no direct path" },
            total.elapsed()
        );
    }

    let mut hub = FleetHub::new(4);
    let mut names = Vec::new();
    for (name, connection) in connections {
        hub.add_peer(
            name.clone(),
            Arc::new(Channel::new(connection).with_retry(Duration::from_millis(200))),
        );
        names.push(name);
    }

    let request = if args.iter().any(|a| a == "--exec") {
        Request::new("term", "exec", serde_json::json!({ "program": "cmd", "args": ["/C", "echo fleet"] }))
    } else {
        Request::new("sys", "info", serde_json::Value::Null)
    };
    let report = hub.fan_out(&names, &request, timeout);
    println!("{}", serde_json::to_string_pretty(&report.to_json()).unwrap());
}
