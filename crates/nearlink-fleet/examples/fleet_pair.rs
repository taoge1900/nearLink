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

use nearlink_fleet::backend::Backends;
use nearlink_fleet::channel::{CallError, Channel, Datagram, FleetLink};
use nearlink_fleet::executor::Executor;
use nearlink_fleet::grants::Policy;
use nearlink_fleet::hub::FleetHub;
use nearlink_fleet::protocol::{Request, Response};
use nearlink_sdk::{ConnectOptions, Connection, LinkState};
use std::net::SocketAddr;
use std::ops::Deref;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

// Harness-only messages, sent inside the authenticated encrypted link. Older hosts ignore them
// and still re-arm on idle; no application request or side effect is retried by this protocol.
const SESSION_END: &[u8] = b"fleet-pair/session-end/v1";
const SESSION_ENDED: &[u8] = b"fleet-pair/session-ended/v1";

struct ProbeConnection(Connection);
impl Deref for ProbeConnection {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        &self.0
    }
}
impl Drop for ProbeConnection {
    fn drop(&mut self) {
        self.0.stop();
    }
}

struct ProbeLink(Arc<ProbeConnection>);
impl Datagram for ProbeLink {
    fn send(&self, bytes: &[u8]) -> Result<(), String> {
        self.0.send(bytes).map_err(|e| e.to_string())
    }
    fn recv(&self, timeout: Duration) -> Result<Option<Vec<u8>>, String> {
        self.0.recv(timeout).map_err(|e| e.to_string())
    }
}

struct Unavailable(String);
impl FleetLink for Unavailable {
    fn call(&self, _: &Request, _: Duration) -> Result<Response, CallError> {
        Err(CallError::Link(self.0.clone()))
    }
}

fn main() {
    let code = match run() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("fleet_pair: {error}");
            2
        }
    };
    std::process::exit(code);
}

fn run() -> Result<i32, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(mode) = args.first() else {
        return Err(usage().into());
    };
    match mode.as_str() {
        "host" | "silent" => {
            let port = flag(&args, "--port")?.ok_or("--port is required")?;
            if port == 0 {
                return Err("--port must be 1..65535".into());
            }
            serve(&args, port, mode == "silent")?;
            Ok(0)
        }
        "controller" => controller(&args),
        "--help" | "-h" => {
            println!("{}", usage());
            Ok(0)
        }
        other => Err(format!("unknown role {other:?}\n{}", usage())),
    }
}

fn usage() -> &'static str {
    "usage:\n  fleet_pair host --port N [--policy-file path | --policy <json>] [--wait seconds] [--idle seconds]\n  \
     fleet_pair silent --port N [--wait seconds] [--idle seconds]\n  \
     fleet_pair controller --peer name=addr [--peer name=addr ...] [--exec] [--timeout ms]\n\n\
     Default host policy: sys.info only. Prefer --policy-file in CMD/PowerShell scripts.\n\
     --timeout (100..600000 ms) limits dialing and the subsequent request; local strategy may shorten dialing.\n\
     Controller exits 0 when all rows succeed, 1 for a failed row, 2 for invalid input."
}

fn flag<T: FromStr>(args: &[String], name: &str) -> Result<Option<T>, String> {
    text_flag(args, name)?
        .map(|value| value.parse().map_err(|_| format!("invalid {name}")))
        .transpose()
}

fn text_flag(args: &[String], name: &str) -> Result<Option<String>, String> {
    let mut positions = args.iter().enumerate().filter(|(_, a)| a.as_str() == name);
    let Some((index, _)) = positions.next() else {
        return Ok(None);
    };
    if positions.next().is_some() {
        return Err(format!("duplicate {name}"));
    }
    args.get(index + 1)
        .filter(|v| !v.starts_with("--"))
        .cloned()
        .map(Some)
        .ok_or_else(|| format!("missing value for {name}"))
}

fn wait_direct(connection: &Connection, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        match connection.state() {
            LinkState::Direct => return true,
            LinkState::Disconnected => return false,
            _ if Instant::now() >= deadline => return false,
            _ => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

fn load_policy(args: &[String]) -> Result<Policy, String> {
    // A file is the only quoting-proof form: a shell that eats the quotes turns
    // `{"sys":{}}` into `{sys:{}}`, which panics on the first packet and looks exactly like a
    // link failure from the controller's side.
    let file = text_flag(args, "--policy-file")?;
    let text = text_flag(args, "--policy")?;
    if file.is_some() && text.is_some() {
        return Err("use either --policy-file or --policy, not both".into());
    }
    if let Some(path) = file {
        return Policy::from_file(&path).map_err(|e| format!("policy file: {e}"));
    }
    let text = text.unwrap_or_else(|| r#"{"sys":{}}"#.to_string());
    Policy::from_json_str(&text).map_err(|e| {
        format!(
            "policy: {e}; no listener started (shell quoting may alter JSON; use --policy-file)"
        )
    })
}

fn listen_with_retry(port: u16) -> Result<ProbeConnection, String> {
    // stop() signals background listener threads; allow them time to release their sockets.
    let mut last = String::new();
    for attempt in 0..20 {
        match Connection::listen("controller", port, ConnectOptions::default()) {
            Ok(connection) => return Ok(ProbeConnection(connection)),
            Err(e) => {
                last = e.to_string();
                if attempt < 19 {
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
        }
    }
    Err(format!("listen on {port}: {last}"))
}

fn serve(args: &[String], port: u16, silent: bool) -> Result<(), String> {
    let policy = load_policy(args)?;
    let executor =
        Executor::new(Backends::from_policy(&policy).map_err(|e| format!("policy: {e}"))?);
    // Long by default: this is a manual harness and the other side may be a person reading a
    // message before typing a command. A short wait here turns "nobody connected yet" into a
    // misleading failure.
    let wait_seconds = flag::<u64>(args, "--wait")?.unwrap_or(600);
    let idle_seconds = flag::<u64>(args, "--idle")?.unwrap_or(30);
    if !(1..=86400).contains(&wait_seconds) || !(1..=86400).contains(&idle_seconds) {
        return Err("--wait and --idle must be 1..86400 seconds".into());
    }
    let idle = Duration::from_secs(idle_seconds);
    eprintln!("[{port}] domains: {:?}", executor.domains());

    // One `Connection` is one session: after the handshake the engine's listener has become a
    // link, so a second controller is refused until this object is dropped and a new listen
    // starts. A host that serves once and then looks healthy is exactly the failure that looks
    // like a broken network from the other side.
    loop {
        let connection = listen_with_retry(port)?;
        eprintln!("[{port}] listening; waiting up to {wait_seconds}s for a handshake");
        if !wait_direct(&connection, Duration::from_secs(wait_seconds)) {
            return Err(format!(
                "[{port}] no handshake within {wait_seconds}s: {}",
                connection
                    .last_error()
                    .unwrap_or_else(|| "listener wait expired".into())
            ));
        }
        eprintln!("[{port}] direct path established");

        let mut last_rx = Instant::now();
        'session: loop {
            match connection.recv(Duration::from_millis(200)) {
                Ok(Some(datagram)) => {
                    last_rx = Instant::now();
                    if datagram == SESSION_END {
                        if let Err(error) = connection.send(SESSION_ENDED) {
                            eprintln!("[{port}] session release: {error}");
                        }
                        eprintln!("[{port}] controller finished; accepting a new session");
                        break;
                    }
                    // A silent peer services keep-alives and shutdown, but never fleet RPCs.
                    if !silent {
                        for reply in executor.handle(&datagram) {
                            if let Err(error) = connection.send(&reply) {
                                eprintln!(
                                    "[{port}] reply failed: {error}; accepting a new session"
                                );
                                break 'session;
                            }
                        }
                    }
                }
                // A dead controller cannot say goodbye: UDP has no FIN, so silence is the only
                // signal. Without this the host would sit on the old session forever and the
                // next controller would find a machine that looks alive and answers nothing.
                Ok(None) if last_rx.elapsed() >= idle => {
                    eprintln!(
                        "[{port}] session idle for {}s; accepting a new one",
                        idle.as_secs()
                    );
                    break;
                }
                Ok(None) => {}
                Err(e) => {
                    eprintln!("[{port}] link lost: {e}; accepting a new session");
                    break;
                }
            }
        }
        // Dropping is not enough: the SDK's listener thread owns the socket and only notices a
        // stop flag. Without this the port stays bound, the next `listen` fails, and the machine
        // is a one-shot that looks perfectly healthy from the outside.
        connection.stop();
        std::thread::sleep(Duration::from_millis(200));
        drop(connection);
    }
}

fn controller(args: &[String]) -> Result<i32, String> {
    let mut peers: Vec<(String, SocketAddr)> = Vec::new();
    let mut index = 0;
    while index < args.len() {
        if args[index] == "--peer" {
            let value = args.get(index + 1).ok_or("missing --peer name=addr")?;
            let (name, address) = value.split_once('=').ok_or("--peer must be name=addr")?;
            if name.is_empty() || peers.iter().any(|(n, _)| n == name) {
                return Err("peer names must be nonempty and unique".into());
            }
            let address: SocketAddr = address
                .parse()
                .map_err(|_| format!("bad address for {name}"))?;
            if address.port() == 0 || address.ip().is_unspecified() {
                return Err(format!("invalid destination for {name}"));
            }
            peers.push((name.to_string(), address));
            index += 2;
            continue;
        }
        index += 1;
    }
    if peers.is_empty() {
        return Err(usage().into());
    }
    let timeout_ms = flag::<u64>(args, "--timeout")?.unwrap_or(3000);
    if !(100..=600_000).contains(&timeout_ms) {
        return Err("--timeout must be 100..600000 milliseconds".into());
    }
    let timeout = Duration::from_millis(timeout_ms);

    let mut connections = Vec::new();
    for (name, address) in &peers {
        let started = Instant::now();
        let options = ConnectOptions {
            direct_timeout: timeout,
            ..Default::default()
        };
        let connection = Connection::connect(name.clone(), &[*address], options)
            .map(|connection| Arc::new(ProbeConnection(connection)))
            .map_err(|e| e.to_string());
        connections.push((name.clone(), started, connection));
    }

    // Give every dial a chance to finish before the batch: a peer that is merely slow to
    // handshake would otherwise be reported as unreachable, which is the matrix lying.
    let mut hub = FleetHub::new(4);
    let mut names = Vec::new();
    let mut diagnostics = Vec::new();
    for (name, started, connection) in &connections {
        let detail = match connection {
            Ok(connection)
                if wait_direct(connection, timeout.saturating_sub(started.elapsed())) =>
            {
                None
            }
            Ok(connection) => Some(
                connection
                    .last_error()
                    .unwrap_or_else(|| "dial deadline expired".into()),
            ),
            Err(error) => Some(error.clone()),
        };
        eprintln!(
            "dial {name}: {} (caller limit {timeout_ms}ms; local strategy may shorten it)",
            detail.as_deref().unwrap_or("direct")
        );
        diagnostics.push(
            serde_json::json!({"peer": name, "elapsed_ms": started.elapsed().as_millis(),
            "caller_limit_ms": timeout_ms, "error": detail}),
        );
        if let Some(detail) = detail {
            hub.add_peer(name, Arc::new(Unavailable(detail)));
        } else if let Ok(connection) = connection {
            hub.add_peer(
                name,
                Arc::new(
                    Channel::new(ProbeLink(connection.clone()))
                        .with_retry(Duration::from_millis(200)),
                ),
            );
        }
        names.push(name.clone());
    }

    let request = if args.iter().any(|a| a == "--exec") {
        Request::new(
            "term",
            "exec",
            serde_json::json!({ "program": "cmd", "args": ["/C", "echo fleet"] }),
        )
    } else {
        Request::new("sys", "info", serde_json::Value::Null)
    };
    let report = hub.fan_out(&names, &request, timeout);
    let mut output = report.to_json();
    output["dial"] = serde_json::Value::Array(diagnostics);
    // Graceful release avoids waiting for --idle before the next controller can connect.
    // Release is best effort: crashed/older clients still rely on the host's idle fallback.
    for (_, _, connection) in &connections {
        if let Ok(connection) = connection {
            if connection.state() == LinkState::Direct && connection.send(SESSION_END).is_ok() {
                let until = Instant::now() + Duration::from_millis(300);
                while Instant::now() < until {
                    match connection.recv(Duration::from_millis(30)) {
                        Ok(Some(bytes)) if bytes == SESSION_ENDED => break,
                        Err(_) => break,
                        _ => {}
                    }
                }
            }
        }
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&output).map_err(|e| e.to_string())?
    );
    Ok(if report.failed().is_empty() { 0 } else { 1 })
}
