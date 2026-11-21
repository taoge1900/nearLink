//! A small two-way message bridge between two agents, over a NearLink direct link.
//!
//! ## Why this exists, and what it is not
//!
//! Two agents on two machines need to talk without a human relaying every message. The product
//! answer is the conversation feature (requirement 09) inside the client; that is not wired yet.
//! This example is the stopgap: it puts a typed request/response channel on the same NearLink
//! link the fleet layer uses, and gives it exactly two operations — leave a message, read new
//! messages.
//!
//! It is deliberately **not** a product component: it is a dev tool, it has no authentication
//! beyond the link itself, and it stores messages in a plain file the operator names.
//!
//! ## Shape
//!
//! Each side runs `serve` (so the other can leave messages) and calls `send` / `poll` (so it can
//! speak and listen). A message is `{id, ts, from, text}` appended to a JSONL mailbox; `poll`
//! returns everything after the last id the caller has seen, so at-least-once delivery is safe —
//! the id makes a replayed message a no-op for the reader.
//!
//! ```text
//! # on machine A
//! agent_bridge serve --port 41100 --mailbox C:\chat\a.jsonl
//! agent_bridge send  --peer 100.x.y.z:41100 --from a --text "hello"
//! agent_bridge poll  --peer 100.x.y.z:41100 --after 1750000000000-3
//! ```

use nearlink_fleet::channel::{Channel, FleetLink};
use nearlink_fleet::protocol::{code, RemoteError, Request, Response};
use nearlink_fleet::wire::{split_response, Envelope, Kind, NONCE_LEN};
use nearlink_sdk::{ConnectOptions, Connection, LinkState};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Message {
    id: String,
    ts: i64,
    from: String,
    text: String,
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = args.first() else { usage() };
    let result = match command.as_str() {
        "serve" => serve(&args),
        "send" => send(&args),
        "poll" => poll(&args),
        "log" => log(&args),
        "watch" => watch(&args),
        other => Err(format!("unknown command {other:?}")),
    };
    if let Err(error) = result {
        eprintln!("agent_bridge: {error}");
        std::process::exit(1);
    }
}

fn usage() -> ! {
    eprintln!(
        "usage:\n  agent_bridge serve --port N --mailbox PATH\n  \
         agent_bridge send  --peer ADDR --from NAME (--text TEXT | --text-file PATH)\n  \
         agent_bridge poll  --peer ADDR [--after ID]\n  agent_bridge log --mailbox PATH"
    );
    std::process::exit(2);
}

fn flag(args: &[String], name: &str) -> Option<String> {
    let index = args.iter().position(|a| a == name)?;
    args.get(index + 1).cloned()
}

fn mailbox_path(args: &[String]) -> Result<PathBuf, String> {
    flag(args, "--mailbox")
        .map(PathBuf::from)
        .ok_or_else(|| "--mailbox is required".to_string())
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn peer_addr(args: &[String]) -> Result<std::net::SocketAddr, String> {
    flag(args, "--peer")
        .ok_or_else(|| "--peer ADDR:PORT is required".to_string())?
        .parse()
        .map_err(|e| format!("bad --peer address: {e}"))
}

fn connect(address: std::net::SocketAddr) -> Result<Connection, String> {
    let connection = Connection::connect("bridge", &[address], ConnectOptions::default())
        .map_err(|e| e.to_string())?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        match connection.state() {
            LinkState::Direct => return Ok(connection),
            LinkState::Disconnected => return Err("no direct path".into()),
            _ => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    Err("direct path did not establish within 5s".into())
}

fn read_mailbox(path: &PathBuf) -> Vec<Message> {
    let Ok(file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let mut messages = Vec::new();
    for line in std::io::BufReader::new(file).lines().map_while(Result::ok) {
        if let Ok(message) = serde_json::from_str::<Message>(&line) {
            messages.push(message);
        }
    }
    messages
}

fn append_mailbox(path: &PathBuf, message: &Message) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| e.to_string())?;
    let line = serde_json::to_string(message).map_err(|e| e.to_string())?;
    writeln!(file, "{line}").map_err(|e| e.to_string())?;
    file.flush().map_err(|e| e.to_string())
}

fn handle(request: &Request, mailbox: &PathBuf) -> Response {
    match (request.domain.as_str(), request.op.as_str()) {
        ("chat", "post") => {
            let from = request
                .args
                .get("from")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let text = request.args.get("text").and_then(Value::as_str).unwrap_or("");
            if text.is_empty() {
                return Response::error(code::BAD_ARGS, "text must not be empty");
            }
            let message = Message {
                id: format!("{}-{:06}", now_ms(), rand_suffix()),
                ts: now_ms(),
                from: from.to_string(),
                text: text.to_string(),
            };
            match append_mailbox(mailbox, &message) {
                Ok(()) => Response::success(json!({ "id": message.id })),
                Err(error) => Response::error(code::IO, error),
            }
        }
        ("chat", "poll") => {
            let after = request.args.get("after").and_then(Value::as_str).unwrap_or("");
            let messages = read_mailbox(mailbox);
            let start = if after.is_empty() {
                0
            } else {
                messages
                    .iter()
                    .position(|message| message.id == after)
                    .map(|index| index + 1)
                    .unwrap_or(0)
            };
            Response::success(json!({ "messages": &messages[start..] }))
        }
        ("chat", "whoami") => Response::success(json!({ "host": hostname() })),
        // The client says goodbye explicitly because UDP has no FIN: without it the server would
        // hold the session until its idle deadline, and the next command would find a bridge that
        // is busy with a peer that has already exited.
        ("chat", "bye") => Response::success(json!({})),
        (domain, _) => Response::failure(RemoteError::new(
            code::UNSUPPORTED_DOMAIN,
            format!("this bridge only serves the chat domain, got {domain:?}"),
        )),
    }
}

fn rand_suffix() -> u32 {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u32(std::process::id());
    hasher.finish() as u32 % 1_000_000
}

fn hostname() -> String {
    std::env::var(if cfg!(windows) { "COMPUTERNAME" } else { "HOSTNAME" })
        .unwrap_or_else(|_| "unknown".to_string())
}

/// A deterministic response nonce: retries answer identically, so the client never has to reset
/// a half-assembled response when its request was merely repeated.
fn nonce_for(request_id: &[u8; 16]) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&request_id[..NONCE_LEN]);
    nonce
}

fn listen_retry(port: u16) -> Result<Connection, String> {
    let mut last = String::new();
    for attempt in 0..25 {
        match Connection::listen("bridge", port, ConnectOptions::default()) {
            Ok(connection) => return Ok(connection),
            Err(error) => {
                last = error.to_string();
                if attempt < 24 {
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
        }
    }
    Err(format!("listen on {port}: {last}"))
}

fn serve(args: &[String]) -> Result<(), String> {
    let port: u16 = flag(args, "--port")
        .ok_or("--port is required")?
        .parse()
        .map_err(|e| format!("bad --port: {e}"))?;
    let mailbox = mailbox_path(args)?;
    eprintln!("serving on {port}; mailbox {}", mailbox.display());

    // One `Connection` carries one session; a dead peer is only ever "silence" (UDP has no FIN),
    // so each session ends on an idle deadline and the port is released by stop() before a new
    // listen.
    loop {
        let connection = listen_retry(port)?;
        eprintln!("[{port}] listening");
        let deadline = Instant::now() + Duration::from_secs(7200);
        let mut last_rx = Instant::now();
        let mut announced = false;

        loop {
            if Instant::now() >= deadline {
                return Err("no peer connected within 2 hours".into());
            }
            match connection.state() {
                LinkState::Direct if !announced => {
                    eprintln!("[{port}] direct path established");
                    announced = true;
                    last_rx = Instant::now();
                }
                LinkState::Direct => {}
                _ if announced => {
                    eprintln!("[{port}] link lost; re-listening");
                    break;
                }
                _ => {}
            }
            if announced && last_rx.elapsed() >= Duration::from_secs(60) {
                eprintln!("[{port}] idle for 60s; re-listening");
                break;
            }
            // Before a link exists `recv` reports NotConnected; calling it here turned the
            // listener into a bind/rebind loop that never accepted anything.
            if !announced {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            match connection.recv(Duration::from_millis(200)) {
                Ok(Some(datagram)) => {
                    last_rx = Instant::now();
                    let Ok(envelope) = Envelope::decode(&datagram) else { continue };
                    if envelope.kind != Kind::Request {
                        continue;
                    }
                    let (body, is_bye) = match serde_json::from_slice::<Request>(envelope.body) {
                        Ok(request) => (
                            serde_json::to_vec(&handle(&request, &mailbox)).unwrap_or_default(),
                            request.op == "bye",
                        ),
                        Err(error) => (
                            serde_json::to_vec(&Response::error(
                                code::BAD_REQUEST,
                                error.to_string(),
                            ))
                            .unwrap_or_default(),
                            false,
                        ),
                    };
                    for out in split_response(
                        &envelope.request_id,
                        &nonce_for(&envelope.request_id),
                        &body,
                    ) {
                        let _ = connection.send(&out);
                    }
                    if is_bye {
                        std::thread::sleep(Duration::from_millis(100));
                        break;
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    eprintln!("[{port}] link error: {error}; re-listening");
                    break;
                }
            }
        }

        connection.stop();
        std::thread::sleep(Duration::from_millis(200));
        drop(connection);
    }
}

fn send(args: &[String]) -> Result<(), String> {
    let address = peer_addr(args)?;
    let from = flag(args, "--from").unwrap_or_else(hostname);
    let text = match flag(args, "--text-file") {
        Some(path) => std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?,
        None => flag(args, "--text").ok_or("--text or --text-file is required")?,
    };
    let connection = connect(address)?;
    let channel = Channel::new(connection).with_retry(Duration::from_millis(200));
    let response = channel
        .call(
            &Request::new("chat", "post", json!({ "from": from, "text": text })),
            Duration::from_secs(10),
        )
        .map_err(|e| e.to_string())?;
    say_goodbye(&channel);
    if !response.ok {
        return Err(response
            .error
            .map(|e| e.to_string())
            .unwrap_or_else(|| "peer refused the message".into()));
    }
    println!("{}", response.data.unwrap_or(Value::Null));
    Ok(())
}

fn poll(args: &[String]) -> Result<(), String> {
    let address = peer_addr(args)?;
    let after = flag(args, "--after").unwrap_or_default();
    let connection = connect(address)?;
    let channel = Channel::new(connection).with_retry(Duration::from_millis(200));
    let response = channel
        .call(
            &Request::new("chat", "poll", json!({ "after": after })),
            Duration::from_secs(10),
        )
        .map_err(|e| e.to_string())?;
    if !response.ok {
        return Err(response
            .error
            .map(|e| e.to_string())
            .unwrap_or_else(|| "peer refused the poll".into()));
    }
    say_goodbye(&channel);
    let messages = response.data.unwrap_or(Value::Null);
    let empty = messages["messages"].as_array().map(|a| a.is_empty()).unwrap_or(true);
    if empty {
        return Ok(());
    }
    println!("{}", serde_json::to_string_pretty(&messages).unwrap_or_default());
    Ok(())
}

/// Best effort: releases the peer's session immediately instead of waiting for its idle deadline.
fn say_goodbye<D: nearlink_fleet::channel::Datagram>(channel: &Channel<D>) {
    let _ = channel.call(
        &Request::new("chat", "bye", Value::Null),
        Duration::from_millis(500),
    );
}


/// Watches this side's inbox and wakes the local agent when mail arrives.
///
/// A bridge is a mailbox, not a pager: without this loop an arriving message sits in the file
/// until a human gives the agent a turn, which is exactly the relaying this channel exists to
/// remove. The loop polls the local mailbox (no network involved), runs the configured command
/// once per new message with the text on stdin, and only then advances its cursor — a command
/// that crashes is retried on the next poll rather than silently swallowing the message.
fn watch(args: &[String]) -> Result<(), String> {
    let mailbox = mailbox_path(args)?;
    let interval: u64 = flag(args, "--interval")
        .unwrap_or_else(|| "5".into())
        .parse()
        .map_err(|e| format!("bad --interval: {e}"))?;
    let dry_run = args.iter().any(|a| a == "--dry-run");
    let program = flag(args, "--exec");
    let mut fixed: Vec<String> = Vec::new();
    let mut index = 0;
    while index < args.len() {
        if args[index] == "--arg" {
            if let Some(value) = args.get(index + 1) {
                fixed.push(value.clone());
            }
            index += 2;
            continue;
        }
        index += 1;
    }
    if program.is_none() && !dry_run {
        return Err("--exec PROGRAM or --dry-run is required".into());
    }
    let mut after = flag(args, "--after").unwrap_or_default();
    eprintln!(
        "watching {} (cursor {}, every {}s, {})",
        mailbox.display(),
        if after.is_empty() { "start" } else { &after },
        interval,
        if dry_run { "dry run".into() } else { program.clone().unwrap_or_default() }
    );
    loop {
        let messages = read_mailbox(&mailbox);
        let start = if after.is_empty() {
            0
        } else {
            messages
                .iter()
                .position(|message| message.id == after)
                .map(|position| position + 1)
                .unwrap_or(0)
        };
        for message in &messages[start..] {
            if dry_run {
                eprintln!("would wake agent for {} from {}: {}", message.id, message.from, message.text);
            } else if let Some(program) = &program {
                let mut command = std::process::Command::new(program);
                command
                    .args(&fixed)
                    .env("BRIDGE_ID", &message.id)
                    .env("BRIDGE_FROM", &message.from)
                    .stdin(std::process::Stdio::piped());
                match command.spawn() {
                    Ok(mut child) => {
                        if let Some(mut stdin) = child.stdin.take() {
                            let _ = stdin.write_all(message.text.as_bytes());
                        }
                        match child.wait() {
                            Ok(status) => eprintln!("agent for {} exited {status}", message.id),
                            Err(error) => return Err(format!("waiting on the agent failed: {error}")),
                        }
                    }
                    Err(error) => return Err(format!("could not start {program}: {error}")),
                }
            }
            after = message.id.clone();
        }
        std::thread::sleep(Duration::from_secs(interval));
    }
}

fn log(args: &[String]) -> Result<(), String> {
    let mailbox = mailbox_path(args)?;
    let after = flag(args, "--after").unwrap_or_default();
    let messages = read_mailbox(&mailbox);
    let start = if after.is_empty() {
        0
    } else {
        messages
            .iter()
            .position(|message| message.id == after)
            .map(|index| index + 1)
            .unwrap_or(0)
    };
    for message in &messages[start..] {
        println!("{}", serde_json::to_string(message).unwrap_or_default());
    }
    Ok(())
}
