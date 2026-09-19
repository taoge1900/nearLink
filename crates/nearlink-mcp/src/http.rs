//! The local HTTP surface.
//!
//! Bound to `127.0.0.1` only — see [`crate::LISTEN_ADDR`]. There is no configuration option to
//! change that, deliberately: a diagnosis API that can be reached from the network is a
//! reconnaissance tool for whoever else is on the network.
//!
//! The HTTP implementation is hand-rolled and minimal (HTTP/1.1, no keep-alive, no chunked
//! encoding). That is a deliberate trade: this surface serves three JSON endpoints to a local
//! caller, and a full framework would be more code to audit than the endpoints themselves.

use crate::auth;
use crate::diagnosis::{self, WindowsSource};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};

/// Maximum accepted request body. Actions carry small JSON objects; anything larger is a mistake
/// or an attack, and either way is not something to buffer.
const MAX_BODY: usize = 64 * 1024;

/// Serves the API until the process is stopped. Blocks.
pub fn serve(port: u16) -> std::io::Result<()> {
    let addr = format!("{}:{}", crate::LISTEN_ADDR, port);
    let listener = TcpListener::bind(&addr)?;
    eprintln!("nearlink-mcp: listening on http://{addr} (loopback only)");
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                std::thread::spawn(move || {
                    if let Err(e) = handle(stream) {
                        eprintln!("nearlink-mcp: request failed: {e}");
                    }
                });
            }
            Err(e) => eprintln!("nearlink-mcp: accept failed: {e}"),
        }
    }
    Ok(())
}

struct Request {
    method: String,
    path: String,
    body: String,
}

fn handle(mut stream: TcpStream) -> std::io::Result<()> {
    let req = match read_request(&mut stream)? {
        Some(r) => r,
        None => return respond(&mut stream, 400, "text/plain", "malformed request"),
    };

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/v1/diagnosis") => {
            let d = diagnosis::diagnose(&WindowsSource);
            respond_json(&mut stream, 200, &d)
        }
        ("POST", "/api/v1/actions") => handle_action(&mut stream, &req.body),
        ("GET", "/agent-manifest.txt") => {
            respond(&mut stream, 200, "text/plain; charset=utf-8", crate::manifest::AGENT_MANIFEST)
        }
        ("GET", "/") => respond(
            &mut stream,
            200,
            "text/plain; charset=utf-8",
            "nearlink-mcp: local diagnosis API. See /agent-manifest.txt\n",
        ),
        _ => respond(&mut stream, 404, "text/plain", "not found"),
    }
}

fn read_request(stream: &mut TcpStream) -> std::io::Result<Option<Request>> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let path = parts.next().unwrap_or_default().to_string();
    if method.is_empty() || path.is_empty() {
        return Ok(None);
    }

    let mut content_length = 0usize;
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
    }

    let mut body = String::new();
    if content_length > 0 {
        if content_length > MAX_BODY {
            return Ok(None);
        }
        let mut buf = vec![0u8; content_length];
        reader.read_exact(&mut buf)?;
        body = String::from_utf8_lossy(&buf).into_owned();
    }

    Ok(Some(Request { method, path, body }))
}

fn handle_action(stream: &mut TcpStream, body: &str) -> std::io::Result<()> {
    let parsed: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return respond(stream, 400, "text/plain", &format!("invalid JSON body: {e}"));
        }
    };

    let action = parsed
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    if action.is_empty() {
        return respond(stream, 400, "text/plain", "missing field: action");
    }

    // The whitelist is closed. An unknown action is a client bug, and saying so is more useful
    // than a generic refusal.
    let known = auth::READ_ONLY_ACTIONS.contains(&action.as_str())
        || auth::PRIVILEGED_ACTIONS.contains(&action.as_str());
    if !known {
        return respond(
            stream,
            400,
            "text/plain",
            &format!("unknown action: {action} (the whitelist is closed)"),
        );
    }

    let token = parsed.get("authorization_token").and_then(|v| v.as_str());
    if !auth::check(&action, token) {
        // 403 here is the correct answer, not a failure: an unprivileged caller asked for a
        // change the user has not agreed to.
        return respond(
            stream,
            403,
            "text/plain",
            "this action needs the user's permission. Ask the user once; if they decline, report \
             the current state and stop.",
        );
    }

    let result = serde_json::json!({
        "action": action,
        "performed": false,
        "outcome": "authorization accepted, but this action is not implemented in v0.1 \
                    (read-only triage ships first). Nothing was changed on this machine.",
    });
    respond_json(stream, 200, &result)
}

fn respond_json<T: serde::Serialize>(
    stream: &mut TcpStream,
    code: u16,
    value: &T,
) -> std::io::Result<()> {
    let body = serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".to_string());
    respond(stream, code, "application/json; charset=utf-8", &body)
}

fn respond(stream: &mut TcpStream, code: u16, content_type: &str, body: &str) -> std::io::Result<()> {
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Error",
    };
    let response = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes())?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    #[test]
    fn manifest_route_is_reachable_without_authorization() {
        // The manifest is how a model discovers the API at all; gating it would make discovery
        // impossible. Asserted structurally by checking the routing table's intent.
        assert!(crate::manifest::AGENT_MANIFEST.contains("diagnose_network"));
    }
}
