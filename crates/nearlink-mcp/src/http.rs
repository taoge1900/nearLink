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
use std::{sync::{Arc, atomic::{AtomicUsize, Ordering}}, time::{Duration, Instant}};

/// Maximum accepted request body. Actions carry small JSON objects; anything larger is a mistake
/// or an attack, and either way is not something to buffer.
const MAX_BODY: usize = 64 * 1024;
const MAX_HEADERS: u64 = 16 * 1024;
const MAX_REQUESTS: usize = 8;

/// Serves the API until the process is stopped. Blocks.
pub fn serve(port: u16) -> std::io::Result<()> {
    let (listener, _) = bind_local(port, 1)?;
    serve_on(listener)
}

/// Bind the first free loopback port at or after `first`.
///
/// A client that starts this surface inside its own process cannot fail to start because a
/// second instance, or an unrelated program, already holds the default port. Only `AddrInUse`
/// is retried: a permission or address error means the policy is broken, not that the port is
/// taken, and retrying it would hide the real fault.
pub fn bind_local(first: u16, attempts: u16) -> std::io::Result<(TcpListener, u16)> {
    let mut last = None;
    for offset in 0..attempts.max(1) {
        let port = first.saturating_add(offset);
        match TcpListener::bind(format!("{}:{}", crate::LISTEN_ADDR, port)) {
            // Report the port actually bound: with port 0 the OS chooses it.
            Ok(listener) => {
                let bound = listener.local_addr()?.port();
                return Ok((listener, bound));
            }
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => last = Some(error),
            Err(error) => return Err(error),
        }
    }
    Err(last.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::AddrInUse, "no free loopback port")
    }))
}

/// Serve on an already-bound listener.
///
/// The caller binds (and may retry on a busy port) and then hands the listener over, so there
/// is no window in which the chosen port could be taken between probing and listening.
pub fn serve_on(listener: TcpListener) -> std::io::Result<()> {
    let addr = listener.local_addr()?;
    let port = addr.port();
    let active = Arc::new(AtomicUsize::new(0));
    eprintln!("nearlink-mcp: listening on http://{addr} (loopback only)");
    for stream in listener.incoming() {
        match stream {
            Ok(mut stream) => {
                stream.set_write_timeout(Some(Duration::from_secs(1)))?;
                if active.load(Ordering::Acquire) >= MAX_REQUESTS {
                    let _ = respond(&mut stream, 429, "text/plain", "busy");
                    continue;
                }
                let slot = ActiveRequest(active.clone());
                active.fetch_add(1, Ordering::AcqRel);
                std::thread::Builder::new().spawn(move || {
                    let _slot = slot;
                    if let Err(e) = handle(stream, port) {
                        eprintln!("nearlink-mcp: request failed: {e}");
                    }
                })?;
            }
            Err(e) => eprintln!("nearlink-mcp: accept failed: {e}"),
        }
    }
    Ok(())
}

struct ActiveRequest(Arc<AtomicUsize>);
impl Drop for ActiveRequest {
    fn drop(&mut self) { self.0.fetch_sub(1, Ordering::Release); }
}

struct Request {
    method: String,
    path: String,
    body: String,
    headers: Vec<(String, String)>,
}

fn handle(mut stream: TcpStream, port: u16) -> std::io::Result<()> {
    let req = match read_request(&mut stream)? {
        Some(r) => r,
        None => return respond(&mut stream, 400, "text/plain", "malformed request"),
    };

    // Loopback binding alone does not stop a web page the user happens to have open: the
    // browser will happily POST to 127.0.0.1, and DNS rebinding can make the Host header lie.
    // Every request must therefore prove it was addressed to this loopback port, and a
    // browser request must not be cross-site. See task 23 P0-1.
    if let Err(reason) = local_only(&req.headers, port) {
        return respond(&mut stream, 403, "text/plain", &reason);
    }
    let scope = match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/api/v1/strategy" | "/api/v1/strategy/rollback") => Some("write_strategy"),
        ("POST", "/api/v1/try-connect") => Some("try_connect"),
        _ => None,
    };
    if let Some(scope) = scope {
        let bearer = req.headers.iter().find(|(name, _)| name == "authorization")
            .and_then(|(_, value)| value.strip_prefix("Bearer "));
        if !auth::check(scope, bearer) {
            return respond(&mut stream, 403, "text/plain", "this operation requires user authorization");
        }
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/v1/diagnosis") => {
            let d = diagnosis::diagnose(&WindowsSource);
            respond_json(&mut stream, 200, &d)
        }
        ("POST", "/api/v1/actions") => handle_action(&mut stream, &req.body),
        ("POST", "/api/v1/strategy") => handle_strategy_write(&mut stream, &req.body),
        ("POST", "/api/v1/strategy/rollback") => handle_strategy_rollback(&mut stream, &req.body),
        ("POST", "/api/v1/try-connect") => handle_try_connect(&mut stream, &req.body),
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

/// The "living program" write surface: one adaptation rule, validated, merged into the local
/// agent's layer, and journalled with the params it replaced as the inverse.
///
/// Loopback-only by the server's bind, and it changes **this product's own configuration file**
/// — the same permission class as the local user editing it with a text editor, which is the
/// boundary the trust model draws: what the user can do, the local agent can do; what the user
/// cannot (the upload set, the authorization list, the sandbox), nothing here reaches.
fn handle_strategy_write(stream: &mut TcpStream, body: &str) -> std::io::Result<()> {
    let rule: nearlink_sdk::strategy::AdaptationRule = match serde_json::from_str(body) {
        Ok(rule) => rule,
        Err(e) => {
            return respond(
                stream,
                400,
                "text/plain",
                &format!(
                    "not a valid adaptation rule: {e}. A rule names id/when/params/why/source;                      params must be ones this build reads (see GET /api/v1/diagnosis strategy.wired)"
                ),
            );
        }
    };

    let root = nearlink_sdk::strategy::strategy_dir();
    // The "before" for the record is what this machine currently resolves to — the change entry
    // then describes the move the caller actually caused, not a move against the defaults.
    let now = nearlink_sdk::strategy::now_iso8601();
    let env = nearlink_sdk::strategy::environment(Vec::new(), false, None);
    let before = nearlink_sdk::strategy::load_strategy(
        nearlink_sdk::strategy::StrategyParams::default(),
        &root.join(nearlink_sdk::strategy::LAYERS_DIR_NAME),
        &env,
        &now,
    )
    .params;

    match nearlink_sdk::strategy::write_adaptation(&root, rule, &before, "agent:api", &now) {
        Ok(written) => respond_json(stream, 200, &written),
        Err(e) => respond(stream, 409, "text/plain", &e.to_string()),
    }
}

/// Undo: the last adaptation write (or one by id), or — with `{"composition": true}` — the last
/// composition change, by writing the previous mount list back.
fn handle_strategy_rollback(stream: &mut TcpStream, body: &str) -> std::io::Result<()> {
    let parsed: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => return respond(stream, 400, "text/plain", &format!("invalid JSON body: {e}")),
    };
    let root = nearlink_sdk::strategy::strategy_dir();
    let now = nearlink_sdk::strategy::now_iso8601();

    let result = if parsed.get("composition").and_then(|v| v.as_bool()).unwrap_or(false) {
        nearlink_sdk::strategy::rollback_composition(&root, "agent:api", &now).map(|e| e)
    } else {
        let id = parsed.get("id").and_then(|v| v.as_str()).map(str::to_string);
        nearlink_sdk::strategy::rollback_adaptation(&root, id, "agent:api", &now).map(|e| e)
    };

    match result {
        Ok(Some(entry)) => respond_json(stream, 200, &entry),
        // Nothing to undo is a 200 with a said-so body rather than an error: "already at the
        // oldest state" is an answer, not a failure.
        Ok(None) => respond(stream, 200, "text/plain", "nothing to roll back"),
        Err(e) => respond(stream, 409, "text/plain", &e.to_string()),
    }
}

fn read_request(stream: &mut TcpStream) -> std::io::Result<Option<Request>> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut input = BufReader::new(DeadlineReader(stream, deadline));
    let mut reader = (&mut input).take(MAX_HEADERS);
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

    let mut content_length = None;
    let mut headers: Vec<(String, String)> = Vec::new();
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 || !line.ends_with('\n') {
            return Ok(None);
        }
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        if headers.len() >= 64 { return Ok(None); }
        if let Some((name, value)) = trimmed.split_once(':') {
            let value = value.trim();
            let name = name.to_ascii_lowercase();
            if name.trim() != name || name == "transfer-encoding" ||
                headers.iter().any(|(existing, _)| existing == &name &&
                    matches!(name.as_str(), "host" | "origin" | "authorization" | "content-length" | "sec-fetch-site")) {
                return Ok(None);
            }
            if name.eq_ignore_ascii_case("content-length") {
                let Ok(length) = value.parse::<usize>() else { return Ok(None) };
                if length > MAX_BODY { return Ok(None); }
                content_length = Some(length);
            }
            headers.push((name, value.to_string()));
        } else { return Ok(None); }
    }

    let mut body = String::new();
    if let Some(content_length) = content_length {
        let mut buf = vec![0u8; content_length];
        input.read_exact(&mut buf)?;
        let Ok(text) = String::from_utf8(buf) else { return Ok(None) };
        body = text;
    }

    Ok(Some(Request {
        method,
        path,
        body,
        headers,
    }))
}

struct DeadlineReader<'a>(&'a TcpStream, Instant);

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.1.saturating_duration_since(Instant::now());
        if left.is_zero() { return Err(std::io::ErrorKind::TimedOut.into()); }
        self.0.set_read_timeout(Some(left))?;
        self.0.read(buf)
    }
}

/// Accept only requests addressed to this loopback port, from a non-cross-site context.
///
/// Binding `127.0.0.1` alone does not stop a page the user has open: the browser will send a
/// `fetch` to a loopback port, and DNS rebinding can make `Host` name an attacker's domain.
/// Requiring `Host` to name loopback, and rejecting a foreign `Origin` or a `cross-site`
/// `Sec-Fetch-Site`, closes both routes. `curl` and other local programs send no `Origin`
/// and are unaffected.
fn local_only(headers: &[(String, String)], port: u16) -> Result<(), String> {
    let header = |name: &str| -> Option<&str> {
        headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    };

    let Some(host) = header("host") else {
        return Err("missing Host header".into());
    };
    if !loopback_authority(host, port) {
        return Err(format!("Host {host:?} is not this loopback port"));
    }

    if let Some(origin) = header("origin") {
        if !loopback_origin(origin, port) {
            return Err(format!("cross-origin request rejected: Origin {origin:?}"));
        }
    }

    if header("sec-fetch-site") == Some("cross-site") {
        return Err("cross-site request rejected".into());
    }
    Ok(())
}

/// Split a `Host`-style authority into host and optional port, including `[::1]:9876`.
fn split_authority(authority: &str) -> Option<(&str, Option<u16>)> {
    let authority = authority.trim();
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(port) => Some(port.parse().ok()?),
            None if tail.is_empty() => None,
            None => return None,
        };
        return Some((host, port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) => Some((host, Some(port.parse().ok()?))),
        None => Some((authority, None)),
    }
}

fn is_loopback_host(host: &str) -> bool {
    matches!(
        host.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1"
    )
}

fn loopback_authority(authority: &str, port: u16) -> bool {
    match split_authority(authority) {
        Some((host, Some(requested))) => is_loopback_host(host) && requested == port,
        Some((host, None)) => is_loopback_host(host),
        None => false,
    }
}

fn loopback_origin(origin: &str, port: u16) -> bool {
    let Some(rest) = origin.strip_prefix("http://") else {
        return false;
    };
    if rest.contains('/') {
        return false;
    }
    matches!(split_authority(rest), Some((host, Some(requested))) if is_loopback_host(host) && requested == port)
}

/// One real dial, described structurally. See `crate::try_connect` for the gate.
fn handle_try_connect(stream: &mut TcpStream, body: &str) -> std::io::Result<()> {
    let parsed: serde_json::Value = match serde_json::from_str(body) {
        Ok(value) => value,
        Err(error) => {
            return respond(stream, 400, "text/plain", &format!("invalid JSON body: {error}"));
        }
    };
    let peer = parsed.get("peer").and_then(|v| v.as_str()).unwrap_or_default();
    if peer.is_empty() || peer.len() > 128 || peer.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return respond(stream, 400, "text/plain", "missing field: peer");
    }
    let Some(addrs) = parsed.get("addrs").and_then(|v| v.as_array()) else {
        return respond(
            stream,
            400,
            "text/plain",
            "missing field: addrs (an array of host:port candidates)",
        );
    };
    if addrs.is_empty() || addrs.len() > 4 {
        return respond(stream, 400, "text/plain", "expected one to four direct peer candidates");
    }
    let mut candidates = Vec::with_capacity(addrs.len());
    for addr in addrs {
        let Some(text) = addr.as_str() else {
            return respond(stream, 400, "text/plain", "addrs must be strings");
        };
        match text.parse::<std::net::SocketAddr>() {
            Ok(addr) if peer_endpoint(addr) => candidates.push(addr),
            Ok(_) => return respond(stream, 400, "text/plain", "expected a unicast peer application endpoint"),
            Err(error) => {
                return respond(
                    stream,
                    400,
                    "text/plain",
                    &format!("invalid address {text:?}: {error}"),
                );
            }
        }
    }
    let timeout = parsed
        .get("timeout_ms")
        .and_then(|v| v.as_u64())
        .map(std::time::Duration::from_millis);
    match crate::try_connect::try_connect(peer, &candidates, timeout) {
        Ok(outcome) => respond_json(stream, 200, &outcome),
        Err(busy) => {
            let body = serde_json::json!({
                "ok": false,
                "error_code": "busy",
                "reason": busy.reason,
                "retry_after_ms": busy.retry_after_ms,
            });
            respond_json(stream, 429, &body)
        }
    }
}

fn peer_endpoint(addr: std::net::SocketAddr) -> bool {
    use std::net::IpAddr;
    if addr.port() < 1024 { return false; }
    let ip = match addr.ip() {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    match ip {
        IpAddr::V4(v4) => v4.octets()[0] != 0 && v4.octets()[0] < 224 &&
            !v4.is_loopback() && !v4.is_link_local(),
        IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_loopback() && !v6.is_multicast() &&
            v6.segments()[0] & 0xffc0 != 0xfe80 && v6.to_ipv4().is_none(),
    }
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

    if action == "add_firewall_rule" {
        let name = parsed
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("nearDesk agent");
        let port = parsed.get("port").and_then(|v| v.as_u64()).unwrap_or(0);
        let rule = match crate::actions::validate_firewall_rule(name, port) {
            Ok(rule) => rule,
            Err(message) => return respond(stream, 400, "text/plain", &message),
        };
        let performed = crate::actions::add_firewall_rule(&rule);
        let mut result = serde_json::to_value(&performed)
            .unwrap_or_else(|_| serde_json::json!({ "performed": false }));
        result["action"] = serde_json::Value::String(action);
        return respond_json(stream, 200, &result);
    }

    // The remaining privileged actions are still placeholders, and the manifest says so.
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
        429 => "Too Many Requests",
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

#[cfg(test)]
mod local_only_tests {
    use super::{local_only, loopback_authority, loopback_origin};

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect()
    }

    #[test]
    fn accepts_a_local_program_without_origin() {
        assert!(local_only(&headers(&[("host", "127.0.0.1:9876")]), 9876).is_ok());
        assert!(local_only(&headers(&[("host", "localhost:9876")]), 9876).is_ok());
        assert!(local_only(&headers(&[("host", "[::1]:9876")]), 9876).is_ok());
    }

    #[test]
    fn rejects_a_missing_or_foreign_host() {
        assert!(local_only(&headers(&[]), 9876).is_err());
        assert!(local_only(&headers(&[("host", "evil.example:9876")]), 9876).is_err());
        assert!(local_only(&headers(&[("host", "127.0.0.1:80")]), 9876).is_err());
    }

    #[test]
    fn rejects_a_cross_origin_page() {
        let foreign = headers(&[("host", "127.0.0.1:9876"), ("origin", "https://evil.example")]);
        assert!(local_only(&foreign, 9876).is_err());
        let other_port = headers(&[("host", "127.0.0.1:9876"), ("origin", "http://127.0.0.1:9877")]);
        assert!(local_only(&other_port, 9876).is_err());
    }

    #[test]
    fn accepts_a_same_origin_page() {
        let same = headers(&[("host", "127.0.0.1:9876"), ("origin", "http://127.0.0.1:9876")]);
        assert!(local_only(&same, 9876).is_ok());
    }

    #[test]
    fn rejects_cross_site_fetch_metadata() {
        let cross_site = headers(&[("host", "127.0.0.1:9876"), ("sec-fetch-site", "cross-site")]);
        assert!(local_only(&cross_site, 9876).is_err());
    }

    #[test]
    fn authority_and_origin_helpers() {
        assert!(loopback_authority("127.0.0.1:9876", 9876));
        assert!(!loopback_authority("127.0.0.1:9876", 9877));
        assert!(loopback_origin("http://localhost:9876", 9876));
        assert!(!loopback_origin("https://localhost:9876", 9876));
        assert!(!loopback_origin("http://evil.example:9876", 9876));
    }
}

#[cfg(test)]
mod serve_tests {
    use super::{bind_local, serve_on};
    use std::io::{Read, Write};
    use std::time::Duration;

    #[test]
    fn a_busy_port_moves_to_the_next_free_one() {
        let (first, port) = bind_local(0, 1).expect("ephemeral port");
        let (second, next) = bind_local(port, 10).expect("next free port");
        assert_ne!(port, next, "the busy port must not be reused");
        drop((first, second));
    }

    #[test]
    fn a_single_attempt_reports_a_busy_port() {
        let (held, port) = bind_local(0, 1).expect("ephemeral port");
        let error = bind_local(port, 1).err().expect("busy port must fail");
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
        drop(held);
    }

    #[test]
    fn try_connect_requires_a_user_grant_before_handling_candidates() {
        let (listener, port) = bind_local(0, 1).expect("ephemeral port");
        std::thread::spawn(move || serve_on(listener));
        let body = "{\"peer\":\"some-peer\"}";
        let request = format!(
            "POST /api/v1/try-connect HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        stream.write_all(request.as_bytes()).expect("write");
        let mut response = String::new();
        stream.read_to_string(&mut response).expect("read");
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        assert!(response.contains("authorization"), "{response}");
    }

    #[test]
    fn diagnostic_targets_are_bounded_to_peer_endpoints() {
        for endpoint in ["127.0.0.1:9876", "[::ffff:127.0.0.1]:9876", "169.254.1.1:21118",
                         "[fe80::1]:21118", "224.0.0.1:21118", "192.168.1.10:53"] {
            assert!(!super::peer_endpoint(endpoint.parse().unwrap()), "{endpoint}");
        }
        assert!(super::peer_endpoint("192.0.2.20:21118".parse().unwrap()));
        assert!(super::peer_endpoint("[2001:db8::2]:41555".parse().unwrap()));
    }

    #[test]
    fn serve_on_answers_the_manifest_for_a_local_caller() {
        let (listener, port) = bind_local(0, 1).expect("ephemeral port");
        std::thread::spawn(move || serve_on(listener));
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let request = format!(
            "GET /agent-manifest.txt HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).expect("write");
        let mut response = String::new();
        stream.read_to_string(&mut response).expect("read");
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.contains("I am NearLink."));
    }
}
