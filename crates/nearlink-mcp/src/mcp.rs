//! MCP server: JSON-RPC 2.0 over stdio.
//!
//! Why stdio rather than the HTTP port named in the blueprint: an MCP host launches a server
//! process and speaks over its standard streams, which means no listening socket is needed for
//! the assistant path at all — one fewer surface to get wrong. The HTTP API exists separately for
//! callers that are not MCP hosts.
//!
//! Implemented subset: `initialize`, `tools/list`, `tools/call`, and the `notifications/*` that
//! need no reply. Unknown methods get a proper JSON-RPC error rather than silence, because a
//! silently-ignored request looks to a host like a hang.

use crate::diagnosis::{self, DiagnosisSource, WindowsSource};
use serde_json::{json, Value};
use std::io::{BufRead, Write};

/// Protocol revision this server implements.
pub const PROTOCOL_VERSION: &str = "2024-11-05";

/// Serves MCP over stdin/stdout until stdin closes.
pub fn serve_stdio() -> std::io::Result<()> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    let mut reader = stdin.lock();

    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            return Ok(()); // host closed the pipe
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let request: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                write_message(&mut stdout, &error_response(Value::Null, -32700, &format!("parse error: {e}")))?;
                continue;
            }
        };

        // Notifications carry no id and must not be answered.
        if request.get("id").is_none() {
            continue;
        }
        let response = handle(&request);
        write_message(&mut stdout, &response)?;
    }
}

fn write_message(out: &mut impl Write, value: &Value) -> std::io::Result<()> {
    writeln!(out, "{}", serde_json::to_string(value).unwrap_or_default())?;
    out.flush()
}

fn error_response(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

fn ok_response(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

/// Dispatches one request.
pub fn handle(request: &Value) -> Value {
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let method = request.get("method").and_then(|m| m.as_str()).unwrap_or_default();

    match method {
        "initialize" => ok_response(
            id,
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "nearlink", "version": crate::version() }
            }),
        ),
        "tools/list" => ok_response(id, json!({ "tools": tool_definitions() })),
        "tools/call" => call_tool(id, request.get("params").cloned().unwrap_or(Value::Null)),
        other => error_response(id, -32601, &format!("method not found: {other}")),
    }
}

fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "diagnose_network",
            "description": "Read the current connectivity state and what is preventing a direct \
                            link, if anything. Call this FIRST whenever a user reports a slow, \
                            unstable, or failing remote connection — do not guess at causes. \
                            Blockers of type 'probe_unverified' mean the check could not be \
                            completed; report them as unknown, never as a confirmed fault.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        }),
        json!({
            "name": "get_network_stats",
            "description": "Live path measurements (round-trip time, loss, direct-or-relayed, \
                            address family). Cheap and safe to poll. Address-family names are \
                            diagnostic detail: do not put them in front of the user.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        }),
        json!({
            "name": "test_connection",
            "description": "Probe reachability of the signalling and candidate endpoints without \
                            changing anything. Use this to confirm a suspicion cheaply before \
                            proposing a change to the user.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        }),
    ]
}

fn call_tool(id: Value, params: Value) -> Value {
    let name = params.get("name").and_then(|n| n.as_str()).unwrap_or_default();

    // Only read-only tools are exposed over MCP. A request for anything else is answered with a
    // refusal that explains the boundary, rather than being silently absent — an assistant that
    // cannot see why it was refused will invent a reason.
    if !crate::auth::READ_ONLY_ACTIONS.contains(&name) {
        return ok_response(
            id,
            json!({
                "isError": true,
                "content": [{
                    "type": "text",
                    "text": format!(
                        "'{name}' is not available over MCP. Only read-only tools are exposed \
                         here; actions that change the machine require the user's explicit \
                         authorization and are not reachable through this interface."
                    )
                }]
            }),
        );
    }

    let text = match name {
        "diagnose_network" => {
            let d = diagnosis::diagnose(&WindowsSource);
            serde_json::to_string_pretty(&d).unwrap_or_else(|_| "{}".into())
        }
        "get_network_stats" => {
            // v0.1 has no live session to measure; reporting an empty measurement is honest,
            // while fabricated numbers are exactly what this project refuses to do.
            json!({
                "note": "no live session in this version",
                "rtt_ms": null,
                "loss_permille": null,
                "path": "unknown"
            })
            .to_string()
        }
        "test_connection" => {
            let reachable = WindowsSource.outbound_udp_probe();
            json!({
                "outbound_udp": match reachable {
                    Some(true) => "reachable",
                    Some(false) => "blocked",
                    None => "unverified",
                }
            })
            .to_string()
        }
        _ => unreachable!("whitelist checked above"),
    };

    ok_response(id, json!({ "content": [{ "type": "text", "text": text }] }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialize_reports_identity_and_version() {
        let req = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} });
        let resp = handle(&req);
        assert_eq!(resp["result"]["serverInfo"]["name"], "nearlink");
        assert_eq!(resp["result"]["protocolVersion"], PROTOCOL_VERSION);
    }

    #[test]
    fn tools_list_contains_only_read_only_tools() {
        let req = json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" });
        let resp = handle(&req);
        let tools = resp["result"]["tools"].as_array().expect("tools");
        assert_eq!(tools.len(), 3);
        for tool in tools {
            let name = tool["name"].as_str().unwrap_or_default();
            assert!(
                crate::auth::READ_ONLY_ACTIONS.contains(&name),
                "mutating tool leaked into MCP: {name}"
            );
        }
    }

    #[test]
    fn privileged_tool_call_is_refused_with_an_explanation() {
        let req = json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": { "name": "add_firewall_rule", "arguments": {} }
        });
        let resp = handle(&req);
        assert_eq!(resp["result"]["isError"], true);
        let text = resp["result"]["content"][0]["text"].as_str().unwrap_or_default();
        assert!(text.contains("authorization"), "refusal must state why: {text}");
    }

    #[test]
    fn unknown_method_is_an_error_not_a_silence() {
        let req = json!({ "jsonrpc": "2.0", "id": 4, "method": "does/not/exist" });
        let resp = handle(&req);
        assert_eq!(resp["error"]["code"], -32601);
    }

    #[test]
    fn diagnose_tool_returns_parseable_json() {
        let req = json!({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": { "name": "diagnose_network", "arguments": {} }
        });
        let resp = handle(&req);
        let text = resp["result"]["content"][0]["text"].as_str().unwrap_or_default();
        let parsed: Value = serde_json::from_str(text).expect("diagnosis must be valid JSON");
        assert!(parsed.get("blockers").is_some());
        assert!(parsed.get("sampled_at").is_some());
    }
}
