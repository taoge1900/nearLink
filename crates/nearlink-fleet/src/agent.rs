//! Agent-facing fleet tools over MCP stdio. Launching the adapter opens no network listener.

use crate::{FleetHub, PeerResult, Request};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{BufRead, Read, Write};
use std::sync::Arc;
use std::time::Duration;

const MAX_INPUT: u64 = 1024 * 1024;
const MAX_PEERS: usize = 32;
const MAX_LOG_BYTES: u64 = 32 * 1024; // JSON escaping can expand one byte to six.

/// Additional tools supplied by an embedding client, such as its reliable file transfer.
pub trait AgentTools: Send + Sync {
    /// MCP tool definitions advertised alongside the built-in fleet tools.
    fn definitions(&self) -> Vec<Value>;
    /// `None` means this extension does not own the named tool.
    fn call(&self, name: &str, args: &Value) -> Option<Result<Value, String>>;
}

/// A local MCP adapter over explicitly configured fleet peers.
pub struct Agent {
    hub: FleetHub,
    extension: Option<Arc<dyn AgentTools>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Targets {
    peers: Vec<String>,
    #[serde(default = "default_timeout")]
    timeout_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Execute {
    peers: Vec<String>,
    program: String,
    #[serde(default)]
    args: Vec<String>,
    cwd: Option<String>,
    #[serde(default = "default_timeout")]
    timeout_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileArgs {
    peers: Vec<String>,
    path: String,
    #[serde(default = "default_read")]
    max_bytes: u64,
    #[serde(default = "default_timeout")]
    timeout_ms: u64,
}

/// One job on one peer. The fleet tools are batch-shaped; a job is not.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JobArgs {
    peer: String,
    id: String,
    #[serde(default = "default_timeout")]
    timeout_ms: u64,
    #[serde(default)]
    stream: Option<String>,
    #[serde(default)]
    cursor: Option<u64>,
    #[serde(default)]
    max_bytes: Option<u64>,
}

/// The peer itself is the target.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerArgs {
    peer: String,
    #[serde(default = "default_timeout")]
    timeout_ms: u64,
}

fn default_timeout() -> u64 {
    30_000
}
fn default_read() -> u64 {
    MAX_LOG_BYTES
}

fn targets(peers: &[String], timeout_ms: u64) -> Result<Duration, String> {
    if peers.is_empty() || peers.len() > MAX_PEERS || peers.iter().any(|s| s.is_empty()) {
        return Err(format!(
            "peers must contain 1..{MAX_PEERS} explicit device names"
        ));
    }
    if !(100..=600_000).contains(&timeout_ms) {
        return Err("timeout_ms must be between 100 and 600000".into());
    }
    Ok(Duration::from_millis(timeout_ms))
}

fn tool_result(value: Value, error: bool) -> Value {
    json!({"isError": error, "content": [{"type": "text", "text": value.to_string()}]})
}

impl Agent {
    /// Constructs a tool adapter; callers own pairing and transport setup.
    pub fn new(hub: FleetHub) -> Self {
        Self {
            hub,
            extension: None,
        }
    }

    /// Attaches the embedding client's tools without changing the fleet protocol.
    pub fn with_tools(mut self, extension: Arc<dyn AgentTools>) -> Self {
        self.extension = Some(extension);
        self
    }

    /// Processes one JSON-RPC request. Notifications have no response.
    pub fn handle(&self, message: &Value) -> Option<Value> {
        let id = message.get("id").cloned().unwrap_or(Value::Null);
        if !message.is_object()
            || message.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
            || message.get("method").and_then(Value::as_str).is_none()
        {
            return Some(rpc_error(id, -32600, "invalid JSON-RPC request"));
        }
        if message.get("id").is_none() {
            return None;
        }
        let result = match message["method"].as_str().unwrap_or_default() {
            "initialize" => json!({
                "protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                "serverInfo": {"name": "nearlink-fleet", "version": env!("CARGO_PKG_VERSION")},
            }),
            "ping" => json!({}),
            "tools/list" => {
                let mut tools = definitions();
                if let Some(extension) = &self.extension {
                    tools.extend(extension.definitions());
                }
                json!({"tools": tools})
            }
            "tools/call" => {
                let params = &message["params"];
                let name = params["name"].as_str().unwrap_or_default();
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match self.call(name, args) {
                    Ok(result) => result,
                    Err(error) => tool_result(json!({"code": "bad_args", "message": error}), true),
                }
            }
            _ => return Some(rpc_error(id, -32601, "method not found")),
        };
        Some(json!({"jsonrpc":"2.0", "id":id, "result":result}))
    }

    /// Serves newline-delimited MCP until EOF. Stdout contains only protocol messages.
    pub fn serve(&self, mut input: impl BufRead, mut output: impl Write) -> std::io::Result<()> {
        loop {
            let mut bytes = Vec::new();
            if input
                .by_ref()
                .take(MAX_INPUT + 1)
                .read_until(b'\n', &mut bytes)?
                == 0
            {
                return Ok(());
            }
            if bytes.len() as u64 > MAX_INPUT {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "MCP request exceeds 1 MiB",
                ));
            }
            if bytes.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let reply = match serde_json::from_slice::<Value>(&bytes) {
                Ok(request) => self.handle(&request),
                Err(_) => Some(rpc_error(Value::Null, -32700, "invalid JSON")),
            };
            if let Some(reply) = reply {
                writeln!(output, "{reply}")?;
                output.flush()?;
            }
        }
    }

    fn call(&self, name: &str, args: Value) -> Result<Value, String> {
        if let Some(result) = self.extension.as_ref().and_then(|e| e.call(name, &args)) {
            return Ok(match result {
                Ok(value) => tool_result(value, false),
                Err(message) => {
                    tool_result(json!({"code":"operation_failed", "message":message}), true)
                }
            });
        }
        if name == "fleet_peers" {
            if args.as_object().map_or(true, |o| !o.is_empty()) {
                return Err("fleet_peers takes no arguments".into());
            }
            return Ok(tool_result(
                json!({"peers": self.hub.peers(), "connectivity": "not_probed"}),
                false,
            ));
        }
        if name == "fleet_exec_async" {
            let args: Execute = serde_json::from_value(args).map_err(|e| e.to_string())?;
            targets(&args.peers, args.timeout_ms)?;
            if args.program.is_empty() {
                return Err("program must not be empty".into());
            }
            let request = Request::new(
                "term",
                "submit",
                json!({
                    "program": args.program, "args": args.args, "cwd": args.cwd, "timeout_ms": args.timeout_ms,
                }),
            );
            // The body answers as soon as the job starts; the runtime lives in the request body.
            let report = self
                .hub
                .fan_out(&args.peers, &request, Duration::from_secs(60));
            let mut value = report.to_json();
            value["operation"] = json!({"domain": "term", "op": "submit"});
            value["completion_note"] = json!("A submitted job is not a completed command. Follow each job id with fleet_job_status and fleet_job_read (cursor-based); a transport timeout here does not prove the job did not start.");
            let failed = report.outcomes.iter().any(|row| !row.is_ok());
            return Ok(tool_result(value, failed));
        }
        if matches!(
            name,
            "fleet_job_status" | "fleet_job_read" | "fleet_job_cancel"
        ) {
            let args: JobArgs = serde_json::from_value(args).map_err(|e| e.to_string())?;
            if args.peer.is_empty() || args.id.is_empty() {
                return Err("peer and id must not be empty".into());
            }
            let timeout = targets(&[args.peer.clone()], args.timeout_ms)?;
            let (op, payload) = match name {
                "fleet_job_status" => ("job_status", json!({"id": args.id})),
                "fleet_job_cancel" => ("job_cancel", json!({"id": args.id})),
                _ => {
                    let stream = args.stream.as_deref().unwrap_or("stdout");
                    if !matches!(stream, "stdout" | "stderr") {
                        return Err("stream must be \"stdout\" or \"stderr\"".into());
                    }
                    let max_bytes = args.max_bytes.unwrap_or(MAX_LOG_BYTES);
                    if max_bytes == 0 || max_bytes > MAX_LOG_BYTES {
                        return Err(format!("max_bytes must be between 1 and {MAX_LOG_BYTES}"));
                    }
                    (
                        "job_read",
                        json!({
                            "id": args.id, "stream": stream,
                            "cursor": args.cursor.unwrap_or(0), "max_bytes": max_bytes,
                        }),
                    )
                }
            };
            let outcome =
                self.hub
                    .call_one(&args.peer, &Request::new("term", op, payload), timeout);
            let failed = !outcome.is_ok();
            let mut value = outcome.to_json();
            value["operation"] = json!({"domain": "term", "op": op});
            return Ok(tool_result(value, failed));
        }
        if name == "fleet_job_list" {
            let args: PeerArgs = serde_json::from_value(args).map_err(|e| e.to_string())?;
            if args.peer.is_empty() {
                return Err("peer must not be empty".into());
            }
            let timeout = targets(&[args.peer.clone()], args.timeout_ms)?;
            let outcome = self.hub.call_one(
                &args.peer,
                &Request::new("term", "job_list", Value::Null),
                timeout,
            );
            let failed = !outcome.is_ok();
            let mut value = outcome.to_json();
            value["operation"] = json!({"domain": "term", "op": "job_list"});
            return Ok(tool_result(value, failed));
        }
        let (peers, request, timeout, command) = match name {
            "fleet_snapshot" => {
                let args: Targets = serde_json::from_value(args).map_err(|e| e.to_string())?;
                let timeout = targets(&args.peers, args.timeout_ms)?;
                (
                    args.peers,
                    Request::new("sys", "info", Value::Null),
                    timeout,
                    false,
                )
            }
            "fleet_exec" => {
                let args: Execute = serde_json::from_value(args).map_err(|e| e.to_string())?;
                let timeout = targets(&args.peers, args.timeout_ms)?;
                if args.program.is_empty() {
                    return Err("program must not be empty".into());
                }
                let request = Request::new(
                    "term",
                    "exec",
                    json!({
                        "program": args.program, "args": args.args, "cwd": args.cwd, "timeout_ms": args.timeout_ms,
                    }),
                );
                (args.peers, request, timeout + Duration::from_secs(10), true)
            }
            "fleet_read_file" | "fleet_list_dir" | "fleet_file_stat" => {
                let args: FileArgs = serde_json::from_value(args).map_err(|e| e.to_string())?;
                let timeout = targets(&args.peers, args.timeout_ms)?;
                if args.path.is_empty() {
                    return Err("path must not be empty".into());
                }
                if args.max_bytes == 0 || args.max_bytes > MAX_LOG_BYTES {
                    return Err(format!("max_bytes must be between 1 and {MAX_LOG_BYTES}; larger logs use the file-transfer channel"));
                }
                let op = match name {
                    "fleet_read_file" => "read",
                    "fleet_list_dir" => "list",
                    _ => "stat",
                };
                let request = Request::new(
                    "fs",
                    op,
                    json!({"path": args.path, "max_bytes": args.max_bytes}),
                );
                (args.peers, request, timeout, false)
            }
            _ => return Err(format!("unknown fleet tool {name:?}")),
        };
        let report = self.hub.fan_out(&peers, &request, timeout);
        let failed = report.outcomes.iter().any(|row| match &row.result {
            PeerResult::Ok(data) if command => {
                data["timed_out"].as_bool() != Some(false) || data["exit_code"].as_i64() != Some(0)
            }
            PeerResult::Ok(_) => false,
            _ => true,
        });
        let mut value = report.to_json();
        value["operation"] = json!({"domain": request.domain, "op": request.op});
        if command {
            let mut counts = std::collections::BTreeMap::<String, usize>::new();
            let mut succeeded = 0;
            if let Some(rows) = value["outcomes"].as_array_mut() {
                for row in rows {
                    if row["status"] == "ok" {
                        if row["data"]["timed_out"] == true {
                            row["status"] = json!("command_timeout");
                        } else if row["data"]["exit_code"].as_i64() != Some(0) {
                            row["status"] = json!("command_failed");
                        }
                    }
                    let status = row["status"].as_str().unwrap_or("unknown").to_string();
                    succeeded += usize::from(status == "ok");
                    *counts.entry(status).or_default() += 1;
                }
            }
            value["counts"] = json!(counts);
            value["succeeded"] = json!(succeeded);
            value["failed"] = json!(report.outcomes.len() - succeeded);
            value["completion_note"] = json!("A transport timeout does not prove the command stopped. Inspect remote state before repeating a command with side effects.");
        }
        Ok(tool_result(value, failed))
    }
}

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc":"2.0", "id":id, "error":{"code":code,"message":message}})
}

fn definitions() -> Vec<Value> {
    let peers = json!({"type":"array","items":{"type":"string"},"minItems":1,"maxItems":MAX_PEERS});
    let timeout = json!({"type":"integer","minimum":100,"maximum":600000,"default":30000});
    let mut tools = vec![json!({
        "name":"fleet_peers", "description":"List configured remote devices. This does not claim they are online.",
        "inputSchema":{"type":"object","properties":{},"additionalProperties":false},
    })];
    for (name, description) in [
        ("fleet_snapshot", "Read OS and host information from the selected remote devices; failures remain per device."),
        ("fleet_exec", "Run an explicitly granted program on selected remote devices, not on the controller. Return exit codes and bounded output. A timeout leaves completion uncertain; do not blindly repeat side effects."),
        ("fleet_read_file", "Read up to 32 KiB of UTF-8 text from an authorized remote path. The result marks truncation or non-UTF-8 data; never treat it as a complete large log."),
        ("fleet_list_dir", "List an authorized directory on the selected remote devices."),
        ("fleet_file_stat", "Read size and metadata for an authorized remote file."),
    ] {
        let mut properties = json!({"peers":peers,"timeout_ms":timeout});
        let mut required = vec!["peers"];
        if name == "fleet_exec" {
            properties["program"] = json!({"type":"string","minLength":1});
            properties["args"] = json!({"type":"array","items":{"type":"string"}});
            properties["cwd"] = json!({"type":"string"});
            required.push("program");
        } else if name.starts_with("fleet_read") || name.starts_with("fleet_list") || name == "fleet_file_stat" {
            properties["path"] = json!({"type":"string","minLength":1});
            properties["max_bytes"] = json!({"type":"integer","minimum":1,"maximum":MAX_LOG_BYTES,"default":MAX_LOG_BYTES});
            required.push("path");
        }
        tools.push(json!({"name":name,"description":description,
            "inputSchema":{"type":"object","properties":properties,"required":required,"additionalProperties":false}}));
    }
    let peer = json!({"type":"string","minLength":1});
    let job = json!({"type":"string","minLength":1});
    tools.push(json!({
        "name":"fleet_exec_async",
        "description":"Start an explicitly granted program as a background job on selected devices and return job ids immediately. A submitted job is not a finished command: follow it with fleet_job_status and fleet_job_read. Same program allowlist as fleet_exec.",
        "inputSchema":{"type":"object","properties":{
            "peers":peers,"program":json!({"type":"string","minLength":1}),
            "args":json!({"type":"array","items":{"type":"string"}}),
            "cwd":json!({"type":"string"}),
            "timeout_ms":json!({"type":"integer","minimum":100,"maximum":3600000,"default":30000})
        },"required":["peers","program"],"additionalProperties":false},
    }));
    tools.push(json!({
        "name":"fleet_job_status",
        "description":"Report one job's state on one device: running/exited/timed_out/cancelled/failed, exit code, elapsed time, and each stream's byte window.",
        "inputSchema":{"type":"object","properties":{"peer":peer,"id":job,"timeout_ms":timeout},
            "required":["peer","id"],"additionalProperties":false},
    }));
    tools.push(json!({
        "name":"fleet_job_read",
        "description":"Read a job's output from a byte cursor (not 'the last N lines'). Pass the returned cursor back to get only new bytes. lost_before > 0 means the host dropped output you had not read yet; eof means the job finished and you have reached the end.",
        "inputSchema":{"type":"object","properties":{
            "peer":peer,"id":job,
            "stream":json!({"type":"string","enum":["stdout","stderr"],"default":"stdout"}),
            "cursor":json!({"type":"integer","minimum":0,"default":0}),
            "max_bytes":json!({"type":"integer","minimum":1,"maximum":MAX_LOG_BYTES,"default":MAX_LOG_BYTES}),
            "timeout_ms":timeout
        },"required":["peer","id"],"additionalProperties":false},
    }));
    tools.push(json!({
        "name":"fleet_job_cancel",
        "description":"Ask one device to stop a job's process tree. Returns immediately; confirm with fleet_job_status.",
        "inputSchema":{"type":"object","properties":{"peer":peer,"id":job,"timeout_ms":timeout},
            "required":["peer","id"],"additionalProperties":false},
    }));
    tools.push(json!({
        "name":"fleet_job_list",
        "description":"List the jobs one device currently remembers. Jobs live in the host process: after a host restart old ids are gone, which is reported honestly rather than as 'still running'.",
        "inputSchema":{"type":"object","properties":{"peer":peer,"timeout_ms":timeout},
            "required":["peer"],"additionalProperties":false},
    }));
    tools
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CallError, FleetLink, Response};
    use std::sync::Arc;

    struct FailedCommand;
    impl FleetLink for FailedCommand {
        fn call(&self, _: &Request, _: Duration) -> Result<Response, CallError> {
            Ok(Response::success(
                json!({"exit_code":7,"timed_out":false,"stderr":"collector failed"}),
            ))
        }
    }

    #[test]
    fn nonzero_command_exit_is_a_tool_failure_even_when_rpc_succeeded() {
        let mut hub = FleetHub::default();
        hub.add_peer("laptop", Arc::new(FailedCommand));
        let result = Agent::new(hub)
            .call(
                "fleet_exec",
                json!({"peers":["laptop"],"program":"collector"}),
            )
            .unwrap();
        assert_eq!(result["isError"], true);
        let report: Value =
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(report["outcomes"][0]["status"], "command_failed");
        assert_eq!(report["failed"], 1);
    }

    #[test]
    fn stdio_recovers_from_bad_json_and_never_answers_notifications() {
        let input = b"broken\n{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n";
        let mut output = Vec::new();
        Agent::new(FleetHub::default())
            .serve(&input[..], &mut output)
            .unwrap();
        let text = String::from_utf8(output).unwrap();
        let replies: Vec<Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(replies.len(), 2);
        assert_eq!(replies[0]["error"]["code"], -32700);
        assert_eq!(replies[1]["result"]["tools"].as_array().unwrap().len(), 11);
    }

    struct Recorder(Arc<std::sync::Mutex<Vec<Request>>>);
    impl FleetLink for Recorder {
        fn call(&self, request: &Request, _: Duration) -> Result<Response, CallError> {
            self.0.lock().unwrap().push(request.clone());
            Ok(Response::success(json!({
                "id": "job-1", "state": "running", "text": "", "cursor": 3,
                "lost_before": 0, "end": 3, "eof": false,
            })))
        }
    }

    #[test]
    fn async_exec_returns_job_ids_and_job_read_forwards_the_cursor() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut hub = FleetHub::default();
        hub.add_peer("laptop", Arc::new(Recorder(Arc::clone(&seen))));
        let agent = Agent::new(hub);

        let started = agent
            .call(
                "fleet_exec_async",
                json!({"peers":["laptop"],"program":"collector","timeout_ms":120000}),
            )
            .unwrap();
        assert_eq!(started["isError"], false);

        let read = agent
            .call(
                "fleet_job_read",
                json!({"peer":"laptop","id":"job-1","cursor":7}),
            )
            .unwrap();
        assert_eq!(read["isError"], false);

        let requests = seen.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(
            (requests[0].domain.as_str(), requests[0].op.as_str()),
            ("term", "submit")
        );
        assert_eq!(requests[0].args["timeout_ms"], 120000);
        assert_eq!(requests[1].op, "job_read");
        assert_eq!(requests[1].args["cursor"], 7);
        assert_eq!(requests[1].args["stream"], "stdout");
    }

    #[test]
    fn job_read_rejects_bad_arguments_before_contacting_a_peer() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut hub = FleetHub::default();
        hub.add_peer("laptop", Arc::new(Recorder(Arc::clone(&seen))));
        let agent = Agent::new(hub);
        assert!(agent
            .call(
                "fleet_job_read",
                json!({"peer":"laptop","id":"j","stream":"both"})
            )
            .is_err());
        assert!(agent
            .call(
                "fleet_job_read",
                json!({"peer":"laptop","id":"","cursor":0})
            )
            .is_err());
        assert!(agent
            .call("fleet_job_status", json!({"peer":"","id":"j"}))
            .is_err());
        assert!(seen.lock().unwrap().is_empty());
    }

    #[test]
    fn malformed_targets_and_oversize_log_reads_fail_before_any_connection() {
        let agent = Agent::new(FleetHub::default());
        assert!(agent
            .call("fleet_exec", json!({"peers":[],"program":"sh"}))
            .is_err());
        assert!(agent
            .call(
                "fleet_read_file",
                json!({"peers":["laptop"],"path":"/logs","max_bytes":65536})
            )
            .is_err());
        let listing = agent.call("fleet_peers", json!({})).unwrap();
        assert!(listing["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("not_probed"));
    }
}
