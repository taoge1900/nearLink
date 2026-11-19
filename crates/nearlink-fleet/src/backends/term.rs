//! `term` — program execution from an explicit allowlist.
//!
//! ## What "allowlist" means here, precisely
//!
//! The `program` argument must match an entry of `allow_programs` **exactly** (case-insensitively
//! on Windows, where the filesystem is). There is no shell: arguments are passed to the program
//! as separate argv entries, so `; rm -rf /` in an argument is an argument, not a command. The
//! allowlist can contain an absolute path or a bare name; a bare name is resolved by the OS,
//! which is precisely why adding one is a decision the host owner makes deliberately.
//!
//! A host that grants `term` but leaves `allow_programs` empty can be connected to and every
//! execution is refused. That is the default, and it is intentional: the dangerous part of this
//! domain is not the RPC plumbing, it is the list.
//!
//! ## Timeouts kill, and output is drained while capping
//!
//! A child that outlives its deadline is killed. On Windows `kill` calls `TerminateProcess` on
//! the direct child only: a command that spawned a grandchild (`cmd /C ping` leaves `ping.exe`
//! running) keeps the inherited output pipes open, so the drain threads stay alive until the
//! grandchild exits and the response arrives after the deadline. Fixing that needs a job
//! object; stating it is what this comment can do without a Windows-specific dependency.
//!
//! Both pipes are read by drain threads that keep reading after the cap is reached: stopping
//! the read would block a chatty child on a full pipe and turn "output was too long" into "the
//! command hung".

use crate::backend::unsupported_op;
use crate::grants::TermConfig;
use crate::protocol::{code, RemoteError};
use serde_json::{json, Value};
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Hard ceiling on a single execution, regardless of what the request asks for.
pub const MAX_EXEC_TIMEOUT_MS: u64 = 10 * 60 * 1000;

/// The `term` domain.
pub struct TermBackend {
    config: TermConfig,
    cwd_roots: Vec<PathBuf>,
}

impl TermBackend {
    /// Builds the domain, canonicalizing the working-directory roots.
    pub fn new(config: TermConfig) -> Result<Self, String> {
        let mut cwd_roots = Vec::with_capacity(config.cwd_roots.len());
        for root in &config.cwd_roots {
            let canonical = std::fs::canonicalize(root)
                .map_err(|e| format!("term cwd root {} is unusable: {e}", root.display()))?;
            cwd_roots.push(canonical);
        }
        Ok(Self {
            config,
            cwd_roots,
        })
    }

    fn allowed(&self, program: &str) -> bool {
        self.config.allow_programs.iter().any(|allowed| {
            if cfg!(windows) {
                allowed.eq_ignore_ascii_case(program)
            } else {
                allowed == program
            }
        })
    }

    fn resolve_cwd(&self, args: &Value) -> Result<Option<PathBuf>, RemoteError> {
        let Some(requested) = args.get("cwd") else {
            return Ok(None);
        };
        if requested.is_null() {
            return Ok(None);
        }
        let requested = requested
            .as_str()
            .ok_or_else(|| RemoteError::new(code::BAD_ARGS, "cwd must be a string"))?;
        let path = PathBuf::from(requested);
        let canonical = std::fs::canonicalize(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                RemoteError::new(code::NOT_FOUND, format!("{}: not found", path.display()))
            } else {
                RemoteError::new(code::IO, format!("{}: {e}", path.display()))
            }
        })?;
        if !self.cwd_roots.iter().any(|root| canonical.starts_with(root)) {
            return Err(RemoteError::new(
                code::FORBIDDEN,
                format!(
                    "{} is outside the working directories this host granted",
                    canonical.display()
                ),
            ));
        }
        Ok(Some(canonical))
    }

    fn exec(&self, args: &Value) -> Result<Value, RemoteError> {
        let program = args
            .get("program")
            .and_then(Value::as_str)
            .ok_or_else(|| RemoteError::new(code::BAD_ARGS, "expected {\"program\": \"<name>\"}"))?;
        if !self.allowed(program) {
            return Err(RemoteError::new(
                code::FORBIDDEN,
                format!("{program:?} is not on this host's program allowlist"),
            ));
        }
        let argv = match args.get("args") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => items
                .iter()
                .map(|item| {
                    item.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| RemoteError::new(code::BAD_ARGS, "args must be strings"))
                })
                .collect::<Result<Vec<_>, _>>()?,
            Some(_) => return Err(RemoteError::new(code::BAD_ARGS, "args must be an array")),
        };
        let cwd = self.resolve_cwd(args)?;
        let timeout_ms = args
            .get("timeout_ms")
            .and_then(Value::as_u64)
            .unwrap_or(self.config.default_timeout_ms)
            .clamp(1, MAX_EXEC_TIMEOUT_MS);

        let mut command = Command::new(program);
        command
            .args(&argv)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(cwd) = &cwd {
            command.current_dir(cwd);
        }
        let mut child = command.spawn().map_err(|e| {
            RemoteError::new(code::IO, format!("could not start {program:?}: {e}"))
        })?;

        let cap = self.config.max_output_bytes;
        let stdout = child.stdout.take().expect("stdout is piped");
        let stderr = child.stderr.take().expect("stderr is piped");
        let stdout_handle = std::thread::spawn(move || drain_capped(stdout, cap));
        let stderr_handle = std::thread::spawn(move || drain_capped(stderr, cap));

        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let mut timed_out = false;
        let exit_code = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status.code(),
                Ok(None) => {}
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(RemoteError::new(code::IO, format!("waiting on child failed: {e}")));
                }
            }
            if Instant::now() >= deadline {
                timed_out = true;
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            std::thread::sleep(Duration::from_millis(20));
        };

        let (stdout_bytes, stdout_total) = stdout_handle.join().unwrap_or_default();
        let (stderr_bytes, stderr_total) = stderr_handle.join().unwrap_or_default();

        Ok(json!({
            "program": program,
            "exit_code": exit_code,
            "timed_out": timed_out,
            "stdout": String::from_utf8_lossy(&stdout_bytes),
            "stderr": String::from_utf8_lossy(&stderr_bytes),
            "stdout_bytes": stdout_total,
            "stderr_bytes": stderr_total,
            "stdout_truncated": stdout_total > stdout_bytes.len() as u64,
            "stderr_truncated": stderr_total > stderr_bytes.len() as u64,
        }))
    }
}

/// Reads a pipe to the end, keeping at most `cap` bytes and counting the rest.
fn drain_capped(mut reader: impl Read, cap: usize) -> (Vec<u8>, u64) {
    let mut kept = Vec::new();
    let mut total: u64 = 0;
    let mut buffer = [0u8; 8192];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                total += n as u64;
                if kept.len() < cap {
                    let take = usize::min(cap - kept.len(), n);
                    kept.extend_from_slice(&buffer[..take]);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (kept, total)
}

impl crate::backend::Backend for TermBackend {
    fn handle(&self, op: &str, args: &Value) -> Result<Value, RemoteError> {
        match op {
            "exec" => self.exec(args),
            other => Err(unsupported_op("term", other, &["exec"])),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Backend;
    use crate::grants::TermConfig;

    fn backend(programs: Vec<String>, max_output_bytes: usize) -> TermBackend {
        TermBackend::new(TermConfig {
            allow_programs: programs,
            cwd_roots: Vec::new(),
            default_timeout_ms: 5_000,
            max_output_bytes,
        })
        .unwrap()
    }

    #[cfg(windows)]
    fn echo() -> (&'static str, Vec<String>) {
        ("cmd", vec!["/C".into(), "echo hello".into()])
    }

    #[cfg(not(windows))]
    fn echo() -> (&'static str, Vec<String>) {
        ("/bin/echo", vec!["hello".into()])
    }

    #[test]
    fn an_empty_allowlist_refuses_everything() {
        let backend = backend(Vec::new(), 1024);
        let err = backend
            .handle("exec", &json!({ "program": "echo", "args": [] }))
            .unwrap_err();
        assert_eq!(err.code, code::FORBIDDEN);
    }

    #[test]
    fn an_allowlisted_program_runs_and_returns_output() {
        let (program, argv) = echo();
        let backend = backend(vec![program.to_string()], 4096);
        let result = backend
            .handle("exec", &json!({ "program": program, "args": argv }))
            .unwrap();
        assert_eq!(result["exit_code"], 0);
        assert_eq!(result["timed_out"], false);
        assert!(result["stdout"].as_str().unwrap().contains("hello"));
    }

    #[test]
    fn a_program_outside_the_allowlist_is_refused_by_name() {
        let backend = backend(vec!["something-else".to_string()], 1024);
        let err = backend
            .handle("exec", &json!({ "program": "cmd.exe" }))
            .unwrap_err();
        assert_eq!(err.code, code::FORBIDDEN);
        assert!(err.message.contains("allowlist"));
    }

    #[test]
    fn a_cwd_outside_the_granted_roots_is_refused() {
        let backend = backend(Vec::new(), 1024);
        let dir = std::env::temp_dir();
        let err = backend
            .handle("exec", &json!({ "program": "echo", "cwd": dir.to_string_lossy() }))
            .unwrap_err();
        assert_eq!(err.code, code::FORBIDDEN);
    }

    #[test]
    fn a_long_running_program_is_killed_at_the_deadline() {
        // The program must not spawn a grandchild: `kill` reaches the direct child, so a
        // grandchild holding the output pipe keeps the drain threads alive past the deadline
        // (see the module docs). PowerShell sleeps in-process; `cmd /C ping` does not.
        #[cfg(windows)]
        let (program, argv) = (
            "powershell",
            vec![
                "-NoProfile".to_string(),
                "-Command".to_string(),
                "Start-Sleep -Seconds 20".to_string(),
            ],
        );
        #[cfg(not(windows))]
        let (program, argv) = ("/bin/sleep", vec!["5".to_string()]);

        let backend = backend(vec![program.to_string()], 4096);
        let started = Instant::now();
        let result = backend
            .handle(
                "exec",
                &json!({ "program": program, "args": argv, "timeout_ms": 300 }),
            )
            .unwrap();
        assert_eq!(result["timed_out"], true);
        assert!(started.elapsed() < Duration::from_secs(4));
    }

    #[test]
    fn drain_capped_keeps_the_head_and_counts_everything() {
        let (kept, total) = drain_capped(std::io::Cursor::new(vec![b'x'; 10_000]), 100);
        assert_eq!(kept.len(), 100);
        assert_eq!(total, 10_000);
    }

    #[test]
    fn drain_capped_with_no_cap_still_counts() {
        let (kept, total) = drain_capped(std::io::Cursor::new(vec![b'y'; 17]), 0);
        assert!(kept.is_empty());
        assert_eq!(total, 17);
    }
}
