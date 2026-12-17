//! Long-running commands as jobs, and their output as a cursored stream.
//!
//! `term.exec` answers a question that finishes ("run this, here is the output"). A test suite,
//! a build, or a flashing loop does not finish inside one response budget, and on a flaky link
//! the controller may drop the connection and come back. This module is the other half of the
//! terminal domain:
//!
//! - `term.submit` starts the same isolated process `exec` would, records it under an opaque
//!   job id, and returns immediately. No request is held open for the job's lifetime.
//! - `term.job_read` returns output **from a byte cursor**, not "the last N lines". A controller
//!   that reconnects asks for what came after the last cursor it saw; nothing is repeated and
//!   nothing is silently skipped. When the retention window has dropped bytes the reader had
//!   not yet seen, the answer says how many (`lost_before`) instead of pretending continuity.
//! - `term.job_status` / `term.job_cancel` / `term.job_list` are the rest of the lifecycle.
//!
//! ## Retention is a window, not a file
//!
//! Each stream keeps the last `max_output_bytes` (the same cap `exec` uses). Old bytes are
//! dropped, but **the byte counter never rewinds**, so cursors stay meaningful across drops.
//! Two consequences, both deliberate: a reader that fell behind learns it fell behind, and a
//! chatty job cannot exhaust the host's memory.
//!
//! ## What happens when the body is lost
//!
//! Jobs live in the executor's memory. If the host process dies, the job's process tree dies
//! with it (the Job Object is kill-on-close) and the job id becomes unknown. That is reported
//! as `not_found`, never as "still running".

use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::process::Child;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use super::process_tree::ProcessTree;
use crate::protocol::{code, RemoteError};

/// Ceiling on a single `job_read`, so one page cannot approach the response limit.
pub const MAX_READ_BYTES: usize = 32 * 1024;

/// Absolute ceiling on a submitted job's runtime, whatever the host config says.
pub const MAX_JOB_RUNTIME_MS: u64 = 60 * 60 * 1000;

/// How often the monitor re-checks a running child.
const POLL: Duration = Duration::from_millis(20);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Exited { code: Option<i32> },
    TimedOut,
    Cancelled,
    Failed,
}

#[derive(Default)]
enum State {
    #[default]
    Running,
    Finished(Outcome),
}

/// One retention window with absolute byte offsets.
///
/// `base` is the absolute offset of the oldest retained byte, `end` the absolute count of bytes
/// ever appended. `base == end` means nothing is retained (an empty stream, or a cap of zero).
struct StreamBuffer {
    data: VecDeque<u8>,
    base: u64,
    end: u64,
    cap: usize,
}

struct Chunk {
    text: String,
    utf8: bool,
    bytes: usize,
    cursor: u64,
    lost_before: u64,
    end: u64,
}

impl StreamBuffer {
    fn new(cap: usize) -> Self {
        Self {
            data: VecDeque::new(),
            base: 0,
            end: 0,
            cap,
        }
    }

    fn append(&mut self, bytes: &[u8]) {
        self.end += bytes.len() as u64;
        self.data.extend(bytes.iter().copied());
        if self.data.len() > self.cap {
            let drop = self.data.len() - self.cap;
            self.data.drain(..drop);
            self.base += drop as u64;
        }
    }

    /// Reads at most `max` bytes starting at `cursor`, clamping forward and reporting loss.
    fn read(&self, cursor: u64, max: usize) -> Chunk {
        let start = cursor.max(self.base);
        let lost_before = start.saturating_sub(cursor);
        if start >= self.end {
            return Chunk {
                text: String::new(),
                utf8: true,
                bytes: 0,
                cursor: start,
                lost_before,
                end: self.end,
            };
        }
        let take = ((self.end - start) as usize).min(max);
        let offset = (start - self.base) as usize;
        let bytes: Vec<u8> = self.data.range(offset..offset + take).copied().collect();
        let utf8 = std::str::from_utf8(&bytes).is_ok();
        Chunk {
            text: String::from_utf8_lossy(&bytes).into_owned(),
            utf8,
            bytes: take,
            cursor: start + take as u64,
            lost_before,
            end: self.end,
        }
    }

    fn window(&self) -> (u64, u64) {
        (self.base, self.end)
    }
}

/// A submitted command. Shared between the request handlers and the monitor thread.
pub(super) struct Job {
    id: String,
    started_ms: u64,
    started: Instant,
    deadline: Instant,
    cancel: AtomicBool,
    state: Mutex<State>,
    stdout: Mutex<StreamBuffer>,
    stderr: Mutex<StreamBuffer>,
}

impl Job {
    fn finished(&self) -> bool {
        matches!(*self.state.lock().unwrap(), State::Finished(_))
    }

    fn status_json(&self) -> Value {
        let state = self.state.lock().unwrap();
        let (stdout_base, stdout_end) = self.stdout.lock().unwrap().window();
        let (stderr_base, stderr_end) = self.stderr.lock().unwrap().window();
        let (state_name, exit_code, timed_out, cancelled) = match &*state {
            State::Running => ("running", Value::Null, false, false),
            State::Finished(Outcome::Exited { code: Some(c) }) => {
                ("exited", json!(c), false, false)
            }
            State::Finished(Outcome::Exited { code: None }) => {
                ("exited", Value::Null, false, false)
            }
            State::Finished(Outcome::TimedOut) => ("timed_out", Value::Null, true, false),
            State::Finished(Outcome::Cancelled) => ("cancelled", Value::Null, false, true),
            State::Finished(Outcome::Failed) => ("failed", Value::Null, false, false),
        };
        json!({
            "id": self.id,
            "state": state_name,
            "exit_code": exit_code,
            "timed_out": timed_out,
            "cancelled": cancelled,
            "started_ms": self.started_ms,
            "elapsed_ms": self.started.elapsed().as_millis() as u64,
            "stdout": {"window_start": stdout_base, "end": stdout_end},
            "stderr": {"window_start": stderr_base, "end": stderr_end},
        })
    }
}

/// The executor's job table: bounded, oldest finished entries evicted first.
pub(super) struct JobTable {
    map: HashMap<String, Arc<Job>>,
    order: VecDeque<String>,
    capacity: usize,
}

impl JobTable {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            capacity: capacity.max(1),
        }
    }

    /// Makes room for one more job, evicting finished entries oldest-first.
    fn reserve(&mut self) -> Result<(), RemoteError> {
        if self.map.len() < self.capacity {
            return Ok(());
        }
        let victim = self
            .order
            .iter()
            .find(|id| self.map.get(*id).is_some_and(|job| job.finished()))
            .cloned();
        match victim {
            Some(id) => {
                self.map.remove(&id);
                self.order.retain(|kept| *kept != id);
                Ok(())
            }
            None => Err(RemoteError::new(
                code::RESOURCE_EXHAUSTED,
                format!(
                    "all {} job slots are running; cancel one or wait for a job to finish",
                    self.capacity
                ),
            )),
        }
    }

    fn insert(&mut self, job: Arc<Job>) {
        self.order.push_back(job.id.clone());
        self.map.insert(job.id.clone(), job);
    }

    pub(super) fn get(&self, id: &str) -> Result<Arc<Job>, RemoteError> {
        self.map.get(id).cloned().ok_or_else(|| {
            RemoteError::new(
                code::NOT_FOUND,
                format!(
                    "job {id:?} is not known on this host (never submitted here, or the host restarted)"
                ),
            )
        })
    }

    pub(super) fn list_json(&self) -> Value {
        json!({
            "jobs": self.order.iter()
                .filter_map(|id| self.map.get(id))
                .map(|job| job.status_json())
                .collect::<Vec<_>>()
        })
    }

    /// Asks every running job to stop; called when the executor is dropped.
    pub(super) fn cancel_all(&self) {
        for job in self.map.values() {
            job.cancel.store(true, Ordering::SeqCst);
        }
    }

    /// Registers a job and starts its monitor. See [`start`].
    ///
    /// On a full table the child is stopped before returning: the caller handed ownership
    /// here, so this is the only place that can guarantee no orphan is left behind.
    pub(super) fn spawn(
        &mut self,
        runtime_ms: u64,
        output_cap: usize,
        tree: ProcessTree,
        child: Child,
    ) -> Result<String, RemoteError> {
        if let Err(error) = self.reserve() {
            let mut tree = tree;
            let mut child = child;
            let _ = tree.terminate();
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        let job = Arc::new(Job {
            id: new_id(),
            started_ms: now_ms(),
            started: Instant::now(),
            deadline: Instant::now() + Duration::from_millis(runtime_ms),
            cancel: AtomicBool::new(false),
            state: Mutex::new(State::Running),
            stdout: Mutex::new(StreamBuffer::new(output_cap)),
            stderr: Mutex::new(StreamBuffer::new(output_cap)),
        });
        let id = job.id.clone();
        start(Arc::clone(&job), tree, child)?;
        self.insert(job);
        Ok(id)
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn new_id() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Takes the pipes, starts the drains and the monitor, and returns without waiting.
///
/// `child` must already be spawned with piped stdout/stderr and attached to `tree`; both move
/// into the monitor thread. Nothing here waits for exit — that is the point of a job.
fn start(job: Arc<Job>, mut tree: ProcessTree, mut child: Child) -> Result<(), RemoteError> {
    let (stdout, stderr) = match (child.stdout.take(), child.stderr.take()) {
        (Some(stdout), Some(stderr)) => (stdout, stderr),
        _ => {
            let _ = tree.terminate();
            let _ = child.kill();
            let _ = child.wait();
            return Err(RemoteError::new(code::IO, "stdout/stderr pipe missing"));
        }
    };

    let out_handle = {
        let job = Arc::clone(&job);
        std::thread::spawn(move || drain(stdout, &job.stdout))
    };
    let err_handle = {
        let job = Arc::clone(&job);
        std::thread::spawn(move || drain(stderr, &job.stderr))
    };

    std::thread::spawn(move || {
        let outcome = loop {
            if job.cancel.load(Ordering::SeqCst) {
                let _ = tree.terminate();
                let _ = child.kill();
                let _ = child.wait();
                break Outcome::Cancelled;
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    break Outcome::Exited {
                        code: status.code(),
                    }
                }
                Ok(None) => {}
                Err(_) => {
                    let _ = tree.terminate();
                    let _ = child.kill();
                    let _ = child.wait();
                    break Outcome::Failed;
                }
            }
            if Instant::now() >= job.deadline {
                let _ = tree.terminate();
                let _ = child.kill();
                let _ = child.wait();
                break Outcome::TimedOut;
            }
            std::thread::sleep(POLL);
        };
        // Descendants may still hold the pipes; stopping the tree lets the drains finish.
        let _ = tree.terminate();
        let _ = out_handle.join();
        let _ = err_handle.join();
        *job.state.lock().unwrap() = State::Finished(outcome);
    });
    Ok(())
}

fn drain(mut reader: impl Read, stream: &Mutex<StreamBuffer>) {
    let mut buffer = [0u8; 8192];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => stream.lock().unwrap().append(&buffer[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

impl Job {
    pub(super) fn request_cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }

    pub(super) fn status(&self) -> Value {
        self.status_json()
    }

    pub(super) fn read(&self, stream: &str, cursor: u64, max: usize) -> Result<Value, RemoteError> {
        let buffer = match stream {
            "stdout" => &self.stdout,
            "stderr" => &self.stderr,
            other => {
                return Err(RemoteError::new(
                    code::BAD_ARGS,
                    format!("stream must be \"stdout\" or \"stderr\", not {other:?}"),
                ))
            }
        };
        let chunk = buffer.lock().unwrap().read(cursor, max.min(MAX_READ_BYTES));
        let finished = self.finished();
        Ok(json!({
            "id": self.id,
            "stream": stream,
            "text": chunk.text,
            "utf8": chunk.utf8,
            "bytes": chunk.bytes,
            "cursor": chunk.cursor,
            "lost_before": chunk.lost_before,
            "end": chunk.end,
            "eof": finished && chunk.cursor >= chunk.end,
            "state": if finished { "finished" } else { "running" },
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn buffer(cap: usize, bytes: &[u8]) -> StreamBuffer {
        let mut stream = StreamBuffer::new(cap);
        stream.append(bytes);
        stream
    }

    #[test]
    fn cursors_are_absolute_and_survive_the_retention_window() {
        let stream = buffer(4, b"abcdefgh");
        // Window holds "efgh"; reading from 0 loses the first four bytes and says so.
        let chunk = stream.read(0, 64);
        assert_eq!(chunk.text, "efgh");
        assert_eq!(chunk.lost_before, 4);
        assert_eq!((chunk.cursor, chunk.end), (8, 8));
        // Reading from the live edge returns nothing new without pretending to lose data.
        let idle = stream.read(8, 64);
        assert_eq!((idle.text.as_str(), idle.lost_before), ("", 0));
    }

    #[test]
    fn paging_never_repeats_or_skips_bytes() {
        // ASCII only: `text` is lossy for invalid UTF-8, and this test is about cursors.
        let data: Vec<u8> = (0..=127u8).cycle().take(1000).collect();
        let stream = buffer(4096, &data);
        let mut cursor = 0;
        let mut seen = Vec::new();
        loop {
            let chunk = stream.read(cursor, 97);
            seen.extend_from_slice(chunk.text.as_bytes());
            cursor = chunk.cursor;
            if cursor >= chunk.end {
                break;
            }
        }
        assert_eq!(seen, data);
    }

    #[test]
    fn a_zero_cap_retains_nothing_but_still_counts() {
        let stream = buffer(0, b"xyz");
        let chunk = stream.read(0, 64);
        assert_eq!(chunk.text, "");
        assert_eq!(chunk.lost_before, 3);
        assert_eq!(chunk.end, 3);
    }
}
