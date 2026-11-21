# nearlink-fleet

One agent driving many machines over NearLink direct links. First slice of
[requirement 08](../../../需求/需求08-一对多Agent远程操作.md); tracked as
[task 29](../../../任务/任务29-机群扇出执行层.md).

**Status: S1–S3 plus an authenticated Agent/runtime adapter are implemented.**
The S4 harness exercises real signalling and encrypted links on loopback. Cross-machine
Windows/mobile-network acceptance remains pending. NearDesk now embeds the product adapter in
`nearDesk/libs/neardesk-agent`, with `--agent` CLI/user-process hooks and verified resumable downloads.
No daemon, no relay, no AI on the remote side.

## The shape

```
controller (source lives here)                   remote machines (no AI, no model)
┌──────────────────────────────┐                 ┌──────────────────────────┐
│ FleetHub                     │  NearLink P2P   │ Executor                 │
│  fan_out(["a","b","c"], req) │ ───────────────▶│  Backends (from Policy)  │
│  → FleetReport (per machine) │ ◀───────────────│   sys / fs / term        │
└──────────────────────────────┘   datagrams     └──────────────────────────┘
```

Each remote machine runs an **executor**: a dispatcher over the capability domains its policy
granted. It holds no model and needs no compute. The controller runs a **hub**: one request
fans out to N machines concurrently, and the result is a matrix with one row per machine.

A machine that is down, slow, or refuses appears as its own row (`timeout`, `unreachable`,
`remote_error` with a code). It never turns the batch into a single "failed".

## Host side

```rust
use nearlink_fleet::{Executor, Backends, Policy};

let policy = Policy::from_json_str(r#"{
    "sys":  {},
    "fs":   { "roots": ["D:/artifacts"], "max_read_bytes": 1048576 },
    "term": { "allow_programs": ["powershell"], "default_timeout_ms": 30000 }
}"#)?;
let executor = Executor::new(Backends::from_policy(&policy)?);

// In the link's receive loop:
for datagram in executor.handle(&inbound) {
    link.send(&datagram)?;
}
```

Default policy (`{}`) grants nothing. A granted `term` with an empty `allow_programs` refuses
every execution — the list is the dangerous part, and it starts empty on purpose.

## Controller side

```rust
use nearlink_fleet::{FleetHub, Request};
use std::sync::Arc;
use std::time::Duration;

let mut hub = FleetHub::new(4);
hub.add_peer("test-a", Arc::new(channel_a));  // Channel<Connection>
hub.add_peer("test-b", Arc::new(channel_b));

let snapshot = hub.snapshot(&["test-a".into(), "test-b".into()], Duration::from_secs(3));
println!("{}", snapshot.to_json());

let build = Request::new("term", "exec",
    serde_json::json!({ "program": "powershell", "args": ["-NoProfile", "-Command", "msbuild"] }));
let report = hub.fan_out(&["test-a".into(), "test-b".into()], &build, Duration::from_secs(120));
```

## What this layer does and does not repair

- Requests are repeated until answered; the executor answers a repeat from a bounded cache, so
  a retried command does not run twice.
- Responses larger than a datagram are fragmented and reassembled. Response bodies are capped
  at 256 KiB; artifacts and long logs belong to the file domain and the reliable stream
  (task 19-A), not here.
- One request in flight per peer. Concurrency is across peers.

## Real-link acceptance (run this before trusting the matrix)

`examples/fleet_pair.rs` is a three-role harness that exercises the real engine (UDP, handshake,
encryption) instead of an in-memory pipe:

```bash
cargo build --release --example fleet_pair -p nearlink-fleet
target/release/examples/fleet_pair host   --port 41000 --policy '{"sys":{}}' &
target/release/examples/fleet_pair silent --port 41001 &          # handshake, then never answers
target/release/examples/fleet_pair controller \
    --peer lan=127.0.0.1:41000 --peer silent=127.0.0.1:41001 --peer ghost=127.0.0.1:41009
```

Expected (measured on this machine, 2026-11-20): `ok 1 / timeout 1 / unreachable 1` — the live
peer answers `sys.info`, the silent peer times out at the deadline, the empty address is
unreachable, and none of the three hides the others. Engine log shows the path opening in
~3 ms; the matrix is what you are checking, not the latency.

## Rollouts (canary → waves)

`Rollout` runs a `Plan` through a `Deployer` (the product supplies signing, swapping and
verification; this layer only decides *when* to touch the next group):

```rust
let plan = Plan::new()
    .canary(vec!["test-a".into()])
    .wave(vec!["test-b".into(), "test-c".into()]);
let report = Rollout::new(deployer).with_concurrency(2).run(&plan);
assert!(report.completed() || report.failed().len() > 0);
```

A gate passes only when the machine **installed the artifact and reports running the new
version**. Installed-but-still-running-the-old (a helper swap that never completed) is a failure,
and the row keeps both versions. The first failed gate stops the rollout; unreached peers are
listed in `not_attempted`, so "we stopped" is never confused with "we never got there".

## Next (S4)

The authenticated host loop and Agent adapter are available below. Next run the Windows
two-machine acceptance: fan out to two peers, disconnect one, and verify that its row reports
`timeout` or `unreachable` while the other stays `ok`. The NearDesk product adapter now implements
client hooks and whole-file transfer. Native client packaging and field-network recovery still
require Windows/two-machine acceptance; loopback is not that evidence.

The embedding path uses `AuthorizedExecutor`: each paired controller key owns its own policy
and retry cache. The SDK captures the sender key with each packet and pins replies to that
key. The older `fleet_pair` address-only harness is for transport diagnostics, not deployment.

## Red lines

- Remote machines run no AI and no model.
- A capability that was not granted has no object in the process — it is impossible, not
  refused by a runtime check.
- Destructive capabilities are off by default.
- No relay, no new always-on service, no public port.

## Agent adapter and authenticated host loop

`agent::Agent` exposes MCP over stdio: `fleet_peers`, `fleet_snapshot`, `fleet_exec`,
`fleet_list_dir`, `fleet_file_stat`, and `fleet_read_file`. Every call names its target devices;
commands run on those devices. A nonzero command exit is reported as `command_failed`, even
when the transport succeeded. A transport timeout does not prove a command stopped: inspect
remote state before repeating an operation with side effects.

`runtime::ControllerConfig` connects lazily through the existing signalling service and checks
an independently paired device public key. `runtime::HostConfig` builds separate grants for
each controller key. An unknown controller cannot invoke any backend or reuse another
controller's cached answers. Identity is captured atomically with receive and checked atomically
with send, including when a peer reconnects while a command runs.

The executable below is an **embedding/acceptance harness**, not a newly installed daemon or a
completed NearDesk UI integration. It requires no model on the remote machine:

```bash
cargo build -p nearlink-fleet --example fleet_agent
fleet_agent identity-new controller.pk8  # prints only the public key; refuses overwrite
fleet_agent identity-new laptop.pk8
fleet_agent host laptop.json             # run on the remote host for an acceptance session
fleet_agent mcp controller.json          # launched locally by an MCP-compatible Agent
```

Store private identity files in the user's protected operational-data directory, outside Git.
Pair public keys explicitly; discovering a device ID is not authorization. Existing identities
can be inspected with `fleet_agent identity-show <private.pk8>` (public output only).

Example controller configuration (replace the example signalling address and public key):

```json
{
  "local_id": "desktop",
  "identity_file": "controller.pk8",
  "signaling_server": "127.0.0.1:21120",
  "peers": {
    "field-laptop": {"peer_id": "laptop", "public_key": "<paired laptop public key, 64 hex characters>"}
  }
}
```

Example host configuration, initially granting only system facts and reads of an existing log
folder. Terminal access requires a separately reviewed `term` policy with explicit program and
working-directory allowlists; it is not enabled by connecting the Agent:

```json
{
  "local_id": "laptop",
  "identity_file": "laptop.pk8",
  "signaling_server": "127.0.0.1:21120",
  "controllers": {
    "<paired controller public key, 64 hex characters>": {
      "sys": {},
      "fs": {"roots": ["D:/field-logs"], "max_read_bytes": 32768}
    }
  }
}
```

`fleet_read_file` returns bounded text (at most 32 KiB), explicitly retaining truncation and
non-UTF-8 indicators. It is useful for collector summaries and targeted log excerpts. Whole
log archives use the product adapter’s `fleet_download_file` and `fleet_collect_logs` tools.
Those reuse NearDesk’s existing reliable stream instead of the small-RPC retry mechanism. Native USB/serial/flash tools are not
advertised. On a field laptop, a separately authorized local collection program can use its
existing board SSH connection and write a summary into the granted log folder.

The local test `agent_loopback` runs a collector through the Agent interface, reads its output
back through the authenticated link, rejects a path outside the granted directory, and checks
that a missing device does not hide the working device. It isolates network records from the
product data directory. Passing it is not a Windows laptop or physical-board acceptance.

Terminal commands now run in an owned Unix process group or a Windows kill-on-close Job.
Windows children start suspended and are assigned to the Job before execution. Both timeout
and parent exit terminate descendants before output draining. Native Win11 acceptance is still
required; a killed host command never proves that a hardware operation itself has stopped.
