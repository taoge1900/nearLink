# nearlink-fleet

One agent driving many machines over NearLink direct links. First slice of
[requirement 08](../../../需求/需求08-一对多Agent远程操作.md); tracked as
[task 29](../../../任务/任务29-机群扇出执行层.md).

**Status: S1–S3 implemented and tested (57 tests); not yet wired to a real link (S4).**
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

Wire the real `nearlink_sdk::Connection` (`impl Datagram` is already provided) into a host loop
with identity and signalling, then run the two-machine acceptance: fan out to two peers, pull
one machine's network cable, and check that its row says `timeout` while the other stays `ok`.

**Known gap in this slice:** one executor has one policy, so every peer that can reach the link
gets the same grants. Per-peer authorization (peer identity → policy) is S4 work, not a design
decision — requirement 08 does not relax the authorization equation.

## Red lines

- Remote machines run no AI and no model.
- A capability that was not granted has no object in the process — it is impossible, not
  refused by a runtime check.
- Destructive capabilities are off by default.
- No relay, no new always-on service, no public port.
