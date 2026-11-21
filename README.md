<p align="center">
  <img src="assets/logo.svg" alt="NearLink" width="440">
</p>

# NEARLINK

**The Open-Source Network Engine for NearDesk. Open Core, Closed Heart.**

> 品牌资产在 [`assets/`](assets/)：主标、暗底主标、方形图标。**直接参照 NearDesk 的设计**——
> 同一套几何、同一套三色、同一处青色落点，唯一差别是右砖那个词（`Desk` → `Link`）。
> 规格与再生成方式见 `nearDesk/res/brand/README.md`。

> ⚠️ **Download only from the official GitHub Releases page.** Builds published anywhere else
> are not ours and cannot be vouched for.

NearLink attempts direct connections for applications and AI agents, diagnoses failures, and
records which techniques work in a given environment. Reachability and stability must be measured
on the actual endpoint pair; the engine cannot guarantee a path through every network.

NearLink is a peer-to-peer connectivity engine built for the networks people actually have:
carrier firewalls, CGNAT, routers that half-support IPv6, offices with locked-down egress. It is
a *Tailscale alternative for AI* in the narrow sense that matters here: it exists to connect an
AI Agent to the private data and edge hardware it needs to act on, at low latency, without the
data passing a third party.

**Keywords:** AI Agent networking · Network Optimization · P2P · direct connection ·
Tailscale alternative for AI · remote desktop transport

## What it is

NearLink is the connection layer underneath [NearDesk](https://github.com/taoge1900/nearDesk)
(the remote-desktop product). It was extracted into its own component because the network layer
is the dirtiest, least controllable part of any remote-access product — so it gets isolated
behind a small API and made reusable.

The workspace contains an engine, an SDK, signaling, strategy and composition components, and
local Agent tools. The product boundary remains two clients plus one signaling server; these
libraries do not imply a fourth required daemon on the user's machine.

The SDK owns candidate attempts, link state and recovery. Its plugin surface supports composing
connection techniques. **Current integration gap:** nearDesk's `nearlink_transport` calls the
engine's `Link` directly, so the SDK's strategy and record path is not yet the client's connection
path. Product wiring is tracked in task 23; see the
[architecture review](../nearDesk/docs/architecture-review-2026-10-08.md).

It does **not** care what flows through the link — screen pixels, an agent's tool-call log, an
SSH session, a file. It builds the fastest, most stable pipe it can between A and B, and gets out
of the way.

## What it is not

- **Not a VPN or a virtual network.** There is no address space to manage and no routes to
  configure. You ask for a link to a peer; you get a link to that peer.
- **No relay service or relay fallback.** The product policy is signaling plus direct traffic;
  a failed direct attempt must be reported as a failure. The inherited nearDesk relay paths still
  require removal or enforcement of this policy; their presence is an implementation gap, not
  permission to relax the product requirement.
- **Not a replacement for the internet.** NearLink cannot create bandwidth or lower the physical
  round-trip time, and it will not modify your router, your optical modem, or your system
  routing to work around a policy an administrator set deliberately.

## Everything is a plugin

Within the SDK's technique registry, UDP punching is registered through the same plugin path as
other techniques. This exercises composition and removal for the default techniques too.
It does not describe every caller of the engine: nearDesk's direct `Link` integration is the
exception described above and still needs to be connected to that strategy path.

The reason is not architectural fashion. Network conditions are a fragmented jungle — carriers
change policy, optical modems get new firmware, a campus firewall that passed traffic last term
now drops it. No single algorithm covers that, so **the ability to add, test, retire and re-add
techniques is the mechanism by which this engine improves at all**.

| Stage | What a plugin does |
|---|---|
| Recognise | `fingerprint(env)` — "this network looks like one I work on" |
| Offer | `candidates(env)` — places this technique believes the peer can be reached |
| Try | `punch(ctx)` — actually attempt it |
| Learn | `on_success` / `on_failure` — so the registry keeps what works |

The registry is the only non-plugin part: it decides what runs, runs it concurrently, and keeps
score. Retiring is **consecutive-failure based** — a technique that works sometimes is conditional,
not broken, and retiring on a total-failure ratio would remove exactly the plugins written for
difficult networks. A plugin that has never run is never retired: zero samples is not evidence.

**Sandboxing is in the types, not in the rules.** A plugin gets a socket carrying an **allow-list**
of destinations (the candidates the registry is willing to have probed), and there is no API for
reaching anywhere else. No filesystem access exists to abuse. And a plugin cannot mark a link
established — the handshake is not pluggable, so a hostile plugin can waste an attempt but cannot
hand a session to the wrong peer.

The gap, stated rather than implied: this is an in-process ABI, so a plugin is trusted code with
the process's privileges. The blueprint's destination — signature verification plus a WASM sandbox
— is not implemented; the ABI is shaped to survive that move (no borrowed references escape a
call, outcomes are plain data).

## What this program is made of is data

The plugin ABI makes *a technique* interchangeable. It does not, by itself, make the program's
**composition** dynamic: which techniques exist, what they register into, and what happens when one
is taken away were still facts of the source. `crates/nearlink-context` closes that gap — a small,
zero-dependency kernel built on two mechanisms from [Cordis](https://github.com/cordiverse/cordis)
(the framework under DeepSeek's `dsh` harness):

| Mechanism | What it means here |
|---|---|
| **Registrations are reversible effects** | Nothing contributes by mutating a static. Every contribution goes through `Context::effect`, which hands back a `Disposer`; a scope keeps the ledger and unwinds it **newest first**. Unloading a plugin is *complete*, not "we stopped calling it" — the socket, the registry entry and the listener all go back |
| **Dependencies are declared, and activation reacts** | A plugin states what it needs (`Plugin::needs`). Until a service exists it is *mounted but pending*; when the last one appears it activates; when one disappears it deactivates **and its effects unwind**; when the service returns, so does it. Boot order is expressed as requirements instead of by hand |
| **No privileged core** | `route-probe` and `udp-punch` are entries in a catalogue, mounted through the same `mount` as anything else. `builtin_plugins()` was deleted rather than kept: a second answer to "what techniques does this build have" is a second answer that drifts |

A composition is a file:

```json
{ "version": 1, "mount": ["techniques", "records", "udp-punch"] }
```

Absent means the built-in set; an empty list means *nothing*, which is deliberately different from
absent. A name that cannot be built is refused **with the list of what this build has**, one bad name
does not abandon the others, and a file that cannot be read is reported and the built-ins used —
refusing to connect because a JSON file has a trailing comma would trade a diagnostic for an outage,
and silently ignoring the file would leave its author believing it took effect.

### What is not a plugin, and why that is the point

Encryption, the handshake, the link state machine and the authorization path. Not because the list
says so — because **the catalogue has no factory for them**. `lookup("handshake")` returns `None`,
and a composition naming it is refused with the reason rather than with "unknown plugin". The test
that keeps it that way asserts all four by name, so adding one to the catalogue fails in the same
change that does it. A composition that could swap the handshake could hand a session to whoever
answered; one that could mount an authorization provider could decide for itself whether the user was
asked. Those are not configuration.

The same boundary, on the other side of the seam, is in nearDesk: its transport registry stores
descriptions and availability decisions and **never constructs a session**.

## Being a plugin is not the same as getting better

The blueprint's promise is not that NearLink ships good techniques. It is that the techniques keep
improving: new ones get invented, useful ones get installed, dead ones get pulled out, and the
direct-connection rate keeps climbing. A plugin ABI delivers the first half of that sentence and
none of the second — a plugin system whose numbers and rules can only be changed by editing source
and shipping a binary does not evolve, it just has a nicer shape while staying equally frozen. The
missing half is `crates/nearlink-strategy`, and it borrows two ideas from
[Cordis](https://github.com/cordiverse/cordis), the plugin framework under DeepSeek's `dsh`
harness, whose design is described in *A Programming Paradigm for Spatiotemporal Composability*:

| Property | What it means here |
|---|---|
| **Everything is a parameter, not a constant** | The punch cadence, the STUN timeout, the connection budget, the failure count that retires a technique — these are validated fields a deployment sets, not `const`s it recompiles. Protocol constants and security invariants stay fixed: `§`"what a plugin cannot change" is not flexibility, it is a way to break the protocol while appearing to be configuration |
| **Temporal composability** | Every applied change records the values it replaced. Undoing it is arithmetic — `Journal::rollback_last` — rather than a second decision by someone reconstructing what the values used to be. An experiment whose failure cannot be undone is not an experiment |
| **Spatial composability** | An adaptation carries the environment it applies to, and a technique declares the environments it is willing to be tried in (`PunchPlugin::fingerprint`). A rule written for a campus network stops applying when the laptop goes home, and an IPv6-only technique declines an IPv4-only network instead of failing at it and collecting a record |

What the mechanism is for, in one picture:

```text
  attempt ─▶ record (environment → technique → outcome) ─▶ persisted, survives restart
                   │                                                   │
                   ▼                                                   ▼
           adaptation written by the agent               knowledge aggregated off-machine
                   │                                                   │
                   └──────────▶ next attempt, tuned ◀─────────────────┘
```

The files are ordinary JSON under the product's data directory, because the promise is that the
program can be adjusted by the agent in its environment — and an adjustment an agent makes by
writing a file is one a human can read, diff, copy to another machine and delete. An adaptation
that only exists inside a database nobody can open is not inspectable, and the blueprint's rule is
that a change leaves a trace: **who changed it, why, until when, and how to undo it.**

Three requirements the blueprint sets for the mechanism, and where each lives:

| Required | Where |
|---|---|
| 可验证 (verifiable) | `Journal::verify` compares outcomes observed *after* a change against the record taken before it, and answers `improved` / `no change` / `worse` / `unknown` — `unknown` when too few attempts have happened to say anything |
| 可回滚 (reversible) | `Journal::rollback_last` / `rollback`, from the inverse stored at the moment of applying |
| 可上报 (reportable) | `Why` and `Provenance` are enums, not strings. A change's reason is vocabulary rather than prose, so there is no field free text could arrive in |

## The boundary, as code rather than as a promise

This crate can change **how the program tries**. It cannot change **what the program reports,
whether it asks for permission, or who it is allowed to talk to**: those live in the signalling,
authorization and privacy layers, and no file this layer reads reaches them. That is not a rule a
plugin is asked to follow — it is the absence of a code path. The adapter's action whitelist did
not move when this was added, and `diagnose_network` reports the strategy state without gaining any
way to change it.

## Why "Open Core, Closed Heart"

The core punching algorithm ships as a **closed-source binary**. The reasoning is in the project
blueprint and it is not about hiding code for its own sake:

> Algorithms are a craft, not a recipe. *Which* network wants a 3-second STUN timeout, when to
> abandon symmetric NAT and take the relay, how to shape FEC against measured jitter — that is
> tuned against a **fingerprint library** built from millions of real connection attempts. An
> opponent who copies this repository still starts that library from zero.

What is open here is everything a user or an integrator needs to *understand and trust* the
system: the protocol, the API, the SDK shell, the MCP adapter, the privacy commitments. What is
closed is the tuning. See `PRIVACY.md` for what that tuning does and does not collect, and
`CONTRIBUTING.md` for how the boundary is maintained.

## Layout

| Path | What it is | License |
|---|---|---|
| `crates/nearlink-plugin-abi` | The plugin interface: every punching technique is one of these | Apache-2.0 |
| `crates/nearlink-protocol` | The wire format: what two nodes say to each other, byte for byte. Public by design | Apache-2.0 |
| `crates/nearlink-context` | The composition kernel: one context, reversible effects, reactive dependencies. Zero dependencies by design | Apache-2.0 |
| `crates/nearlink-strategy` | What the deployment is tuned to: tunable parameters, declarative adaptation, the durable record of what worked, and the composition file. Deliberately **outside** the closed core | Apache-2.0 |
| `crates/nearlink-engine` | The connection engine: punch, handshake, encrypted link. The closed-core candidate | Apache-2.0 (to be relicensed on extraction) |
| `crates/nearlink-signaling` | The introduction service: tells two peers where each other might be, and nothing else | Apache-2.0 |
| `crates/nearlink-sdk` | The public API: `connect_by_id` / `listen_by_id` / `on_state_change` / `metrics` | Apache-2.0 |
| `crates/nearlink-mcp` | Local-only diagnosis API + MCP server, so any AI assistant can read and repair network state | Apache-2.0 |
| `openapi.json` | The diagnosis/control API contract, written to be read by a model as much as by a code generator | Apache-2.0 |

The relay service is **not** in this repository.

## Status

**The connection path works.** Two independent processes punch through, handshake, and exchange
encrypted data — verified on both IPv4 and IPv6. The SDK's calls are real, not stubs.

Try it — the whole path, signalling included, in one command:

```bash
cargo run --example connect_by_id     # starts a signalling server, then two peers
                                      # find each other BY ID, authenticate, and exchange
cargo run --example punch_demo -- listen 21118   # or the two-terminal version: punch only,
cargo run --example punch_demo -- connect 127.0.0.1:21118
```

### Direct connections are verified, not hoped for

The engine now does what a real network requires, all of it proven on two machines across two
carriers (office on Unicom, home on Telecom):

```
PATH OPEN after 11.66s (2 probes)
  peer    = [240e:3a6:...]:21431
  local   = [2408:823c:...]:21431   <- which of our addresses is live
  mapping = none (direct IPv6 path, no NAT)
```

| Step | Where it lives | Why it is mandatory |
|---|---|---|
| **Discover the NAT mapping** | `nearlink-engine::stun` | A NAT does not preserve the local port. Publishing the local port sends the peer to a port where no mapping exists, and the resulting silence is indistinguishable from a blocked network. |
| **Publish every local address** | `nearlink-engine::punch` | A machine usually has several global IPv6 addresses and typically only the **active** one accepts inbound. The whole set is published and **arrival decides** — a measurement, not a guess. |
| **Exchange while the socket lives** | `Exchange` trait | A mapping belongs to the socket that created it; discovery in one lifetime and punching in another advertises an address that no longer exists. |
| **Refresh the mapping** | `MAPPING_REFRESH_INTERVAL` | Mappings expire in tens of seconds. An expired one does not announce itself — it just stops admitting packets. |

What this **removes** from the requirements, each confirmed by test rather than argument:
**no relaying is needed, no NAT-PMP/PCP/UPnP is needed** (all three are unresponsive on the test
network and punching does not require them), and **no inbound port needs to be opened** — one of the
two machines had its inbound blocked upstream throughout, and the direct path worked anyway.

### What is not here yet

Listed plainly, because a status section that reports only wins is marketing:

- **NAT traversal is unverified.** The signalling, punch, handshake, authentication and encryption
  are exercised end to end — but only on loopback, where there is no NAT to cross. A candidate
  punch toward this machine's routable address is dropped by its own host firewall (inbound UDP to
  a port no rule allows is blocked by default), and crossing a *foreign* NAT is the thing the
  closed core exists to do. Both need two machines behind different NATs to prove.
- **The signalling server is a single process with an in-memory registry.** No persistence, no
  clustering, no rate limiting. It re-registers on restart, which is fine for a demo and not fine
  for a service.
- **No relay.** When no direct path is found, the engine reports it and stops. A relayed link is
  the product's floor, and it does not exist yet.
- **No plugin loader.** The plugin ABI, the registry, the built-in techniques and the strategy
  layer all exist, and the engine's techniques register through the same path a third-party plugin
  does. What is missing is the loader: plugins are added by writing Rust, so a technique cannot yet
  be downloaded and installed by a user. The ABI is shaped for that move (no borrowed references
  escape a call, outcomes are plain data).
- **Two of twelve parameters are live.** The composition side is further along: which plugins a build
  mounts is file-driven and reversible (mount, unmount, and a plugin that cannot run here says why),
  but only `punch_interval_ms` and `failures_before_disable` are read by this build out of the twelve
  the parameter surface declares. A parameter that is declared but not read is refused loudly rather
  than accepted and ignored.
- **The adaptation layer is wired but barely populated.** The mechanism exists end to end —
  parameters a deployment can change without a rebuild, layers matched against the environment,
  every change recorded with the inverse that undoes it, outcomes kept per kind of network — but
  only `punch_interval_ms` and `failures_before_disable` are read by this build, and the knowledge
  that would fill the layers is not collected yet. A parameter that is declared but not read is
  refused loudly rather than accepted and ignored.
- **No language bindings.** Python/Go SDKs do not exist.
- **No transcript binding in the handshake.** Each signature covers its own role, session and
  ephemeral key, but there is no hash over both directions, so the two messages are not bound into
  one transcript. Documented in `crates/nearlink-engine/src/crypto.rs` rather than left implicit.

## A note on what NearLink is for

> While AI could only *talk*, NearLink was useless. When AI needs to *touch private data*, *drive
> edge hardware*, or *join a local model across segmented networks*, NearLink is the nervous
> system it cannot do without.

NearLink is the hands and feet, not the brain. It does not make a model smarter. It lets a model
that is already smart actually reach something.

---

*NearLink's eyes see network bytes, never user secrets.*
