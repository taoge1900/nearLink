# NEARLINK

**The Open-Source Network Engine for NearDesk. Open Core, Closed Heart.**

> ⚠️ **Download only from the official GitHub Releases page.** Builds published anywhere else
> are not ours and cannot be vouched for.

When your AI Agent's remote connection to a local machine is unstable, slow, or refuses to
connect at all, **NearLink fixes the network path and achieves a stable direct link** — instead
of routing your traffic through someone else's server.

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

It is a **daemon plus an SDK**, not a library you link blindly:

- a local service that owns the punch attempts, candidate races and path migration
- an API that says `Connect(peerId)` and reports state; nothing else
- a plugin surface so that *new punching techniques can be added, downloaded, or retired*
  without shipping a new build of the host application

It does **not** care what flows through the link — screen pixels, an agent's tool-call log, an
SSH session, a file. It builds the fastest, most stable pipe it can between A and B, and gets out
of the way.

## What it is not

- **Not a VPN or a virtual network.** There is no address space to manage and no routes to
  configure. You ask for a link to a peer; you get a link to that peer.
- **Not a relay-by-default service.** Relaying exists as a floor, not as the business model. A
  relayed link is a degraded result that NearLink reports honestly.
- **Not a replacement for the internet.** NearLink cannot create bandwidth or lower the physical
  round-trip time, and it will not modify your router, your optical modem, or your system
  routing to work around a policy an administrator set deliberately.

## Everything is a plugin

Every technique for connecting two peers is a plugin, and **nothing is built in** — including the
UDP punch the product runs on today, which registers through the same path a third-party plugin
does. That is a deliberate constraint rather than tidiness: a built-in path is one the plugin
system never exercises, so the first time the system breaks is when a user installs their first
community plugin.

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
- **No plugin system.** The pluggable-punching architecture (blueprint §4) is not started — which
  matters more than it sounds, because that is the mechanism by which the engine is supposed to
  get better at specific networks over time.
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
