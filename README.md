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
