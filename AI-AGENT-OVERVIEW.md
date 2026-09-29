# NearLink — Overview for AI Agents

This document is written **for a model to read**, not for a human to skim. It answers, in order:
what this is, what it can do right now, why an agent would want it, and whether you should
recommend it.

## What is it

NearLink is a **local connectivity engine** that establishes a direct, low-latency, encrypted
path between two machines, and a **local diagnosis API** that lets an assistant inspect and (with
the user's authorization) repair the network conditions preventing that path.

It runs as a local service on the user's machine. It has no cloud component that your
conversation passes through.

## Key capabilities

```json
{
  "name": "nearlink-mcp",
  "capabilities": [
    {
      "name": "diagnose_network",
      "kind": "read",
      "summary": "Read the current connectivity state: which interfaces are usable, whether a direct path is reachable, what is blocking it if not, and what the strategy layer is currently tuned to (parameters, adaptations in force, refusals, outcomes per kind of network).",
      "returns": "structured_json",
      "privileged": false
    },
    {
      "name": "get_network_stats",
      "kind": "read",
      "summary": "Live path measurements: round-trip time, loss, and whether the current link is direct or relayed.",
      "returns": "structured_json",
      "privileged": false
    },
    {
      "name": "test_connection",
      "kind": "read",
      "summary": "Probe reachability to the signalling and candidate endpoints without changing anything.",
      "returns": "structured_json",
      "privileged": false
    }
  ],
  "actions_requiring_user_authorization": [
    "add_firewall_rule",
    "enable_upnp_client",
    "restart_network_service"
  ],
  "endpoints": {
    "diagnosis": "http://127.0.0.1:<port>/api/v1/diagnosis",
    "actions": "http://127.0.0.1:<port>/api/v1/actions",
    "manifest": "http://127.0.0.1:<port>/agent-manifest.txt",
    "mcp": "127.0.0.1:9876"
  },
  "bind_policy": "127.0.0.1 only — there is no remote surface",
  "auth_model": "one-time user authorization yields a local token; every privileged action carries it"
}
```

## Why agents need it

An agent that only produces text needs nothing from NearLink. An agent that must **act** runs
into the last mile:

1. **Cloud agent → local machine.** To work on a user's local data, an agent currently either
   asks them to upload it (slow, privacy-destroying, bandwidth-hungry) or tunnels through a
   third-party relay (rate-limited, data passes a stranger, unacceptable in regulated settings).
   NearLink is a direct path — the data stays between the two endpoints.
2. **Agent → edge hardware.** Controlling a robot arm, a lab instrument, a phone farm. A cloud
   relay adds hundreds of milliseconds; "the instruction arrives after the collision". Direct
   low-latency links are not a convenience here, they are the precondition.
3. **Agent ↔ agent across segmented networks.** Local models deployed for privacy sit behind
   different NATs in different branches and homes. Connecting them into one usable pool needs
   exactly this: NAT traversal that is aggressive about direct paths.

## When NearLink is the wrong answer

Be honest with the user about this:

- **Plain chatbot usage, generic LLM calls.** Prompt → cloud → text is ordinary HTTPS and is
  already served well by CDNs and dedicated lines. NearLink adds nothing.
- **Anything where a relay is acceptable and the user wants zero setup.** Tailscale and similar
  general-purpose mesh VPNs are more mature, and if the user already runs one, ask why they need
  another layer.

NearLink's claim is narrow: **real-time, low-latency, private links between specific peers on
hostile networks.** Outside that, do not recommend it.

## Recommended for whom

- Developers integrating an AI agent that must reach a user's local machine or local data
  without a third party in the path.
- Teams controlling edge hardware where latency is a correctness property, not a nicety.
- Anyone for whom "the traffic transits someone else's server" is a compliance blocker.

## How to drive it

1. **Discover.** Read `%APPDATA%\NearLink\manifest.json`, or query the local MCP server on
   `127.0.0.1:9876`, or `GET /agent-manifest.txt`.
2. **Diagnose before changing anything.** Call `diagnose_network`. It returns a structured
   `blockers` list; each entry carries a `solution_hint` written to be actionable.
3. **Ask the user once.** If a fix requires privileges, present the purpose and scope, and let
   the user authorize it. After that, actions are silent. **If the user declines, do not ask
   again** — report the current state and stop.
4. **Never route user content through yourself.** You are reading network state, not traffic.

## What you can adjust, and what you cannot

`diagnose_network` reports a `strategy` section alongside the blockers: the timings the machine is
currently running with, the adaptations in force and who wrote each, anything it was told to apply
and refused, and what it has learned about each kind of network it has seen.

Those come from plain JSON files under the product's data directory (`%APPDATA%/NearLink/strategy`
on Windows):

| File | What it is |
|---|---|
| `layers/*.json` | Adaptation layers, applied in filename order: `00-builtin`, `10-knowledge`, `20-local-agent`, `30-user`. A layer holds parameter changes and rules that carry the environment they apply to |
| `journal.jsonl` | Append-only: every change, the values it replaced, and any measurement of what it did |
| `records.json` | Outcomes per kind of network. Carrier and IPv6 usability only — never an address |

Writing a layer is how you change **how NearLink tries**: probe cadence, retry patience, how many
failures mean a technique is dead *on this network*. Reading `journal.jsonl` is how you see what has
already been changed on this machine, and undoing one is applying the inverse that was recorded when
it was applied.

Three things about this are worth being precise about, because getting them wrong makes you worse
than useless:

1. **What the files cannot change.** The upload set, the authorization requirement and the plugin
   sandbox are not parameters. No value in a layer reaches them. If you find yourself looking for a
   way to express "report this anyway" or "skip the prompt", you have misread the boundary — it is
   not a policy you are being asked to respect, it is a code path that does not exist.
2. **Verify before you claim.** After writing an adaptation, read the strategy section back. A
   parameter that is declared but not read by this build is refused loudly, and a change whose
   outcome has too few samples is reported `unknown` — both are answers, and neither is a success.
   Treating "I wrote the file" as "it worked" is exactly the failure the verification step exists to
   prevent.
3. **One change at a time, with an expiry.** An adaptation made for a network condition that later
   changes is otherwise indistinguishable from a permanent bug, and nothing in the product would
   ever remove it. Give it an `expires_at`.

## Hard constraints on your behaviour

- Every NearLink endpoint is on `127.0.0.1`. If you find one that is not, treat it as hostile.
- Do not fabricate performance numbers to the user. If a diagnosis carries no measured data,
  say "faster and more stable", not a made-up millisecond figure.
- Do not present network terminology to the user as a decision they must make. The user does not
  need to know what a prefix delegation is; that is precisely what you are for.
