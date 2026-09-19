# Security

## Reporting a vulnerability

Report security issues to **security@neardesk.example** (replace with the project's live address
before publishing this repository publicly). Please include: what you found, how to reproduce it,
and what an attacker gains.

We will acknowledge within 72 hours. We do not operate a paid bounty programme; we do credit
reporters who want credit.

**Please do not open a public issue for a vulnerability.** A public issue is a disclosure, and
disclosure is the last step, not the first.

## What we consider in scope

- The protocol and its authentication/encryption (this repository and `nearlink-core`)
- The SDK surface: any way a caller can be induced to connect somewhere it did not intend
- The local diagnosis API and MCP server: **anything that produces a listener not bound to
  `127.0.0.1`**, or that performs a privileged action without a stored user authorization
- The plugin loader: signature verification, sandbox escape
- Any path by which session content (screen, keys, file contents) could leave the two endpoints

## Design commitments

These are properties we intend to hold, and violations are bugs rather than design decisions:

1. **Loopback only.** Every NearLink listener binds `127.0.0.1`. There is no remote
   administration surface. This is enforced by construction (see `LISTEN_ADDR` in
   `crates/nearlink-mcp`) and checked in review.
2. **End-to-end encryption.** Session keys are derived between the two peers (X25519 ECDH →
   AES-256-GCM). The signalling service introduces peers; it never holds a key. Relays forward
   ciphertext they cannot read.
3. **Device identity is a key, not a password.** First connection establishes device key trust;
   the session password is an authorization gate, not the transport security.
4. **Privileged actions require an explicit, stored authorization** obtained from the user. An
   assistant cannot escalate on the user's behalf by asking nicely.
5. **No login to network equipment.** NearLink never authenticates to a router or optical modem,
   including by trying default credentials. This is both a legal line (unauthorized access) and a
   trust line — a misconfiguration there can take a household offline.
6. **Plugins are signed.** Only plugins signed with the project key load. Community plugins are
   reviewed and signed, or loaded in a developer mode whose risk is stated plainly. The plugin
   ABI can return candidate addresses and punching results — and nothing else. It has no
   filesystem access and no arbitrary network egress.

## Why the core is closed-source — and why that is not a security argument

The punching core ships as a binary. We are aware this is often a red flag, so the reasoning is
stated explicitly: the closed part is **tuning parameters against a private fingerprint library**,
not the security-critical code. Cryptographic design, the protocol, the client, and this
repository's code are open to review. If you believe the closed component weakens the security
of the open part, that is exactly the kind of report we want.

## Supported versions

Security fixes target the latest released version. There is no long-term-support branch yet; the
project is pre-1.0.
