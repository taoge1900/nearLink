# Contributing to NearLink

Thanks for wanting to help. This document is short on ceremony and specific about the few rules
that are not negotiable.

## Before you start

- For anything larger than a bug fix, **open an issue first**. Not to gate-keep — to avoid you
  writing something we cannot merge for architectural reasons.
- Read `PRIVACY.md`. Contributions that widen data collection, or that make an "anonymous"
  statistic linkable, will be rejected regardless of technical merit.
- Read `SECURITY.md`. Changes touching authentication, encryption, the plugin loader, or any
  listener binding are held to a higher review bar.

## The rules

### 1. The ABI is a contract

`crates/nearlink-sdk` is compiled against by third parties. Public signatures and documented
semantics are **stable**: you may add, you may deprecate with a migration path, you may not
silently change meaning. If your change requires breaking the API, the pull request must say so
in its first line and explain what callers should do.

### 2. Network and crypto changes get a second reviewer

Any change to candidate gathering, punching strategy, path selection, key exchange, or message
framing needs review by a maintainer who did not write it. This is not a comment on your
competence; it is that these are the parts where a subtle mistake is invisible until it is
expensive.

### 3. Keep the open/closed boundary clean

This repository must not grow a copy of the closed core. If your change needs new punching logic,
the right shape is usually a plugin (see the plugin ABI in the blueprint), not a new module here.

### 4. Privacy changes are product decisions, not code decisions

Adding a field to the diagnosis output, a counter, or a log line is a privacy change. State in
the pull request: what is collected, why it is necessary, where it goes, and how it is
anonymised. "It might be useful later" is not a reason.

### 5. Never log into network equipment

No code that authenticates to a router, optical modem, or access point. No default-credential
attempts, no scraping of management interfaces. Guidance and explanation: yes. Automation of
device changes: never.

## Mechanics

- **Formatting:** `cargo fmt` (rustfmt, default config). CI enforces it.
- **Lints:** `cargo clippy` should be clean for new code.
- **Tests:** `cargo test` must pass. New behaviour needs a test; a bug fix needs a test that
  fails before your change.
- **Doc comments:** public items carry them. Explain *why*, not *what* — the code already says
  what it does.
- **Sign-off:** every commit needs a `Signed-off-by:` line (`git commit -s`), certifying the
  [Developer Certificate of Origin](https://developercertificate.org/). This is a statement that
  you have the right to submit the work, not a copyright assignment.

## Commits and pull requests

- One logical change per pull request. A refactor bundled with a behaviour change gets sent back.
- The description explains the *problem*, then the approach, then anything you could not verify.
  "Tested locally on Windows 11, could not test on Linux" is a useful sentence.
- If you could not verify something, say so explicitly rather than implying it works. An honest
  gap is easy to handle; a hidden one is not.

## Trade marks

The code is open. The names **NEARLINK** and **NearLink**, and the project logo, are trade marks
of the project. Forks are welcome and must not use those names or marks — pick your own. This is
not hostility towards forks; it is so that a user downloading "NEARLINK" knows it came from here.
