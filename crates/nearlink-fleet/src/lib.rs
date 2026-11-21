//! # nearlink-fleet
//!
//! Requirement 08, first slice: **one agent driving many machines** over NearLink links.
//!
//! Requirement 08 states the shape of the product this crate serves: one controller machine
//! holds the only copy of the source, and the agent on it must build once and then drive a
//! group of remote machines — run commands and tests, push artifacts, read logs, and touch
//! hardware plugged into those machines. Those remote machines **run no AI at all**; they hold
//! an executor, and nothing else.
//!
//! ## The three pieces, and why they are separate
//!
//! - [`wire`] — the envelope two ends exchange. Hand-rolled and fixed-layout for the reason
//!   `nearlink-protocol` gives: it must be inspectable in a capture, and version skew must stop
//!   rather than misparse. A response larger than one datagram is split into chunks, and a
//!   request is simply repeated until its answer is complete — see [`channel`]. At-least-once
//!   request delivery is made exactly-once *in effect* by the executor's dedup cache, which is
//!   what makes repeating a destructive request safe.
//! - [`executor`] — the remote side. It owns a set of [`backend::Backend`]s, and it owns **only
//!   the backends its policy granted**; a capability that was not granted has no object in the
//!   process, so no request can reach it. This is the structural form of the project rule that
//!   an un-granted action must be impossible, not merely declined at runtime.
//! - [`hub`] — the controller side. One request fans out to N peers concurrently, each peer
//!   gets its own row in a [`hub::FleetReport`], and a timeout or unreachable peer affects
//!   only its own row. A batch that reports "failed" because one machine was down is useless
//!   to the agent; it needs to know *which* machine and *which kind* of failure.
//! - [`rollout`] — the same matrix, but for changing the fleet: canary first, then waves, and a
//!   gate that passes only when a machine installed the artifact *and* reports running it.
//!   Requirement 10's "one agent improves the product and pushes it out" needs this layer, and
//!   needs it to stop on the first bad signal rather than after N machines are broken.
//!
//! ## What this crate is not
//!
//! - **Not an AI component.** No model, no inference, no prompt: the executor is a dispatcher.
//! - **Not another daemon.** The executor is a library the client process hosts (task 23's
//!   embedding direction), not a fourth常驻 service on the user's machine.
//! - **Not a bulk-transfer layer.** Large payloads belong to the file domain (requirement 06)
//!   and the existing reliable stream (task 19-A). This layer carries small request/response
//!   bodies and refuses anything that would make it a second, weaker streaming stack.
//! - **Not a new connection layer.** [`hub`] speaks to a [`channel::FleetLink`]; the NearLink
//!   direct link is the transport underneath, and [`channel::Datagram`] is implemented for the
//!   SDK's `Connection`. There is no relay and no public port here.
//!
//! ## Example
//!
//! ```no_run
//! use std::time::Duration;
//! use nearlink_fleet::{grants::Policy, executor::Executor, backend::Backends, hub::FleetHub};
//!
//! // Remote side: a policy that grants only read-only system information.
//! let policy: Policy = serde_json::from_str(r#"{ "sys": {} }"#).unwrap();
//! let executor = Executor::new(Backends::from_policy(&policy).unwrap());
//!
//! // Controller side: register peers however their links were established.
//! let hub = FleetHub::new(4);
//! // hub.add_peer("test-a", channel); ...
//! ```

#![deny(missing_docs)]

pub mod access;
pub mod agent;
pub mod runtime;
pub mod backend;
pub mod backends;
pub mod channel;
pub mod executor;
pub mod grants;
pub mod hub;
pub mod protocol;
pub mod rollout;
pub mod wire;

pub use backend::{Backend, Backends};
pub use channel::{CallError, Channel, Datagram, FleetLink};
pub use executor::Executor;
pub use grants::{Domain, Policy};
pub use hub::{FleetHub, FleetReport, PeerOutcome, PeerResult};
pub use protocol::{RemoteError, Request, Response};
pub use rollout::{
    Attempt, DeployOutcome, Deployer, HealthOutcome, Plan, Rollout, RolloutReport, Stage,
    StageReport,
};
