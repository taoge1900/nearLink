//! # nearlink-mcp
//!
//! The **AI-facing surface** of NearLink: a local-only diagnosis API plus a standard MCP server,
//! so that any MCP-speaking assistant on the same machine can read the network state and (with
//! the user's one-time authorization) repair it — without NearLink adapting to any particular
//! assistant.
//!
//! Design rule (`NearLink战略蓝图.md` §5.4): **do not adapt, publish a standard.** This crate
//! knows nothing about any specific assistant. It speaks MCP and plain HTTP/JSON on loopback;
//! whatever can read those can drive it.
//!
//! ## Security posture (non-negotiable)
//!
//! - Every listener binds `127.0.0.1` only. There is no remote surface, by construction.
//! - Diagnoses describe **network bytes, never user secrets**: adapter/binding state, address
//!   families, reachability, NAT behaviour. No screen content, no keys, no file paths, no
//!   identity.
//! - Privileged actions require a stored user authorization; without it they are refused rather
//!   than escalated silently (`需求05` §二 红线).
//!
//! ## Status
//!
//! Skeleton only (task 10). The diagnosis collectors, the HTTP surface, the MCP transport and
//! the authorization model are task 11 — see `任务/任务11-NearLink诊断API与MCPServer.md`.

#![deny(missing_docs)]

pub mod actions;
pub mod auth;
pub mod diagnosis;
pub mod http;
pub mod manifest;
pub mod mcp;
pub mod try_connect;

/// The loopback address every NearLink listener binds.
///
/// A named constant rather than a literal so that "we only ever listen on loopback" is testable
/// and greppable.
pub const LISTEN_ADDR: &str = "127.0.0.1";

/// Default port for the MCP server, as specified in the strategy blueprint §5.4.
pub const MCP_PORT: u16 = 9876;

/// Version string reported in the MCP manifest and `agent-manifest.txt`.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
