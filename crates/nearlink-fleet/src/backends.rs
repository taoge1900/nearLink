//! Built-in capability domains.
//!
//! Each module is one domain's implementation and its own tests. The device domain is absent on
//! purpose — see [`crate::grants`].

pub mod fs;
pub mod sys;
pub mod term;
