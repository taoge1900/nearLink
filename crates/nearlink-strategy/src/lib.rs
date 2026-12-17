//! # nearlink-strategy
//!
//! Making the program **changeable without being recompiled** — and, once it can be changed, making
//! those changes answerable for.
//!
//! ## The problem this solves
//!
//! The blueprint's promise is not that NearLink ships good techniques, it is that the techniques
//! keep improving: *"more techniques will be invented, and useful plugins must be installable while
//! ineffective old ones get pulled out, so that the direct-connection rate keeps climbing"*
//! (blueprint §4, the user's own words). The plugin ABI delivers the first half of that sentence —
//! a technique is an interchangeable object. It cannot deliver the second, because a plugin system
//! whose numbers and rules can only be changed by editing source and shipping a binary does not
//! evolve; it just has a nicer shape while staying equally frozen.
//!
//! ## Where the ideas come from
//!
//! Cordis — the framework under DeepSeek's `dsh` harness — names two orthogonal properties that a
//! program must have before composition can be dynamic, and this crate is the NearLink expression of
//! both:
//!
//! | Property | Cordis mechanism | Here |
//! |---|---|---|
//! | **Temporal composability** — a component can be removed with all of its effects undone | revertible effects: every change carries its inverse, held by the runtime | [`adapt::Journal`]: every applied adaptation records the values it replaced, so undo is data rather than a decision someone has to reconstruct |
//! | **Spatial composability** — a component declares what context it needs and reacts to it | reactive coeffects: context changes are classified against the component's declaration | [`adapt::AdaptationRule`] matches on the environment fingerprint, and the plugins themselves activate through the ABI's `fingerprint` |
//!
//! Plus the rule that makes either of them usable in practice, from the harness's own conventions:
//! **no hardcoded tunables** — a deployment-varying choice is a validated configuration field, and a
//! `DEFAULT_*` constant is not configurability. That is [`params`].
//!
//! ## The loop
//!
//! ```text
//!   attempt ──▶ record (environment → technique → outcome) ──▶ persisted, survives restart
//!                    │                                                  │
//!                    ▼                                                  ▼
//!            adaptation written by the agent              knowledge aggregated off-machine
//!                    │                                                  │
//!                    └──────────▶ next attempt, tuned ◀─────────────────┘
//! ```
//!
//! [`record`] is the bottom half of that loop and the reason it can turn at all: without a persisted
//! record keyed by environment, "this machine connects instantly the second time" has nowhere to
//! live, and every restart is a first connection again.
//!
//! ## The trust boundary, stated as code
//!
//! This crate can change **how the program tries**. It cannot change **what the program reports,
//! whether it asks permission, or who it is allowed to talk to** — those live in the signalling,
//! authorization and privacy layers, and no file this crate reads reaches them. That is not a
//! promise in a document; it is the absence of a code path. [`adapt::Why`] is an enum rather than a
//! string for the same reason: an adaptation's reason is reportable vocabulary, not free text, so a
//! change cannot smuggle prose into the knowledge pipeline.

#![deny(missing_docs)]

pub mod adapt;
pub mod compose;
pub mod environment;
pub mod params;
pub mod record;
pub mod write;
pub mod paths;
pub mod privacy;

pub use adapt::{
    load_layers, load_strategy, resolve, verdict, AdaptationLayer, AdaptationRule, AppliedRule,
    Change, EnvMatch, Journal, JournalEntry, JournalKind, LayerProblem, LoadedLayers, Provenance,
    Refusal, Resolution, Rollback, JournalError, Strategy, Verdict, Why, LAYER_FORMAT_VERSION,
    VERDICT_MARGIN, VERDICT_MIN_SAMPLE,
};
pub use nearlink_plugin_abi::{NetworkEnvironment, PluginId};
pub use params::{ParamError, ParamPatch, StrategyParams};
pub use write::{rollback_adaptation, rollback_composition, write_adaptation, WriteError, Written};
pub use paths::{
    app_name, composition_path, data_dir, is_expired, journal_path, layers_dir, now_iso8601,
    records_path,
    strategy_dir, COMPOSITION_FILE_NAME,
    JOURNAL_FILE_NAME, LAYERS_DIR_NAME, RECORDS_FILE_NAME,
};
pub use compose::{load_composition, Composition, CompositionProblem, COMPOSITION_FORMAT_VERSION};
pub use environment::environment;
pub use record::{environment_key, Evidence, Outcome, RecordStore, TechniqueRecord};
