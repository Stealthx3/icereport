// SPDX-License-Identifier: MIT OR Apache-2.0
//! The icereport pipeline: request validation, pull-only collection, the scrubber and minimization findings. No network, UI, filesystem or async runtime (P6).
//!
//! Phase 1 builds this crate in steps (`docs/PLAN.md`). Present so far:
//!
//! - [`json`]: strict JSON parsing and RFC 8785 canonical output, with no dependencies.
//! - [`catalog`]: the field catalog as typed entries.
//! - [`caps`]: the allowlists for attachments from the Caps libraries (spec/caps.md).
//! - [`request`]: `icereport.request/1` validation (both passes) and its normalized form, which
//!   reproduces every `validate` conformance vector byte for byte.
//! - [`normalize`], [`detect`], [`scrub`]: scrubber stages 1 to 6 and the allowlist.
//! - [`generalize`]: moving S1 values down their granularity ladders.
//! - [`minimize`]: findings measured against the category profile, and `auto-trim`.
//! - [`prepare`]: `prepare()` and the `icereport.draft/1` draft.

#![forbid(unsafe_code)]

pub mod caps;
pub mod catalog;
pub mod detect;
pub mod generalize;
pub mod json;
pub mod minimize;
pub mod normalize;
pub mod prepare;
pub mod request;
pub mod scrub;

pub use catalog::Catalog;
pub use prepare::{Draft, prepare, prepare_input};
pub use request::{Request, RequestError};
pub use scrub::ReportKey;

/// The wire schema id this crate implements.
pub const REQUEST_SCHEMA_ID: &str = icereport_spec::REQUEST_SCHEMA_ID;
