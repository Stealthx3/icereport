// SPDX-License-Identifier: MIT OR Apache-2.0
//! The icereport pipeline: request validation, pull-only collection, the scrubber and minimization findings. No network, UI, filesystem or async runtime (P6).
//!
//! Phase 0 placeholder: the crate exists so the workspace layout, lints and dependency rules are
//! checked from the first commit. Its API arrives in its phase (see `docs/PLAN.md`).

#![forbid(unsafe_code)]

/// The wire schema id this crate implements.
pub const REQUEST_SCHEMA_ID: &str = icereport_spec::REQUEST_SCHEMA_ID;
