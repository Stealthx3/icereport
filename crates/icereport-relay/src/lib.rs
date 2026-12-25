// SPDX-License-Identifier: MIT OR Apache-2.0
//! The self-host relay template: holds a GitHub App key, re-runs the scrubber as defence in depth, rate-limits and posts issues.
//!
//! Phase 0 placeholder: the crate exists so the workspace layout, lints and dependency rules are
//! checked from the first commit. Its API arrives in its phase (see `docs/PLAN.md`).

#![forbid(unsafe_code)]

/// The wire schema id this crate implements.
pub const REQUEST_SCHEMA_ID: &str = icereport_core::REQUEST_SCHEMA_ID;
