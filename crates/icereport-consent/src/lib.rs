// SPDX-License-Identifier: MIT OR Apache-2.0
//! The consent toolkit: consent tokens, the consent ledger, rule packs, notices and disclosure generators. No network, UI, filesystem or async runtime.
//!
//! Phase 0 placeholder: the crate exists so the workspace layout, lints and dependency rules are
//! checked from the first commit. Its API arrives in its phase (see `docs/PLAN.md`).

#![forbid(unsafe_code)]

/// The wire schema id this crate implements.
pub const REQUEST_SCHEMA_ID: &str = icereport_spec::REQUEST_SCHEMA_ID;
