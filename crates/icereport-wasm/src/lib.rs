// SPDX-License-Identifier: MIT OR Apache-2.0
//! The WebAssembly build of the icereport core: a WASI P2 component and a browser build.
//!
//! Phase 0 placeholder: the crate exists so the workspace layout, lints and dependency rules are
//! checked from the first commit. Its API arrives in its phase (see `docs/PLAN.md`).

#![forbid(unsafe_code)]

/// The wire schema id this crate implements.
pub const REQUEST_SCHEMA_ID: &str = icereport_core::REQUEST_SCHEMA_ID;
