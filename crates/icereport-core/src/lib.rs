// SPDX-License-Identifier: MIT OR Apache-2.0
//! The icereport pipeline: request validation, pull-only collection, the scrubber and minimization findings. No network, UI, filesystem or async runtime (P6).
//!
//! Phase 1 builds this crate in steps (`docs/PLAN.md`). Present so far:
//!
//! - [`json`]: strict JSON parsing and RFC 8785 canonical output, with no dependencies.
//! - [`catalog`]: the field catalog as typed entries.
//! - [`request`]: `icereport.request/1` validation (both passes) and its normalized form, which
//!   reproduces every `validate` conformance vector byte for byte.

#![forbid(unsafe_code)]

pub mod catalog;
pub mod json;
pub mod request;

pub use catalog::Catalog;
pub use request::{Request, RequestError};

/// The wire schema id this crate implements.
pub const REQUEST_SCHEMA_ID: &str = icereport_spec::REQUEST_SCHEMA_ID;
