// SPDX-License-Identifier: MIT OR Apache-2.0
//! The icereport specification as data.
//!
//! The spec in `spec/` is the contract; the Rust core is its reference implementation. This crate
//! embeds the spec's machine-readable files so every other crate (and every binding built from
//! them) works from the same bytes. It has no dependencies.

#![forbid(unsafe_code)]

/// Wire request schema id.
pub const REQUEST_SCHEMA_ID: &str = "icereport.request/1";
/// Field catalog document id.
pub const CATALOG_SCHEMA_ID: &str = "icereport.catalog/1";
/// Category profiles document id.
pub const PROFILES_SCHEMA_ID: &str = "icereport.profiles/1";
/// Rule-pack document id.
pub const RULEPACK_SCHEMA_ID: &str = "icereport.rulepack/1";
/// Draft document id (what `prepare()` returns).
pub const DRAFT_SCHEMA_ID: &str = "icereport.draft/1";
/// Conformance-vector document id (frozen at the Phase 0 gate).
pub const VECTOR_SCHEMA_ID: &str = "icereport.vector/1";

/// Largest request document accepted, in bytes of JSON (`REQ_TOO_LARGE` above it).
pub const MAX_REQUEST_BYTES: usize = 65_536;
/// Largest request document accepted, in bytes of CBOR.
pub const MAX_REQUEST_CBOR_BYTES: usize = 49_152;
/// Default payload budget when a request gives none.
pub const DEFAULT_BUDGET_BYTES: u32 = 32_768;

/// JSON Schema (draft 2020-12) of `icereport.request/1`.
pub const REQUEST_SCHEMA: &str = include_str!("../../../spec/schema/request-1.schema.json");
/// JSON Schema of `icereport.catalog/1`.
pub const CATALOG_SCHEMA: &str = include_str!("../../../spec/schema/catalog-1.schema.json");
/// JSON Schema of `icereport.profiles/1`.
pub const PROFILES_SCHEMA: &str = include_str!("../../../spec/schema/profiles-1.schema.json");
/// JSON Schema of `icereport.rulepack/1`.
pub const RULEPACK_SCHEMA: &str = include_str!("../../../spec/schema/rulepack-1.schema.json");
/// JSON Schema of `icereport.draft/1`.
pub const DRAFT_SCHEMA: &str = include_str!("../../../spec/schema/draft-1.schema.json");
/// JSON Schema of `icereport.vector/1`.
pub const VECTOR_SCHEMA: &str = include_str!("../../../spec/schema/vector-1.schema.json");

/// The standard field catalog (`spec/catalog/fields.json`).
pub const CATALOG: &str = include_str!("../../../spec/catalog/fields.json");
/// The category profiles (`spec/catalog/profiles.json`).
pub const PROFILES: &str = include_str!("../../../spec/catalog/profiles.json");
/// The default rule pack, Strategy A (draft).
pub const RULEPACK_STRATEGY_A: &str = include_str!("../../../rule-packs/strategy-a-0.1.0.json");

/// Caps intake allowlist for InputCaps' `inputcaps-report-v1` attachment (spec/caps.md).
pub const CAPS_INPUTCAPS_REPORT_V1: &str =
    include_str!("../../../spec/caps/inputcaps-report-v1.json");
/// Caps intake allowlist for DisplayCaps' `displaycaps-report-v1` attachment (spec/caps.md).
pub const CAPS_DISPLAYCAPS_REPORT_V1: &str =
    include_str!("../../../spec/caps/displaycaps-report-v1.json");

/// Report categories, in the order the schema lists them.
pub const CATEGORIES: [&str; 8] = [
    "crash",
    "ui",
    "performance",
    "data-integrity",
    "network",
    "install",
    "security",
    "custom",
];
