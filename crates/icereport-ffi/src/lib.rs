// SPDX-License-Identifier: MIT OR Apache-2.0
//! The C ABI over the icereport core (header by cbindgen). The only crate allowed `unsafe`, each block with a safety comment and fuzz coverage.
//!
//! Phase 0 placeholder: the crate exists so the workspace layout, lints and dependency rules are
//! checked from the first commit. Its API arrives in Phase 4 (see `docs/PLAN.md`).

#![allow(unsafe_code)]

/// ABI version of this library: bumped on any incompatible change to the exported functions.
pub const ICEREPORT_ABI_VERSION: u32 = 0;

/// Returns [`ICEREPORT_ABI_VERSION`].
// SAFETY: `no_mangle` exports a symbol named after the function; no other exported symbol in this
// library has that name, and the function takes no arguments and touches no memory.
#[unsafe(no_mangle)]
pub extern "C" fn icereport_abi_version() -> u32 {
    ICEREPORT_ABI_VERSION
}
