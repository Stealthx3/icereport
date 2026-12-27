// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fuzz target `json_roundtrip`: see crates/icereport-core/tests/support/oracles.rs (json_roundtrip).
#![no_main]

#[path = "../../crates/icereport-core/tests/support/oracles.rs"]
mod oracles;

libfuzzer_sys::fuzz_target!(|data: &[u8]| oracles::json_roundtrip(data));
