// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fuzz target `scrub_canary`: see crates/icereport-core/tests/support/oracles.rs (scrub_canary).
#![no_main]

#[path = "../../crates/icereport-core/tests/support/oracles.rs"]
mod oracles;

libfuzzer_sys::fuzz_target!(|data: &[u8]| oracles::scrub_canary(data));
