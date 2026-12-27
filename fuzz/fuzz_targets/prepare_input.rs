// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fuzz target `prepare_input`: see crates/icereport-core/tests/support/oracles.rs (prepare).
#![no_main]

#[path = "../../crates/icereport-core/tests/support/oracles.rs"]
mod oracles;

libfuzzer_sys::fuzz_target!(|data: &[u8]| oracles::prepare(data));
