// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fuzz target `c_abi`: every function of the C ABI with the input as each of its arguments
//! (crates/icereport-ffi/tests/support/mod.rs, `every_call`).
#![no_main]

#[path = "../../crates/icereport-ffi/tests/support/mod.rs"]
mod support;

libfuzzer_sys::fuzz_target!(|data: &[u8]| support::every_call(data));
