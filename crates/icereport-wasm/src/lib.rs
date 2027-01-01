// SPDX-License-Identifier: MIT OR Apache-2.0
//! The WebAssembly builds of the icereport core (docs/WASM.md): a component whose interface is
//! `icereport-wasm-bindings/wit/icereport.wit`, and a browser build through wasm-bindgen with the same names.
//!
//! Neither holds logic: every call runs the same function of `icereport-api` the C ABI runs. Both
//! are built for wasm32-unknown-unknown, so the component imports nothing, not even WASI.
//!
//! There is no `unsafe` in this source, and the lint against it stays on. What the two binding
//! generators need is in the code their macros write; the component's is in
//! `icereport-wasm-bindings`, which holds nothing else.

#[cfg(all(feature = "browser", feature = "component", target_arch = "wasm32"))]
compile_error!("build with one of the features `browser` and `component`");

#[cfg(all(feature = "browser", target_arch = "wasm32"))]
mod browser;
#[cfg(all(feature = "component", target_arch = "wasm32"))]
mod component;

/// The 32 bytes of a report key.
#[cfg(all(
    any(feature = "browser", feature = "component"),
    target_arch = "wasm32"
))]
fn report_key(key: &[u8]) -> icereport_api::Result<[u8; 32]> {
    key.try_into()
        .map_err(|_| icereport_api::ApiError::new("API_INPUT", "/report_key"))
}
