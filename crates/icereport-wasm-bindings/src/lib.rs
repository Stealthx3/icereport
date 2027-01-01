// SPDX-License-Identifier: MIT OR Apache-2.0
//! What wit-bindgen generates from `wit/icereport.wit` for the component build (docs/WASM.md), and
//! nothing else: a crate of its own, so that the `unsafe` the generated code needs stays apart from
//! everything written by hand. On other targets it is empty.

#![cfg(target_arch = "wasm32")]
#![allow(missing_docs, clippy::all)]

wit_bindgen::generate!({ world: "icereport", path: "wit", pub_export_macro: true });
