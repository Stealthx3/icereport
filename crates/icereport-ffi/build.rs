// SPDX-License-Identifier: MIT OR Apache-2.0
//! Sets the soname with the `soname` feature. The number is `ICEREPORT_ABI_VERSION` in
//! src/lib.rs (a test keeps them in step).

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let elf = std::env::var("CARGO_CFG_TARGET_OS")
        .is_ok_and(|os| matches!(os.as_str(), "linux" | "android" | "freebsd"));
    if elf && std::env::var_os("CARGO_FEATURE_SONAME").is_some() {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,libicereport.so.1");
    }
}
