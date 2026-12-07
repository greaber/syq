//! Reusable internal library layers extracted from `syq`.
//!
//! Exposed for workspace consumers such as fuzzers, microbenchmarks, SDK
//! tooling, and slim helper binaries. APIs are internal to `syq` releases.
#![cfg_attr(not(test), deny(clippy::disallowed_macros))]

pub use syq_expr as expr;
pub use syq_proto as proto;
pub use syq_rooted as rooted;
pub use syq_tune as tune;

// Cargo attaches `build.rs` native link directives (`syq_macos_link_speed` and
// its Apple frameworks) to the package's library target when both `[lib]` and
// `[[bin]]` exist; hosting the FFI shim here ensures the binary links them.
#[cfg(target_os = "macos")]
#[doc(hidden)]
pub fn macos_link_speed(name: &std::ffi::CStr) -> f64 {
    unsafe extern "C" {
        fn syq_macos_link_speed(name: *const libc::c_char) -> f64;
    }
    // SAFETY: `name` is NUL-terminated and lives throughout the native call.
    unsafe { syq_macos_link_speed(name.as_ptr()) }
}
