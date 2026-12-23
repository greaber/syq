#![cfg_attr(not(test), deny(clippy::disallowed_macros))]

fn main() {
    let build_info = syq::BuildInfo {
        build_identity: env!("SYQ_BUILD_IDENTITY"),
        release_helpers: env!("SYQ_RELEASE_HELPERS") == "1",
        is_release_build: env!("SYQ_IS_RELEASE_BUILD") == "1",
    };
    // SAFETY: `main` runs once at process startup before any other threads
    // have been spawned.
    unsafe { syq::cli_main(build_info) };
}
