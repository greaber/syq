#![cfg_attr(not(test), deny(clippy::disallowed_macros))]

fn main() {
    // SAFETY: `main` runs once at process startup before any other threads
    // have been spawned.
    unsafe { syq::cli_main() };
}
