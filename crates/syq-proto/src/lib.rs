//! Low-level wire primitives for `syq`: memory/expansion budgets, payload
//! framing, compression, file checksums, and encrypted TCP record framing.
#![cfg_attr(not(test), deny(clippy::disallowed_macros))]

pub mod compression;
pub mod hashing;
mod pause;
pub mod payload;
pub mod tcp_records;
pub mod udp;
pub mod wire_budget;

pub use pause::pause;
