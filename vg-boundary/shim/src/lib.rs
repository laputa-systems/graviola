//! A stand-in for `verified-garbage-asm-x86_64` and `-aarch64` 0.1.1 that checks each
//! dispatcher's `# Safety` contract before it forwards the call. Under Miri
//! it stops at the checks and writes zeros instead of running the assembly.

#![allow(clippy::all)]

pub use real::*;

pub mod check;
pub mod spec;

pub mod dispatch {
    include!(concat!(env!("OUT_DIR"), "/dispatch.rs"));
}
