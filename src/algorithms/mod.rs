// src/algorithms/mod.rs

//! Concrete algorithm adapters.
//!
//! Each submodule wraps a third-party crate behind the traits defined in
//! [`crate::traits`]. No hashing logic is written from scratch here — the
//! adapters exist to give each algorithm a uniform identity and metadata.

#[cfg(feature = "sha2")]
pub mod sha2;

#[cfg(feature = "sha3")]
pub mod sha3;

#[cfg(feature = "blake3")]
pub mod blake3;

#[cfg(feature = "checksum")]
pub mod checksum;
