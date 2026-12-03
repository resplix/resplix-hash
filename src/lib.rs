// src/lib.rs

//! A modular, algorithm-agnostic hashing library for content-addressed storage,
//! data integrity, Merkle trees, and distributed infrastructure.
//!
//! # Feature Flags
//!
//! `resplix-hash` has `default = []` (`#![no_std]`, no `alloc`, no algorithms).
//! Enable the platform layer and algorithms you need:
//!
//! - `full`: enables `std`, `sha2`, `sha3`, `blake3`, `checksum`, `parallel`, `serde`
//! - `std`: file/reader I/O (`hash_file`, `hash_reader`) and `std::error::Error`
//! - `alloc`: `hash`, `verify`, `Hasher`, `encode`/`parse`, `hash_with_domain`,
//!   `hash_fields`, `execution::hash_batch`, and `xof`
//! - `sha2`, `sha3`, `blake3`, `checksum`: individual algorithm families
//! - `parallel`: `execution::hash_batch_parallel` via `rayon` (implies `std`)
//! - `serde`: string `Serialize`/`Deserialize` for [`Digest`] and [`DigestId`] (implies `alloc`)
//!
//! # Canonical Digest Wire Format
//!
//! Digests serialize as `<algorithm>:<lowercase-hex>` or, when produced with a
//! [`DomainTag`], as `<algorithm>:<domain>:<lowercase-hex>`.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_debug_implementations)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod algorithm;
pub mod algorithms;
pub mod digest;
pub mod domain;
pub mod error;
pub mod traits;

#[cfg(feature = "alloc")]
pub mod execution;
#[cfg(feature = "alloc")]
pub mod hash;
#[cfg(feature = "std")]
pub mod io;
#[cfg(feature = "alloc")]
pub mod xof;

pub use algorithm::{AlgorithmMetadata, Capabilities, Capability, HashAlgorithm, OutputKind};
pub use digest::{Digest, DigestId, MAX_DIGEST_LEN};
#[cfg(feature = "alloc")]
pub use digest::{encode, encode_hex, parse, parse_hex};
pub use domain::DomainTag;
#[cfg(feature = "alloc")]
pub use domain::{hash_fields, hash_with_domain};
pub use error::HashError;
#[cfg(feature = "alloc")]
pub use hash::{hash, verify, Hasher};
#[cfg(feature = "std")]
pub use io::{hash_file, hash_reader, hash_reader_with_chunk_size, DEFAULT_CHUNK_SIZE};
