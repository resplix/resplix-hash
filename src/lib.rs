// src/lib.rs

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_debug_implementations)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod algorithm;
pub mod digest;
pub mod error;
pub mod traits;

#[cfg(feature = "alloc")]
pub mod hash;

pub use algorithm::{AlgorithmMetadata, HashAlgorithm, OutputKind};
pub use digest::{encode, encode_hex, parse, parse_hex, Digest, MAX_DIGEST_LEN};
pub use error::HashError;

#[cfg(feature = "alloc")]
pub use hash::{hash, verify, Hasher};