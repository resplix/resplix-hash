// src/lib.rs (updated)

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_debug_implementations)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod algorithm;
pub mod digest;
pub mod error;
pub mod hash;
pub mod traits;

pub use algorithm::{AlgorithmMetadata, HashAlgorithm, OutputKind};
pub use digest::Digest;
pub use error::HashError;
pub use hash::{hash, verify, Hasher};

#[cfg(feature = "alloc")]
pub mod hash;

#[cfg(feature = "alloc")]
pub use hash::{hash, verify, Hasher};