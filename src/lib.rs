// src/lib.rs (minimal for now)
// Leave traits/, hash/, algorithms/, etc. as empty //! TODO placeholders for now.

#![forbid(unsafe_code)]
#![deny(missing_debug_implementations)]

pub mod algorithm;
pub mod digest;
pub mod error;

pub use algorithm::{AlgorithmMetadata, HashAlgorithm, OutputKind};
pub use digest::Digest;
pub use error::HashError;