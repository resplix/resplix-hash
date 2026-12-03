// src/algorithms/sha2/mod.rs

pub mod sha256;
pub mod sha512;

pub use sha256::{Sha256Adapter, Sha256Streaming};
pub use sha512::{Sha512Adapter, Sha512Streaming};
