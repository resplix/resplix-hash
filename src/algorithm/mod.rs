// src/algorithm/mod.rs

pub mod capabilities;
pub mod id;
pub mod metadata;

pub use capabilities::{Capabilities, Capability};
pub use id::HashAlgorithm;
pub use metadata::{AlgorithmMetadata, OutputKind};
