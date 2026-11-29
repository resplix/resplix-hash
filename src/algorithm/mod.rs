// src/algorithm/mod.rs

pub mod id;
pub mod metadata;
pub mod capabilities; // empty for now; add when you define Capability flags

pub use id::HashAlgorithm;
pub use metadata::{AlgorithmMetadata, OutputKind};