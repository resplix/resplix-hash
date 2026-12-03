// src/traits/mod.rs

pub mod extendable_output;
pub mod fixed_output;
pub mod hash_function;
pub mod streaming;

pub use extendable_output::ExtendableOutput;
pub use fixed_output::FixedOutput;
pub use hash_function::HashFunction;
pub use streaming::{FixedFinalize, Update};

#[cfg(feature = "alloc")]
pub use streaming::StreamingHasher;
