// src/traits/mod.rs

pub mod extendable_output;
pub mod fixed_output;
pub mod hash_function;

pub use extendable_output::ExtendableOutput;
pub use fixed_output::FixedOutput;
pub use hash_function::HashFunction;