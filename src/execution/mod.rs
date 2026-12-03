// src/execution/mod.rs

//! Batch and parallel execution.
//!
//! Sequential batch ([`batch`]) is always available. Parallel batch
//! ([`parallel`]) requires the `parallel` feature.

pub mod batch;

#[cfg(feature = "parallel")]
pub mod parallel;

pub use batch::{hash_batch, hash_batch_owned};

#[cfg(feature = "parallel")]
pub use parallel::hash_batch_parallel;