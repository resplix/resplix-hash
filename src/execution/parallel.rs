// src/execution/parallel.rs

//! Parallel batch hashing.
//!
//! Requires the `parallel` feature (which implies `std`). Uses rayon's
//! work-stealing thread pool. Output is **byte-identical** to
//! [`super::batch::hash_batch`] for the same input.

use rayon::prelude::*;

use crate::algorithm::id::HashAlgorithm;
use crate::digest::digest::Digest;
use crate::error::HashError;
use crate::hash::Hasher;

/// Hash each input with `algorithm`, in parallel, using rayon.
///
/// The `i`-th output corresponds to the `i`-th input. The digest bytes
/// are identical to [`super::batch::hash_batch`] — parallelism changes
/// *when* the work happens, never *what* is computed.
///
/// # Errors
///
/// - [`HashError::AlgorithmNotEnabled`] if `algorithm` is not compiled
///   in. Returned before any hashing begins.
/// - Any error from an individual hash. Because rayon short-circuits on
///   the first error via `Result` collection, the *first* error (in an
///   unspecified order) is returned; work already in flight finishes.
///
/// # Performance
///
/// The optimal `inputs.len()` for parallel dispatch depends on input
/// size and core count. For small inputs (< 64 KiB each), the per-task
/// overhead can dominate. Rule of thumb:
///
/// - `inputs.len() >= 4 * num_cpus` and total bytes > a few MiB:
///   parallel wins.
/// - Fewer inputs or smaller total: sequential is faster.
///
/// The crate does not decide this for you; callers pick. A future
/// `hash_batch_auto` could benchmark and decide, but the crossover is
/// workload-specific and a wrong heuristic is worse than none.
pub fn hash_batch_parallel(
    algorithm: HashAlgorithm,
    inputs: &[&[u8]],
) -> Result<Vec<Digest>, HashError> {
    // Fail fast, same as sequential.
    let _ = Hasher::new(algorithm)?;

    // `par_iter` requires the collection to be `IntoParallelIterator`.
    // `&[&[u8]]` is, because `&T: Sync` when `T: Sync`, and `&[u8]: Sync`.
    inputs
        .par_iter()
        .map(|input| {
            let mut h = Hasher::new(algorithm)?;
            h.update(input);
            h.finalize()
        })
        .collect()
}
