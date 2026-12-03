// src/execution/batch.rs

//! Sequential batch hashing.
//!
//! This is the baseline implementation. Parallel execution (`parallel`)
//! must produce identical output; any divergence is a bug in the parallel
//! path.

use alloc::vec::Vec;

use crate::algorithm::id::HashAlgorithm;
use crate::digest::digest::Digest;
use crate::error::HashError;
use crate::hash::Hasher;

/// Hash each input with `algorithm`, in order, sequentially.
///
/// The `i`-th output corresponds to the `i`-th input. Hashing is
/// performed one input at a time, on the calling thread.
///
/// # Errors
///
/// - [`HashError::AlgorithmNotEnabled`] if `algorithm` is not compiled
///   in. Returned before any hashing begins.
/// - Any error from an individual hash. The partial results are
///   discarded; on error, no digests are returned.
pub fn hash_batch(algorithm: HashAlgorithm, inputs: &[&[u8]]) -> Result<Vec<Digest>, HashError> {
    // Fail fast: if the algorithm isn't enabled, report before any work.
    let _ = Hasher::new(algorithm)?;

    let mut out = Vec::with_capacity(inputs.len());
    for input in inputs {
        let mut h = Hasher::new(algorithm)?;
        h.update(input);
        out.push(h.finalize()?);
    }
    Ok(out)
}

/// Convenience wrapper for callers with owned `Vec<Vec<u8>>`.
///
/// Consumes `inputs` and hashes each element sequentially. The
/// `Vec<&[u8]>` we build internally borrows from `inputs`; the borrow
/// lives only for the duration of the call.
#[allow(clippy::needless_pass_by_value)]
pub fn hash_batch_owned(
    algorithm: HashAlgorithm,
    inputs: Vec<Vec<u8>>,
) -> Result<Vec<Digest>, HashError> {
    let slices: Vec<&[u8]> = inputs.iter().map(Vec::as_slice).collect();
    hash_batch(algorithm, &slices)
}
