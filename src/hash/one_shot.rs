// src/hash/one_shot.rs

use crate::algorithm::id::HashAlgorithm;
use crate::digest::digest::{Digest, MAX_DIGEST_LEN};
use crate::error::HashError;
use crate::traits::fixed_output::FixedOutput;

/// Hash `input` with the given algorithm and return a [`Digest`].
///
/// This is the simplest way to compute a hash. For large inputs, use
/// [`crate::hash::Hasher`] to stream input in chunks without buffering
/// the whole thing.
///
/// # Errors
///
/// Returns [`HashError::AlgorithmNotEnabled`] if the requested algorithm
/// is not compiled into the current build (feature gate disabled), or
/// [`HashError::UnknownAlgorithm`] if the algorithm is not recognized.
/// Adapter-specific errors are propagated unchanged.
///
/// # Example
///
/// ```rust,ignore
/// # // Ignored until Stage 3 lands a working adapter.
/// use resplix_hash::{hash, HashAlgorithm};
///
/// let d = hash(HashAlgorithm::Sha256, b"hello").unwrap();
/// assert_eq!(d.algorithm(), HashAlgorithm::Sha256);
/// assert_eq!(d.len(), 32);
/// ```
pub fn hash(algorithm: HashAlgorithm, input: &[u8]) -> Result<Digest, HashError> {
    let hasher = dispatch(algorithm)?;
    let mut buf = [0u8; MAX_DIGEST_LEN];
    let out_len = hasher.output_len();

    // Bounds check: the adapter is contractually obliged to honor
    // `output_len`, but a buggy adapter that reports >MAX_DIGEST_LEN would
    // cause a panic later. Convert to a clean error.
    if out_len > MAX_DIGEST_LEN {
        return Err(HashError::Io(format!(
            "adapter reported output_len {out_len} > MAX_DIGEST_LEN {MAX_DIGEST_LEN}"
        )));
    }

    if out_len > MAX_DIGEST_LEN {
        return Err(HashError::AdapterBug(format!(
            "adapter reported output_len {out_len} > MAX_DIGEST_LEN {MAX_DIGEST_LEN}"
        )));
    }

    hasher.hash_into(input, &mut buf[..out_len])?;
    Digest::new(algorithm, &buf[..out_len])
}