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

use crate::algorithms;

/// Resolve an algorithm tag into a concrete adapter.
///
/// This is the single point where `HashAlgorithm` (a runtime value) becomes
/// a compile-time-known adapter type. Every feature gate lives here and
/// nowhere else. Adding a new algorithm means adding one arm.
///
/// # Return type
///
/// `Box<dyn FixedOutput + Send + Sync>` rather than a generic. Why:
///
/// - The runtime algorithm tag is inherently dynamic (from a manifest, a
///   CLI flag, a URL parameter).
/// - The adapters are tiny (`ZeroSizedType` or a small struct holding a
///   context pointer); the `Box` costs one allocation per hash *call*,
///   which is noise compared to the hash itself.
/// - Generic dispatch would force every caller to be generic over the
///   adapter, which then infects the public API with type parameters.
///
/// If profiling ever shows the allocation matters (it won't, but if it
/// does), we can add a specialized `hash_static<F: FixedOutput>` alongside
/// this one without changing the public surface.
pub(crate) fn dispatch(
    algorithm: HashAlgorithm,
) -> Result<Box<dyn FixedOutput + Send + Sync>, HashError> {
    match algorithm {
        #[cfg(feature = "sha2")]
        HashAlgorithm::Sha256 => Ok(Box::new(algorithms::sha2::Sha256Adapter)),

        #[cfg(feature = "sha2")]
        HashAlgorithm::Sha512 => Ok(Box::new(algorithms::sha2::Sha512Adapter)),

        #[cfg(feature = "sha3")]
        HashAlgorithm::Sha3_256 => Ok(Box::new(algorithms::sha3::Sha3_256Adapter)),

        #[cfg(feature = "blake3")]
        HashAlgorithm::Blake3 => Ok(Box::new(algorithms::blake3::Blake3Adapter)),

        #[cfg(feature = "checksum")]
        HashAlgorithm::Crc32c => Ok(Box::new(algorithms::checksum::Crc32cAdapter)),

        #[allow(unreachable_patterns)]
        other => Err(HashError::AlgorithmNotEnabled {
            algorithm: other.as_str(),
        }),
    }
}