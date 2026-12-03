// src/hash/dispatch_streaming.rs

use alloc::boxed::Box;

use crate::algorithm::id::HashAlgorithm;
use crate::error::HashError;
use crate::traits::streaming::StreamingHasher;

#[allow(unused_imports)] // used by every algorithm arm; unused in no-feature builds
use crate::algorithms;

/// Resolve an algorithm tag into a fresh streaming adapter.
///
/// Mirrors [`super::one_shot::dispatch`] but returns a stateful
/// hasher instead of a stateless one-shot adapter.
///
/// # Why not merge with `dispatch`?
///
/// Because `Hasher` needs to hold a *mutable* object across `update`
/// calls, while `hash()` needs a stateless object it can call once. A
/// single `Box<dyn _>` type that supported both would be larger, more
/// dynamic, and would still have to be boxed. Two `dispatch` functions,
/// each returning exactly what its caller needs, keeps each call site's
/// requirements explicit.
pub(crate) fn dispatch_streaming(
    algorithm: HashAlgorithm,
) -> Result<Box<dyn StreamingHasher>, HashError> {
    match algorithm {
        #[cfg(feature = "sha2")]
        HashAlgorithm::Sha256 => Ok(Box::new(algorithms::sha2::Sha256Streaming::new())),

        #[cfg(feature = "sha2")]
        HashAlgorithm::Sha512 => Ok(Box::new(algorithms::sha2::Sha512Streaming::new())),

        #[cfg(feature = "sha3")]
        HashAlgorithm::Sha3_256 => Ok(Box::new(algorithms::sha3::Sha3_256Streaming::new())),

        #[cfg(feature = "blake3")]
        HashAlgorithm::Blake3 => Ok(Box::new(algorithms::blake3::Blake3Streaming::new())),

        #[cfg(feature = "checksum")]
        HashAlgorithm::Crc32c => Ok(Box::new(algorithms::checksum::Crc32cStreaming::new())),

        #[allow(unreachable_patterns)]
        other => Err(HashError::AlgorithmNotEnabled {
            algorithm: other.as_str(),
        }),
    }
}
