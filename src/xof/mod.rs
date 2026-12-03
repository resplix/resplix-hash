// src/xof/mod.rs

//! Extendable-output functions (XOF).
//!
//! Currently supports BLAKE3 (via its `finalize_xof` API). XOF output
//! is a stream of pseudorandom bytes derived from an input, with
//! prefix-consistency guarantees. See [`XofReader`] for the streaming
//! interface.

pub mod reader;

pub use reader::XofReader;

use alloc::boxed::Box;

use crate::algorithm::id::HashAlgorithm;
use crate::error::HashError;
use crate::traits::extendable_output::ExtendableOutput;

/// Produce `out.len()` bytes of XOF output from `input`.
///
/// # Errors
///
/// - [`HashError::AlgorithmNotEnabled`] if `algorithm` is not compiled
///   in, or if it doesn't support XOF (currently only BLAKE3 does).
/// - Any error from the underlying adapter.
///
/// # Example
///
/// ```rust,ignore
/// use resplix_hash::{xof::hash_xof, HashAlgorithm};
///
/// let mut out = [0u8; 100];
/// hash_xof(HashAlgorithm::Blake3, b"input", &mut out).unwrap();
/// // out is now 100 deterministic pseudorandom bytes
/// ```
pub fn hash_xof(
    algorithm: HashAlgorithm,
    input: &[u8],
    out: &mut [u8],
) -> Result<(), HashError> {
    // For XOF, the algorithm must implement ExtendableOutput. Only
    // BLAKE3 does, currently.
    match algorithm {
        #[cfg(feature = "blake3")]
        HashAlgorithm::Blake3 => {
            let adapter = crate::algorithms::blake3::Blake3Adapter;
            adapter.hash_xof_into(input, out)
        }
        // Any other algorithm — either not compiled in, or doesn't
        // support XOF.
        #[allow(unreachable_patterns)]
        other => Err(HashError::AlgorithmNotEnabled {
            algorithm: other.as_str(),
        }),
    }
}

/// Create a streaming XOF reader for `input`.
///
/// # Errors
///
/// As per [`hash_xof`].
///
/// # Note on implementation
///
/// The current implementation buffers the full `input` into the reader
/// (there's no way around this for BLAKE3's `OutputReader`, which
/// holds a finalized hash state). For large inputs, use `hash_xof` with
/// a pre-allocated output buffer instead. A streaming-input XOF reader
/// would require extending BLAKE3's API — not available today.
pub fn xof_reader(
    algorithm: HashAlgorithm,
    input: &[u8],
) -> Result<Box<dyn XofReader>, HashError> {
    match algorithm {
        #[cfg(feature = "blake3")]
        HashAlgorithm::Blake3 => {
            Ok(Box::new(Blake3XofReader::new(input)))
        }
        #[allow(unreachable_patterns)]
        other => Err(HashError::AlgorithmNotEnabled {
            algorithm: other.as_str(),
        }),
    }
}

#[cfg(feature = "blake3")]
#[derive(Debug)]
struct Blake3XofReader {
    inner: blake3::OutputReader,
}

#[cfg(feature = "blake3")]
impl Blake3XofReader {
    fn new(input: &[u8]) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(input);
        Self {
            inner: hasher.finalize_xof(),
        }
    }
}

#[cfg(feature = "blake3")]
impl XofReader for Blake3XofReader {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), HashError> {
        self.inner.fill(out);
        Ok(())
    }
}