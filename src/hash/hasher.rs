// src/hash/hasher.rs

use alloc::{boxed::Box, format};

use crate::algorithm::id::HashAlgorithm;
use crate::digest::digest::{Digest, MAX_DIGEST_LEN};
use crate::error::HashError;
use crate::traits::streaming::StreamingHasher;

use super::dispatch_streaming::dispatch_streaming;

/// Incremental hashing interface.
///
/// Feed bytes with [`update`](Self::update), then call
/// [`finalize`](Self::finalize) to produce the [`Digest`].
///
/// # Streaming
///
/// `Hasher` is genuinely streaming: bytes passed to `update` are fed
/// directly into the underlying algorithm's incremental state, with no
/// intermediate buffering of the full input. Memory usage is O(1) with
/// respect to input length.
///
/// # Example
///
/// ```rust,ignore
/// use resplix_hash::hash::Hasher;
/// use resplix_hash::HashAlgorithm;
///
/// let mut h = Hasher::new(HashAlgorithm::Sha256).unwrap();
/// h.update(b"hello ");
/// h.update(b"world");
/// let d = h.finalize().unwrap();
/// assert_eq!(d.len(), 32);
/// ```
pub struct Hasher {
    algorithm: HashAlgorithm,
    inner: Box<dyn StreamingHasher>,
}

impl core::fmt::Debug for Hasher {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Don't derive: the boxed adapter's Debug output would expose
        // algorithm-internal state and clutter logs. We expose the
        // algorithm tag and the fact that it's a live streaming hasher.
        f.debug_struct("Hasher")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

impl Hasher {
    /// Create a new streaming hasher for `algorithm`.
    ///
    /// # Errors
    ///
    /// Returns [`HashError::AlgorithmNotEnabled`] if the algorithm is not
    /// compiled into the current build.
    pub fn new(algorithm: HashAlgorithm) -> Result<Self, HashError> {
        let inner = dispatch_streaming(algorithm)?;
        Ok(Self { algorithm, inner })
    }

    /// Algorithm identity of this hasher.
    pub fn algorithm(&self) -> HashAlgorithm {
        self.algorithm
    }

    /// Output length in bytes for this hasher's algorithm.
    pub fn output_len(&self) -> usize {
        self.inner.output_len()
    }

    /// Append bytes to the hash input.
    ///
    /// Can be called any number of times, with any chunk sizes. The
    /// digest produced at [`finalize`](Self::finalize) is identical
    /// regardless of how the input was split across `update` calls.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Consume the hasher, producing a [`Digest`] of everything fed to
    /// [`update`](Self::update).
    ///
    /// # Errors
    ///
    /// As per [`super::one_shot::hash`]. In practice, only fails if an
    /// adapter violates its contract.
    pub fn finalize(self) -> Result<Digest, HashError> {
        let out_len = self.inner.output_len();
        if out_len > MAX_DIGEST_LEN {
            return Err(HashError::AdapterBug(format!(
                "adapter reported output_len {out_len} > MAX_DIGEST_LEN {MAX_DIGEST_LEN}"
            )));
        }
        let mut buf = [0u8; MAX_DIGEST_LEN];
        self.inner.finalize_into_boxed(&mut buf[..out_len])?;
        Digest::new(self.algorithm, &buf[..out_len])
    }

    /// Finalize into a caller-provided buffer, without constructing a
    /// `Digest`.
    ///
    /// Used by `crate::domain` to construct domain-tagged digests. Most
    /// callers want [`finalize`](Self::finalize) instead.
    ///
    /// # Errors
    ///
    /// As per [`finalize`](Self::finalize). Also errors if `out.len()`
    /// doesn't match the algorithm's output length.
    pub fn finalize_into(self, out: &mut [u8]) -> Result<(), HashError> {
        let out_len = self.inner.output_len();
        if out.len() != out_len {
            return Err(HashError::AdapterBug(format!(
                "Hasher::finalize_into: expected {out_len}-byte buffer, got {}",
                out.len()
            )));
        }
        self.inner.finalize_into_boxed(out)
    }
}
