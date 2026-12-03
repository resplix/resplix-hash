// src/hash/hasher.rs

use alloc::vec::Vec;

use crate::algorithm::id::HashAlgorithm;
use crate::digest::digest::Digest;
use crate::error::HashError;
use crate::traits::fixed_output::FixedOutput;

use super::one_shot::dispatch;

/// Incremental hashing interface.
///
/// Feed bytes with [`update`](Self::update), then call
/// [`finalize`](Self::finalize) to produce the [`Digest`].
///
/// # Implementation note
///
/// The current implementation buffers all input in memory and hashes it
/// once at `finalize()` time. This is correct and sufficient for Stage 2.
/// True streaming (calling the algorithm's `update` as bytes arrive) is
/// deferred to Stage 3, when the `FixedOutput` trait is extended (or
/// supplemented) with an `Update`/`Finalize` pair. The public API of
/// `Hasher` will not change.
///
/// # Example
///
/// ```rust,ignore
/// # // Ignored until Stage 3 lands a working adapter.
/// use resplix_hash::hash::Hasher;
/// use resplix_hash::HashAlgorithm;
///
/// let mut h = Hasher::new(HashAlgorithm::Sha256).unwrap();
/// h.update(b"hello ");
/// h.update(b"world");
/// let d = h.finalize().unwrap();
/// assert_eq!(d.len(), 32);
/// ```
#[derive(Debug)]
pub struct Hasher {
    algorithm: HashAlgorithm,
    buffer: Vec<u8>,
}

impl Hasher {
    /// Create a new streaming hasher for `algorithm`.
    ///
    /// # Errors
    ///
    /// Returns [`HashError::AlgorithmNotEnabled`] if the algorithm is not
    /// compiled into the current build.
    pub fn new(algorithm: HashAlgorithm) -> Result<Self, HashError> {
        // Validate the algorithm is available *now*, not at finalize() time.
        // This makes the feature-gate failure surface at the earliest
        // possible moment.
        let _ = dispatch(algorithm)?;
        Ok(Self {
            algorithm,
            buffer: Vec::new(),
        })
    }

    /// Algorithm identity of this hasher.
    pub fn algorithm(&self) -> HashAlgorithm {
        self.algorithm
    }

    /// Append bytes to the hash input.
    pub fn update(&mut self, data: &[u8]) {
        self.buffer.extend_from_slice(data);
    }

    /// Consume the hasher, producing a [`Digest`] of everything fed to
    /// [`update`](Self::update).
    ///
    /// # Errors
    ///
    /// As per [`super::one_shot::hash`]. In practice, only fails if an
    /// adapter violates its contract.
    pub fn finalize(self) -> Result<Digest, HashError> {
        let adapter: Box<dyn FixedOutput + Send + Sync> = dispatch(self.algorithm)?;
        let mut buf = [0u8; crate::digest::digest::MAX_DIGEST_LEN];
        let out_len = adapter.output_len();
        if out_len > crate::digest::digest::MAX_DIGEST_LEN {
            return Err(HashError::AdapterBug(format!(
                "adapter reported output_len {out_len} > MAX_DIGEST_LEN"
            )));
        }
        adapter.hash_into(&self.buffer, &mut buf[..out_len])?;
        Digest::new(self.algorithm, &buf[..out_len])
    }
}