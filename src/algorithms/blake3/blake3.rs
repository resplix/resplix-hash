// src/algorithms/blake3/blake3.rs

use crate::algorithm::id::HashAlgorithm;
use crate::error::HashError;
use crate::traits::extendable_output::ExtendableOutput;
use crate::traits::fixed_output::FixedOutput;
use crate::traits::hash_function::HashFunction;

/// Adapter for BLAKE3.
///
/// BLAKE3 supports both fixed-output mode (default 32-byte digest) and
/// extendable-output (XOF) mode. This adapter implements both traits:
///
/// - [`FixedOutput`] returns the standard 32-byte BLAKE3 digest, which is
///   what `hash()` and `Hasher` use.
/// - [`ExtendableOutput`] returns an arbitrary number of bytes, which is
///   what the future `xof::hash_xof()` entry point will use.
///
/// The two are consistent: the first `N` bytes of the extended output
/// equal the first `N` bytes of the fixed 32-byte output for `N <= 32`,
/// and equal the `N`-byte extended output for `N > 32`. This is a
/// defining property of BLAKE3 and is tested in `tests/vectors.rs`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Blake3Adapter;

impl HashFunction for Blake3Adapter {
    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::Blake3
    }
}

impl FixedOutput for Blake3Adapter {
    fn output_len(&self) -> usize {
        // BLAKE3's default output length.
        32
    }

    fn hash_into(&self, input: &[u8], out: &mut [u8]) -> Result<(), HashError> {
        debug_assert_eq!(out.len(), 32, "Blake3Adapter::hash_into: wrong out length");
        if out.len() != 32 {
            return Err(HashError::adapter_length_mismatch(
                "Blake3Adapter::hash_into",
                32,
                out.len(),
            ));
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(input);
        let mut reader = hasher.finalize_xof();
        reader.fill(out);
        Ok(())
    }
}

impl ExtendableOutput for Blake3Adapter {
    fn hash_xof_into(&self, input: &[u8], out: &mut [u8]) -> Result<(), HashError> {
        if out.is_empty() {
            return Ok(());
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(input);
        let mut reader = hasher.finalize_xof();
        reader.fill(out);
        Ok(())
    }
}

#[cfg(feature = "alloc")]
use crate::traits::streaming::StreamingHasher;
use crate::traits::streaming::{FixedFinalize, Update};

#[derive(Debug)]
pub struct Blake3Streaming {
    inner: blake3::Hasher,
}

impl Blake3Streaming {
    pub(crate) fn new() -> Self {
        Self {
            inner: blake3::Hasher::new(),
        }
    }
}

impl Update for Blake3Streaming {
    fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }
}

impl FixedFinalize for Blake3Streaming {
    fn output_len(&self) -> usize {
        32
    }

    fn finalize_into(self, out: &mut [u8]) -> Result<(), HashError> {
        debug_assert_eq!(
            out.len(),
            32,
            "Blake3Streaming::finalize_into: wrong out length"
        );
        if out.len() != 32 {
            return Err(HashError::adapter_length_mismatch(
                "Blake3Streaming::finalize_into",
                32,
                out.len(),
            ));
        }
        let mut reader = self.inner.finalize_xof();
        reader.fill(out);
        Ok(())
    }
}

#[cfg(feature = "alloc")]
impl StreamingHasher for Blake3Streaming {
    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::Blake3
    }

    fn output_len(&self) -> usize {
        FixedFinalize::output_len(self)
    }

    fn finalize_into_boxed(self: alloc::boxed::Box<Self>, out: &mut [u8]) -> Result<(), HashError> {
        (*self).finalize_into(out)
    }
}
