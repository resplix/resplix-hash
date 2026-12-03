// src/algorithms/sha2/sha256.rs

use sha2::Digest as _;

use crate::algorithm::id::HashAlgorithm;
use crate::error::HashError;
use crate::traits::fixed_output::FixedOutput;
use crate::traits::hash_function::HashFunction;

/// Adapter for SHA-256 as defined in FIPS 180-4.
///
/// Stateless. Each call constructs a fresh `sha2::Sha256` hasher
/// internally, which is how the `sha2` crate is designed to be used.
#[derive(Debug, Clone, Copy, Default)]
pub struct Sha256Adapter;

impl HashFunction for Sha256Adapter {
    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::Sha256
    }
}

impl FixedOutput for Sha256Adapter {
    fn output_len(&self) -> usize {
        32
    }

    fn hash_into(&self, input: &[u8], out: &mut [u8]) -> Result<(), HashError> {
        debug_assert_eq!(out.len(), 32, "Sha256Adapter::hash_into: wrong out length");
        if out.len() != 32 {
            return Err(HashError::adapter_length_mismatch(
                "Sha256Adapter::hash_into",
                32,
                out.len(),
            ));
        }
        let mut hasher = sha2::Sha256::new();
        hasher.update(input);
        let result = hasher.finalize();
        out.copy_from_slice(&result);
        Ok(())
    }
}

#[cfg(feature = "alloc")]
use crate::traits::streaming::StreamingHasher;
use crate::traits::streaming::{FixedFinalize, Update};

/// Streaming hasher for SHA-256.
///
/// Created by internal streaming dispatch; not part of the
/// public API. Holds the `sha2::Sha256` state internally and feeds it
/// bytes as they arrive.
#[derive(Debug)]
pub struct Sha256Streaming {
    inner: sha2::Sha256,
}

impl Sha256Streaming {
    pub(crate) fn new() -> Self {
        Self {
            inner: sha2::Sha256::new(),
        }
    }
}

impl Update for Sha256Streaming {
    fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }
}

impl FixedFinalize for Sha256Streaming {
    fn output_len(&self) -> usize {
        32
    }

    fn finalize_into(self, out: &mut [u8]) -> Result<(), HashError> {
        debug_assert_eq!(
            out.len(),
            32,
            "Sha256Streaming::finalize_into: wrong out length"
        );
        if out.len() != 32 {
            return Err(HashError::adapter_length_mismatch(
                "Sha256Streaming::finalize_into",
                32,
                out.len(),
            ));
        }
        let result = self.inner.finalize();
        out.copy_from_slice(&result);
        Ok(())
    }
}

#[cfg(feature = "alloc")]
impl StreamingHasher for Sha256Streaming {
    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::Sha256
    }

    fn output_len(&self) -> usize {
        FixedFinalize::output_len(self)
    }

    fn finalize_into_boxed(self: alloc::boxed::Box<Self>, out: &mut [u8]) -> Result<(), HashError> {
        (*self).finalize_into(out)
    }
}
