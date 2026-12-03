// src/algorithms/sha2/sha512.rs

use sha2::Digest as _;

use crate::algorithm::id::HashAlgorithm;
use crate::error::HashError;
use crate::traits::fixed_output::FixedOutput;
use crate::traits::hash_function::HashFunction;

/// Adapter for SHA-512 as defined in FIPS 180-4.
#[derive(Debug, Clone, Copy, Default)]
pub struct Sha512Adapter;

impl HashFunction for Sha512Adapter {
    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::Sha512
    }
}

impl FixedOutput for Sha512Adapter {
    fn output_len(&self) -> usize {
        64
    }

    fn hash_into(&self, input: &[u8], out: &mut [u8]) -> Result<(), HashError> {
        debug_assert_eq!(out.len(), 64, "Sha512Adapter::hash_into: wrong out length");
        if out.len() != 64 {
            return Err(HashError::adapter_length_mismatch(
                "Sha512Adapter::hash_into",
                64,
                out.len(),
            ));
        }
        let mut hasher = sha2::Sha512::new();
        hasher.update(input);
        let result = hasher.finalize();
        out.copy_from_slice(&result);
        Ok(())
    }
}

#[cfg(feature = "alloc")]
use crate::traits::streaming::StreamingHasher;
use crate::traits::streaming::{FixedFinalize, Update};

#[derive(Debug)]
pub struct Sha512Streaming {
    inner: sha2::Sha512,
}

impl Sha512Streaming {
    pub(crate) fn new() -> Self {
        Self {
            inner: sha2::Sha512::new(),
        }
    }
}

impl Update for Sha512Streaming {
    fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }
}

impl FixedFinalize for Sha512Streaming {
    fn output_len(&self) -> usize {
        64
    }

    fn finalize_into(self, out: &mut [u8]) -> Result<(), HashError> {
        debug_assert_eq!(
            out.len(),
            64,
            "Sha512Streaming::finalize_into: wrong out length"
        );
        if out.len() != 64 {
            return Err(HashError::adapter_length_mismatch(
                "Sha512Streaming::finalize_into",
                64,
                out.len(),
            ));
        }
        let result = self.inner.finalize();
        out.copy_from_slice(&result);
        Ok(())
    }
}

#[cfg(feature = "alloc")]
impl StreamingHasher for Sha512Streaming {
    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::Sha512
    }

    fn output_len(&self) -> usize {
        FixedFinalize::output_len(self)
    }

    fn finalize_into_boxed(self: alloc::boxed::Box<Self>, out: &mut [u8]) -> Result<(), HashError> {
        (*self).finalize_into(out)
    }
}
