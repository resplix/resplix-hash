// src/algorithms/sha3/sha3_256.rs

use sha3::Digest as _;

use crate::algorithm::id::HashAlgorithm;
use crate::error::HashError;
use crate::traits::fixed_output::FixedOutput;
use crate::traits::hash_function::HashFunction;

/// Adapter for SHA3-256 as defined in FIPS 202.
///
/// SHA3-256 is distinct from SHA-256: different padding, different
/// construction (Keccak sponge vs. Merkle–Damgård), different output for
/// every input. The stable identifier is `sha3-256` (hyphen), matching
/// NIST naming, and is intentionally different from `sha256`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Sha3_256Adapter;

impl HashFunction for Sha3_256Adapter {
    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::Sha3_256
    }
}

impl FixedOutput for Sha3_256Adapter {
    fn output_len(&self) -> usize {
        32
    }

    fn hash_into(&self, input: &[u8], out: &mut [u8]) -> Result<(), HashError> {
        debug_assert_eq!(
            out.len(),
            32,
            "Sha3_256Adapter::hash_into: wrong out length"
        );
        if out.len() != 32 {
            return Err(HashError::adapter_length_mismatch(
                "Sha3_256Adapter::hash_into",
                32,
                out.len(),
            ));
        }
        let mut hasher = sha3::Sha3_256::new();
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
pub struct Sha3_256Streaming {
    inner: sha3::Sha3_256,
}

impl Sha3_256Streaming {
    pub(crate) fn new() -> Self {
        Self {
            inner: sha3::Sha3_256::new(),
        }
    }
}

impl Update for Sha3_256Streaming {
    fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }
}

impl FixedFinalize for Sha3_256Streaming {
    fn output_len(&self) -> usize {
        32
    }

    fn finalize_into(self, out: &mut [u8]) -> Result<(), HashError> {
        debug_assert_eq!(
            out.len(),
            32,
            "Sha3_256Streaming::finalize_into: wrong out length"
        );
        if out.len() != 32 {
            return Err(HashError::adapter_length_mismatch(
                "Sha3_256Streaming::finalize_into",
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
impl StreamingHasher for Sha3_256Streaming {
    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::Sha3_256
    }

    fn output_len(&self) -> usize {
        FixedFinalize::output_len(self)
    }

    fn finalize_into_boxed(self: alloc::boxed::Box<Self>, out: &mut [u8]) -> Result<(), HashError> {
        (*self).finalize_into(out)
    }
}
