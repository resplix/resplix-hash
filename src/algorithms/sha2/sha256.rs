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
            return Err(HashError::AdapterBug(format!(
                "Sha256Adapter::hash_into: expected 32-byte out, got {}",
                out.len()
            )));
        }
        let mut hasher = sha2::Sha256::new();
        hasher.update(input);
        let result = hasher.finalize();
        out.copy_from_slice(&result);
        Ok(())
    }
}