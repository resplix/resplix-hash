// src/algorithms/checksum/crc32c.rs

use crate::algorithm::id::HashAlgorithm;
use crate::error::HashError;
use crate::traits::fixed_output::FixedOutput;
use crate::traits::hash_function::HashFunction;

/// Adapter for CRC-32C (Castagnoli), as defined in RFC 3720 §12.1.
///
/// **This is not a cryptographic hash.** `AlgorithmMetadata::cryptographic`
/// is `false`, and callers must check that field before treating a
/// `Crc32c` digest as a security primitive. CRC-32C detects accidental
/// corruption; it does not resist deliberate modification.
///
/// The output is 4 bytes, big-endian (network byte order), matching the
/// convention used by iSCSI, ext4, and Btrfs on-disk checksums. If a
/// downstream format expects little-endian, that conversion happens at
/// the format boundary — not here.
#[derive(Debug, Clone, Copy, Default)]
pub struct Crc32cAdapter;

impl HashFunction for Crc32cAdapter {
    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::Crc32c
    }
}

impl FixedOutput for Crc32cAdapter {
    fn output_len(&self) -> usize {
        4
    }

    fn hash_into(&self, input: &[u8], out: &mut [u8]) -> Result<(), HashError> {
        debug_assert_eq!(out.len(), 4, "Crc32cAdapter::hash_into: wrong out length");
        if out.len() != 4 {
            return Err(HashError::adapter_length_mismatch(
                "Crc32cAdapter::hash_into",
                4,
                out.len(),
            ));
        }
        let crc = crc32c::crc32c(input);
        out.copy_from_slice(&crc.to_be_bytes());
        Ok(())
    }
}

#[cfg(feature = "alloc")]
use crate::traits::streaming::StreamingHasher;
use crate::traits::streaming::{FixedFinalize, Update};

#[derive(Debug)]
pub struct Crc32cStreaming {
    crc: u32,
}

impl Crc32cStreaming {
    pub(crate) fn new() -> Self {
        Self { crc: 0 }
    }
}

impl Update for Crc32cStreaming {
    fn update(&mut self, data: &[u8]) {
        // `crc32c_append` computes the running CRC-32C given the previous
        // value. This is exactly the streaming interface.
        self.crc = crc32c::crc32c_append(self.crc, data);
    }
}

impl FixedFinalize for Crc32cStreaming {
    fn output_len(&self) -> usize {
        4
    }

    fn finalize_into(self, out: &mut [u8]) -> Result<(), HashError> {
        debug_assert_eq!(
            out.len(),
            4,
            "Crc32cStreaming::finalize_into: wrong out length"
        );
        if out.len() != 4 {
            return Err(HashError::adapter_length_mismatch(
                "Crc32cStreaming::finalize_into",
                4,
                out.len(),
            ));
        }
        out.copy_from_slice(&self.crc.to_be_bytes());
        Ok(())
    }
}

#[cfg(feature = "alloc")]
impl StreamingHasher for Crc32cStreaming {
    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::Crc32c
    }

    fn output_len(&self) -> usize {
        FixedFinalize::output_len(self)
    }

    fn finalize_into_boxed(self: alloc::boxed::Box<Self>, out: &mut [u8]) -> Result<(), HashError> {
        (*self).finalize_into(out)
    }
}
