// src/algorithm/metadata.rs

use super::capabilities::Capabilities;
use super::id::HashAlgorithm;

/// Whether the algorithm produces a fixed or variable-length output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputKind {
    /// Fixed-size output (SHA-256, BLAKE3's default mode).
    Fixed { length: usize },
    /// Extendable output (XOF).
    Extendable { default_length: usize },
    /// Checksum with a small fixed width.
    Checksum { length: usize },
}

/// Static properties of an algorithm.
///
/// This is separate from [`HashAlgorithm`] so that identity stays stable
/// while metadata can be extended without churn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlgorithmMetadata {
    pub algorithm: HashAlgorithm,
    pub output: OutputKind,
    pub cryptographic: bool,
    pub streaming: bool,
    pub keyed: bool,
    pub domain_separation: bool,
}

impl AlgorithmMetadata {
    pub const fn for_algorithm(algo: HashAlgorithm) -> Self {
        match algo {
            HashAlgorithm::Sha256 => Self {
                algorithm: algo,
                output: OutputKind::Fixed { length: 32 },
                cryptographic: true,
                streaming: true,
                keyed: false,
                domain_separation: false,
            },
            HashAlgorithm::Sha512 => Self {
                algorithm: algo,
                output: OutputKind::Fixed { length: 64 },
                cryptographic: true,
                streaming: true,
                keyed: false,
                domain_separation: false,
            },
            HashAlgorithm::Sha3_256 => Self {
                algorithm: algo,
                output: OutputKind::Fixed { length: 32 },
                cryptographic: true,
                streaming: true,
                keyed: false,
                domain_separation: false,
            },
            HashAlgorithm::Blake3 => Self {
                algorithm: algo,
                // BLAKE3 defaults to 32 bytes but is extensible.
                output: OutputKind::Extendable { default_length: 32 },
                cryptographic: true,
                streaming: true,
                keyed: true,
                domain_separation: true,
            },
            HashAlgorithm::Crc32c => Self {
                algorithm: algo,
                output: OutputKind::Checksum { length: 4 },
                cryptographic: false,
                streaming: true,
                keyed: false,
                domain_separation: false,
            },
        }
    }

    /// Return the [`Capabilities`] bitset corresponding to this metadata.
    pub const fn capabilities(self) -> Capabilities {
        Capabilities::from_metadata(self)
    }
}
