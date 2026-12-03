// src/algorithm/id.rs

use crate::error::HashError;

use super::capabilities::Capabilities;
use super::metadata::AlgorithmMetadata;

/// Stable algorithm identity.
///
/// The string identifiers returned by [`Self::as_str`] are part of the public
/// contract: they appear in persisted digests, Merkle manifests, and content
/// IDs. **Do not change them after release.**
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HashAlgorithm {
    Sha256,
    Sha512,
    Sha3_256,
    Blake3,
    Crc32c,
}

impl HashAlgorithm {
    /// All known algorithm variants in deterministic order.
    pub const ALL: &'static [Self] = &[
        Self::Sha256,
        Self::Sha512,
        Self::Sha3_256,
        Self::Blake3,
        Self::Crc32c,
    ];

    /// Stable lowercase identifier used in serialized digests.
    ///
    /// This is the value that appears before the `:` in a digest string,
    /// e.g. `"sha256"` in `"sha256:9f86d0..."`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
            Self::Sha3_256 => "sha3-256",
            Self::Blake3 => "blake3",
            Self::Crc32c => "crc32c",
        }
    }

    /// Return static metadata for this algorithm.
    pub const fn metadata(self) -> AlgorithmMetadata {
        AlgorithmMetadata::for_algorithm(self)
    }

    /// Return static capability flags for this algorithm.
    pub const fn capabilities(self) -> Capabilities {
        Capabilities::for_algorithm(self)
    }

    /// Return `true` if this algorithm's implementation is enabled in the
    /// current build via Cargo feature flags.
    pub const fn is_enabled(self) -> bool {
        match self {
            Self::Sha256 | Self::Sha512 => cfg!(feature = "sha2"),
            Self::Sha3_256 => cfg!(feature = "sha3"),
            Self::Blake3 => cfg!(feature = "blake3"),
            Self::Crc32c => cfg!(feature = "checksum"),
        }
    }

    /// Parse a stable identifier back into an algorithm.
    ///
    /// This does **not** check whether the algorithm is compiled into the
    /// current build. That check belongs in the adapter layer.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Result<Self, HashError> {
        match s {
            "sha256" => Ok(Self::Sha256),
            "sha512" => Ok(Self::Sha512),
            "sha3-256" => Ok(Self::Sha3_256),
            "blake3" => Ok(Self::Blake3),
            "crc32c" => Ok(Self::Crc32c),
            #[cfg(feature = "alloc")]
            other => Err(HashError::UnknownAlgorithm {
                identifier: alloc::string::ToString::to_string(other),
            }),
            #[cfg(not(feature = "alloc"))]
            _ => Err(HashError::MalformedDigest {
                reason: "unknown algorithm identifier",
            }),
        }
    }
}

impl core::str::FromStr for HashAlgorithm {
    type Err = HashError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_str(s)
    }
}

impl core::fmt::Display for HashAlgorithm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}
