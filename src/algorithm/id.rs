// src/algorithm/id.rs

use crate::error::HashError;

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

    /// Parse a stable identifier back into an algorithm.
    ///
    /// This does **not** check whether the algorithm is compiled into the
    /// current build. That check belongs in the adapter layer.
    pub fn from_str(s: &str) -> Result<Self, HashError> {
        match s {
            "sha256" => Ok(Self::Sha256),
            "sha512" => Ok(Self::Sha512),
            "sha3-256" => Ok(Self::Sha3_256),
            "blake3" => Ok(Self::Blake3),
            "crc32c" => Ok(Self::Crc32c),
            other => Err(HashError::UnknownAlgorithm {
                identifier: other.to_string(),
            }),
        }
    }
}

impl core::fmt::Display for HashAlgorithm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}