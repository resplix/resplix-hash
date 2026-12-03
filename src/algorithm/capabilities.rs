// src/algorithm/capabilities.rs

//! Algorithm capability flags and queries.
//!
//! [`Capabilities`] provides a compact, `no_std`-compatible bitset describing
//! the properties of a [`HashAlgorithm`]. Use it to enforce policy at runtime
//! (for example, rejecting non-cryptographic checksums in security-sensitive
//! verification paths) without matching on every algorithm variant.

use super::id::HashAlgorithm;
use super::metadata::{AlgorithmMetadata, OutputKind};

/// Individual capability supported by an algorithm.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[must_use]
pub enum Capability {
    /// Collision-resistant and preimage-resistant cryptographic hash.
    Cryptographic,
    /// Supports incremental `Hasher` streaming input.
    Streaming,
    /// Supports a native keyed mode in the underlying primitive.
    Keyed,
    /// Supports native domain separation in the underlying primitive.
    DomainSeparation,
    /// Produces extendable output (XOF) of arbitrary length.
    ExtendableOutput,
}

/// Bitset of [`Capability`] flags for an algorithm or policy requirement.
///
/// ```rust
/// use resplix_hash::{Capabilities, Capability, HashAlgorithm};
///
/// let sha256_caps = Capabilities::for_algorithm(HashAlgorithm::Sha256);
/// assert!(sha256_caps.contains(Capability::Cryptographic));
/// assert!(!sha256_caps.contains(Capability::ExtendableOutput));
///
/// let crc_caps = Capabilities::for_algorithm(HashAlgorithm::Crc32c);
/// assert!(!crc_caps.contains(Capability::Cryptographic));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Capabilities(u8);

impl Capabilities {
    /// Empty capability set.
    pub const NONE: Self = Self(0);
    /// Cryptographic collision and preimage resistance.
    pub const CRYPTOGRAPHIC: Self = Self(1 << 0);
    /// Incremental streaming support.
    pub const STREAMING: Self = Self(1 << 1);
    /// Native keyed hashing support.
    pub const KEYED: Self = Self(1 << 2);
    /// Native domain separation support.
    pub const DOMAIN_SEPARATION: Self = Self(1 << 3);
    /// Extendable-output (XOF) support.
    pub const EXTENDABLE_OUTPUT: Self = Self(1 << 4);

    /// Compute the static capabilities for `algo`.
    pub const fn for_algorithm(algo: HashAlgorithm) -> Self {
        Self::from_metadata(AlgorithmMetadata::for_algorithm(algo))
    }

    /// Derive capabilities from an [`AlgorithmMetadata`] descriptor.
    pub const fn from_metadata(meta: AlgorithmMetadata) -> Self {
        let mut bits = 0u8;
        if meta.cryptographic {
            bits |= Self::CRYPTOGRAPHIC.0;
        }
        if meta.streaming {
            bits |= Self::STREAMING.0;
        }
        if meta.keyed {
            bits |= Self::KEYED.0;
        }
        if meta.domain_separation {
            bits |= Self::DOMAIN_SEPARATION.0;
        }
        if matches!(meta.output, OutputKind::Extendable { .. }) {
            bits |= Self::EXTENDABLE_OUTPUT.0;
        }
        Self(bits)
    }

    /// Convert a single [`Capability`] into a [`Capabilities`] bitset.
    pub const fn from_capability(cap: Capability) -> Self {
        match cap {
            Capability::Cryptographic => Self::CRYPTOGRAPHIC,
            Capability::Streaming => Self::STREAMING,
            Capability::Keyed => Self::KEYED,
            Capability::DomainSeparation => Self::DOMAIN_SEPARATION,
            Capability::ExtendableOutput => Self::EXTENDABLE_OUTPUT,
        }
    }

    /// Return `true` if `cap` is present in this set.
    pub const fn contains(self, cap: Capability) -> bool {
        let mask = Self::from_capability(cap).0;
        (self.0 & mask) == mask
    }

    /// Return `true` if every flag in `required` is present in `self`.
    pub const fn supports_all(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    /// Return the union of `self` and `other`.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Return `true` if no capabilities are set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Raw bit representation.
    pub const fn bits(self) -> u8 {
        self.0
    }
}

impl core::ops::BitOr for Capabilities {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl core::ops::BitOrAssign for Capabilities {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}
