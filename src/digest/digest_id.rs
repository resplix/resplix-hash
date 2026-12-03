// src/digest/digest_id.rs

//! Strongly-typed content identifier wrapper around [`Digest`].
//!
//! [`DigestId`] distinguishes a digest acting as a *content address* or
//! *object identifier* from an arbitrary computed digest in APIs that mix
//! both (such as Merkle stores, manifests, and content-addressed caches).

use crate::algorithm::id::HashAlgorithm;
use crate::digest::digest::Digest;
use crate::domain::domain::DomainTag;
#[cfg(feature = "alloc")]
use crate::error::HashError;

/// A content-addressed identifier backed by a [`Digest`].
///
/// Thin newtype over [`Digest`] for APIs that want type-level distinction
/// between a raw digest and a canonical object identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DigestId(Digest);

impl DigestId {
    /// Wrap a [`Digest`] as a [`DigestId`].
    pub const fn new(digest: Digest) -> Self {
        Self(digest)
    }

    /// Borrow the underlying [`Digest`].
    pub const fn as_digest(&self) -> &Digest {
        &self.0
    }

    /// Unwrap into the underlying [`Digest`].
    pub fn into_digest(self) -> Digest {
        self.0
    }

    /// Algorithm that produced the underlying digest.
    pub const fn algorithm(&self) -> HashAlgorithm {
        self.0.algorithm()
    }

    /// Optional domain tag attached to the underlying digest.
    pub fn domain(&self) -> Option<&DomainTag> {
        self.0.domain()
    }

    /// Raw digest bytes.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Encode this identifier in the canonical `<algorithm>[:<domain>]:<hex>` format.
    #[cfg(feature = "alloc")]
    pub fn encode(&self) -> alloc::string::String {
        crate::digest::encoding::encode(&self.0)
    }

    /// Parse a canonical `<algorithm>[:<domain>]:<hex>` string into a [`DigestId`].
    #[cfg(feature = "alloc")]
    pub fn parse(s: &str) -> Result<Self, HashError> {
        crate::digest::parser::parse(s).map(Self)
    }
}

impl From<Digest> for DigestId {
    fn from(digest: Digest) -> Self {
        Self(digest)
    }
}

impl From<DigestId> for Digest {
    fn from(id: DigestId) -> Self {
        id.0
    }
}

impl AsRef<Digest> for DigestId {
    fn as_ref(&self) -> &Digest {
        &self.0
    }
}

#[cfg(feature = "alloc")]
impl core::fmt::Display for DigestId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.encode())
    }
}

#[cfg(feature = "alloc")]
impl core::str::FromStr for DigestId {
    type Err = HashError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for DigestId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for DigestId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Digest::deserialize(deserializer).map(Self)
    }
}
