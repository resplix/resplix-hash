// src/domain/domain.rs

//! Domain-separated hashing.
//!
//! A *domain tag* is a short, human-readable string identifying the
//! *purpose* of a hash — the protocol or format that will consume it.
//! Two different operations on the same bytes under different domain
//! tags produce different digests, which prevents cross-protocol
//! collisions.
//!
//! # Examples of good tags
//!
//! - `"resplix.file.v1"`
//! - `"resplix.manifest.v1"`
//! - `"resplix.merkle-leaf.v1"`
//! - `"resplix.merkle-node.v1"`
//!
//! # Examples of bad tags
//!
//! - `"file"` — too generic; collides with every other file-ish protocol.
//! - `"v1"` — encodes a version, not a purpose.
//! - `""` — rejected at construction.
//!
//! The tag is *not* the algorithm identifier. `HashAlgorithm::Sha256` is
//! what function is used; `DomainTag` is what the output means.

use crate::algorithm::id::HashAlgorithm;
use crate::digest::digest::Digest;
use crate::error::HashError;
use crate::hash::Hasher;

use super::framing::framed_update;

/// A domain-separation tag.
///
/// Most tags are `&'static str` literals, which are allocation-free
/// and get embedded in the binary. Dynamic tags (parsed from a
/// manifest, read from a config file, built at runtime) use
/// [`DomainTag::owned`] and pay one `String` allocation per hash
/// *setup* (not per byte).
///
/// The two constructors are named differently on purpose. A
/// `DomainTag` built from a literal is obviously cheap; one built
/// with `owned` is obviously not. Using a single `From<String>` impl
/// would hide the cost.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DomainTag(TagRepr);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum TagRepr {
    Static(&'static str),
    Owned(String),
}

impl DomainTag {
    /// Construct a `DomainTag` from a `&'static str`.
    ///
    /// This is the intended constructor for tags defined in source
    /// code. Zero allocation, zero runtime cost.
    ///
    /// # Panics
    ///
    /// Panics if `tag` is empty. An empty tag provides no domain
    /// separation (it's indistinguishable from no domain at all), so
    /// this is a programmer error, not a runtime condition.
    pub const fn new(tag: &'static str) -> Self {
        assert!(!tag.is_empty(), "DomainTag: tag must not be empty");
        Self(TagRepr::Static(tag))
    }

    /// Construct a `DomainTag` from a runtime string.
    ///
    /// # Panics
    ///
    /// Panics if `tag` is empty. See [`DomainTag::new`].
    pub fn owned(tag: String) -> Self {
        assert!(!tag.is_empty(), "DomainTag: tag must not be empty");
        Self(TagRepr::Owned(tag))
    }

    /// Access the tag as bytes.
    pub fn as_bytes(&self) -> &[u8] {
        match &self.0 {
            TagRepr::Static(s) => s.as_bytes(),
            TagRepr::Owned(s) => s.as_bytes(),
        }
    }
}

impl core::fmt::Display for DomainTag {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match &self.0 {
            TagRepr::Static(s) => f.write_str(s),
            TagRepr::Owned(s) => f.write_str(s),
        }
    }
}

/// Hash `input` under the given domain tag.
///
/// Equivalent to:
///
/// ```text
/// Hasher(algo).update(tag_len).update(tag).update(input_len).update(input).finalize()
/// ```
///
/// The tag is length-prefixed, so `hash("a", "bc")` and
/// `hash("ab", "c")` produce different digests.
///
/// # Example
///
/// ```rust,ignore
/// use resplix_hash::{domain::{DomainTag, hash_with_domain}, HashAlgorithm};
///
/// let tag = DomainTag::new("resplix.file.v1");
/// let d = hash_with_domain(HashAlgorithm::Sha256, &tag, b"hello").unwrap();
/// ```
pub fn hash_with_domain(
    algorithm: HashAlgorithm,
    tag: &DomainTag,
    input: &[u8],
) -> Result<Digest, HashError> {
    let mut h = Hasher::new(algorithm)?;
    framed_update(&mut h, tag.as_bytes());
    framed_update(&mut h, input);
    h.finalize()
}

/// Hash a sequence of fields under the given domain tag.
///
/// Each field is length-prefixed independently. This is the correct
/// way to hash structured data — hashing `[a, b]` as a *sequence*
/// produces a different digest from hashing `[a ‖ b]` as a single
/// field, even when the byte contents are identical.
///
/// # Example
///
/// ```rust,ignore
/// use resplix_hash::{domain::{DomainTag, hash_fields}, HashAlgorithm};
///
/// let tag = DomainTag::new("resplix.manifest-entry.v1");
/// let d = hash_fields(HashAlgorithm::Sha256, &tag, &[b"path", b"digest"]).unwrap();
/// ```
pub fn hash_fields(
    algorithm: HashAlgorithm,
    tag: &DomainTag,
    fields: &[&[u8]],
) -> Result<Digest, HashError> {
    let mut h = Hasher::new(algorithm)?;
    framed_update(&mut h, tag.as_bytes());
    // The field *count* is also length-prefixed (as a u64), so
    // `hash_fields(tag, &[a])` differs from `hash_fields(tag, &[a, b])`
    // even when `a` and `b` are empty.
    let count = fields.len() as u64;
    h.update(&count.to_le_bytes());
    for field in fields {
        framed_update(&mut h, field);
    }
    h.finalize()
}