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
//! - `"resplix:file"` — contains `':'`, which is reserved as the wire-format
//!   separator.
//!
//! The tag is *not* the algorithm identifier. `HashAlgorithm::Sha256` is
//! what function is used; `DomainTag` is what the output means.

#[cfg(feature = "alloc")]
use alloc::{
    format,
    string::{String, ToString},
};
use core::hash::{Hash, Hasher as CoreHasher};

#[cfg(feature = "alloc")]
use crate::algorithm::id::HashAlgorithm;
#[cfg(feature = "alloc")]
use crate::digest::digest::{Digest, MAX_DIGEST_LEN};
#[cfg(feature = "alloc")]
use crate::error::HashError;
#[cfg(feature = "alloc")]
use crate::hash::Hasher;

#[cfg(feature = "alloc")]
use super::framing::framed_update;

/// A domain-separation tag.
///
/// Most tags are `&'static str` literals, which are allocation-free
/// and get embedded in the binary. Dynamic tags (parsed from a
/// manifest, read from a config file, built at runtime) use
/// `DomainTag::owned` (when `alloc` is enabled) and pay one `String`
/// allocation.
///
/// Tags must be non-empty and must not contain `':'` (which is reserved
/// as the digest wire-format field separator).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DomainTag(TagRepr);

#[derive(Debug, Clone)]
enum TagRepr {
    Static(&'static str),
    #[cfg(feature = "alloc")]
    Owned(String),
}

impl TagRepr {
    fn as_str(&self) -> &str {
        match self {
            Self::Static(s) => s,
            #[cfg(feature = "alloc")]
            Self::Owned(s) => s.as_str(),
        }
    }
}

impl PartialEq for TagRepr {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for TagRepr {}

impl Hash for TagRepr {
    fn hash<H: CoreHasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

const fn contains_colon(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b':' {
            return true;
        }
        i += 1;
    }
    false
}

impl DomainTag {
    /// Construct a `DomainTag` from a `&'static str`.
    ///
    /// This is the intended constructor for tags defined in source
    /// code. Zero allocation, zero runtime cost.
    ///
    /// # Panics
    ///
    /// Panics if `tag` is empty, or if `tag` contains `':'`. Both are
    /// programmer errors:
    ///
    /// - Empty: provides no separation, and is indistinguishable from
    ///   "no tag" on the wire.
    /// - Contains `':'`: would make the wire format
    ///   `"<algo>:<tag>:<hex>"` ambiguous.
    pub const fn new(tag: &'static str) -> Self {
        assert!(!tag.is_empty(), "DomainTag: tag must not be empty");
        assert!(
            !contains_colon(tag.as_bytes()),
            "DomainTag: tag must not contain ':'"
        );
        Self(TagRepr::Static(tag))
    }

    /// Construct a `DomainTag` from a runtime string.
    ///
    /// # Panics
    ///
    /// Panics if `tag` is empty or contains `':'`. See [`DomainTag::new`].
    #[cfg(feature = "alloc")]
    pub fn owned(tag: String) -> Self {
        assert!(!tag.is_empty(), "DomainTag: tag must not be empty");
        assert!(!tag.contains(':'), "DomainTag: tag must not contain ':'");
        Self(TagRepr::Owned(tag))
    }

    /// Fallible constructor for parser and untrusted-input use.
    ///
    /// Returns `Ok` if `tag` is valid (non-empty and contains no `':'`),
    /// or `Err` with a static reason string otherwise.
    #[cfg(feature = "alloc")]
    pub fn try_from_str(tag: &str) -> Result<Self, &'static str> {
        if tag.is_empty() {
            return Err("domain tag is empty");
        }
        if tag.contains(':') {
            return Err("domain tag contains ':'");
        }
        Ok(Self(TagRepr::Owned(tag.to_string())))
    }

    /// Access the tag as a string slice.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Access the tag as bytes.
    pub fn as_bytes(&self) -> &[u8] {
        self.as_str().as_bytes()
    }
}

impl core::fmt::Display for DomainTag {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Hash `input` under the given domain tag, returning a domain-tagged [`Digest`].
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
#[cfg(feature = "alloc")]
pub fn hash_with_domain(
    algorithm: HashAlgorithm,
    tag: &DomainTag,
    input: &[u8],
) -> Result<Digest, HashError> {
    let mut h = Hasher::new(algorithm)?;
    framed_update(&mut h, tag.as_bytes());
    framed_update(&mut h, input);

    let out_len = h.output_len();
    if out_len > MAX_DIGEST_LEN {
        return Err(HashError::AdapterBug(format!(
            "adapter reported output_len {out_len} > MAX_DIGEST_LEN {MAX_DIGEST_LEN}"
        )));
    }
    let mut buf = [0u8; MAX_DIGEST_LEN];
    h.finalize_into(&mut buf[..out_len])?;
    Digest::with_domain(algorithm, tag.clone(), &buf[..out_len])
}

/// Hash a sequence of fields under the given domain tag, returning a
/// domain-tagged [`Digest`].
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
#[cfg(feature = "alloc")]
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

    let out_len = h.output_len();
    if out_len > MAX_DIGEST_LEN {
        return Err(HashError::AdapterBug(format!(
            "adapter reported output_len {out_len} > MAX_DIGEST_LEN {MAX_DIGEST_LEN}"
        )));
    }
    let mut buf = [0u8; MAX_DIGEST_LEN];
    h.finalize_into(&mut buf[..out_len])?;
    Digest::with_domain(algorithm, tag.clone(), &buf[..out_len])
}
