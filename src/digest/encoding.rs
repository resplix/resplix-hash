// src/digest/encoding.rs

//! Text encoding for [`Digest`].
//!
//! The wire format is:
//!
//! ```text
//! <algorithm-identifier>:<lowercase-hex>
//! <algorithm-identifier>:<domain-tag>:<lowercase-hex>
//! ```
//!
//! For example:
//!
//! - `sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08`
//! - `sha256:resplix.file.v1:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08`
//!
//! This format is **stable**. It appears in Merkle manifests, persisted
//! content IDs, and Storefront records. Changing it (byte order, hex
//! casing, the colon separator) breaks every digest ever written to disk.

use alloc::string::String;

use crate::digest::digest::Digest;

/// Encode a digest in the canonical `<algorithm>:<hex>` or
/// `<algorithm>:<domain>:<hex>` format.
///
/// # Example
///
/// ```rust,ignore
/// use resplix_hash::{hash, HashAlgorithm, encode};
/// let d = hash(HashAlgorithm::Sha256, b"hello").unwrap();
/// let s = encode(&d);
/// assert!(s.starts_with("sha256:"));
/// assert_eq!(s.len(), "sha256:".len() + 64);
/// ```
pub fn encode(digest: &Digest) -> String {
    let algo_str = digest.algorithm().as_str();
    let hex_len = digest.len() * 2;
    let domain_len = digest.domain().map_or(0, |d| d.as_str().len() + 1);

    let mut out = String::with_capacity(algo_str.len() + 1 + domain_len + hex_len);
    out.push_str(algo_str);
    out.push(':');
    if let Some(domain) = digest.domain() {
        out.push_str(domain.as_str());
        out.push(':');
    }
    for byte in digest.as_bytes() {
        out.push(lower_nibble(byte >> 4));
        out.push(lower_nibble(byte & 0x0f));
    }
    out
}

/// Encode only the hex portion (no algorithm prefix, no domain tag).
///
/// **Lossy for domain-tagged digests:** the domain tag is discarded.
/// If you're encoding a domain-separated digest for persistence, use
/// [`encode`] instead — it preserves the tag.
pub fn encode_hex(digest: &Digest) -> String {
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest.as_bytes() {
        out.push(lower_nibble(byte >> 4));
        out.push(lower_nibble(byte & 0x0f));
    }
    out
}

#[inline]
fn lower_nibble(n: u8) -> char {
    debug_assert!(n < 16);
    // 0..=9 -> '0'..='9' ; 10..=15 -> 'a'..='f'
    char::from(b'0' + n + if n < 10 { 0 } else { b'a' - b'0' - 10 })
}
