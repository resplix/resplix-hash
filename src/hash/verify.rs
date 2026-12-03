// src/hash/verify.rs

use crate::digest::digest::Digest;
use crate::error::HashError;

use super::one_shot::hash;

/// Verify that `input` hashes to `expected`.
///
/// Comparison is **constant-time** with respect to the digest bytes, so
/// this function does not leak timing information about *where* a
/// mismatch occurs. This matters when the expected digest is
/// attacker-influenced (e.g., a checksum supplied over a network channel).
///
/// Both the algorithm and any attached [`crate::DomainTag`] are taken
/// from `expected`, not supplied separately. Passing them separately
/// would invite bugs where the caller verifies against the wrong
/// algorithm or domain.
///
/// # Errors
///
/// Returns [`HashError::VerificationFailed`] if the digest does not match.
/// Otherwise returns the same errors as [`hash`].
///
/// # Example
///
/// ```rust,ignore
/// use resplix_hash::{hash, HashAlgorithm};
/// use resplix_hash::hash::verify;
///
/// let d = hash(HashAlgorithm::Sha256, b"hello").unwrap();
/// verify(b"hello", &d).unwrap();
/// verify(b"goodbye", &d).unwrap_err();
/// ```
pub fn verify(input: &[u8], expected: &Digest) -> Result<(), HashError> {
    let actual = match expected.domain() {
        Some(tag) => crate::domain::hash_with_domain(expected.algorithm(), tag, input)?,
        None => hash(expected.algorithm(), input)?,
    };
    if constant_time_eq(actual.as_bytes(), expected.as_bytes()) {
        Ok(())
    } else {
        Err(HashError::VerificationFailed)
    }
}

/// Constant-time byte-slice comparison.
///
/// Both slices must be the same length; callers guarantee this because
/// both come from `Digest::as_bytes()` with the same algorithm. If they
/// aren't, we return `false` — this branch itself is not constant-time
/// but the length is not secret.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
