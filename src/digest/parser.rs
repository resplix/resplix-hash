// src/digest/parser.rs

//! Parsing for [`Digest`] from the canonical text format.
//!
//! Accepts both two-segment (`<algorithm>:<hex>`) and three-segment
//! (`<algorithm>:<domain>:<hex>`) forms. Strict by design: no
//! whitespace trimming, no uppercase hex, no `0x` prefix, no alternate
//! separators.

use crate::algorithm::id::HashAlgorithm;
use crate::digest::digest::{Digest, MAX_DIGEST_LEN};
use crate::domain::domain::DomainTag;
use crate::error::HashError;

/// Parse a canonical `<algorithm>:<hex>` or `<algorithm>:<domain>:<hex>` digest.
///
/// # Errors
///
/// - [`HashError::MalformedDigest`] for any structural problem
///   (no colon, empty algorithm, empty or invalid domain tag, empty hex,
///   odd hex length, non-hex character, wrong hex length for the algorithm).
/// - [`HashError::UnknownAlgorithm`] if the algorithm identifier is
///   not recognized.
/// - [`HashError::AlgorithmMismatch`] is *not* produced here — it's for
///   higher-level verification (`verify`).
///
/// # Example
///
/// ```rust,ignore
/// use resplix_hash::parse;
/// let d = parse("sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08").unwrap();
/// assert_eq!(d.algorithm(), resplix_hash::HashAlgorithm::Sha256);
/// ```
pub fn parse(s: &str) -> Result<Digest, HashError> {
    let (algo_str, rest) = s.split_once(':').ok_or(HashError::MalformedDigest {
        reason: "missing ':' separator",
    })?;

    if algo_str.is_empty() {
        return Err(HashError::MalformedDigest {
            reason: "empty algorithm identifier",
        });
    }
    if rest.is_empty() {
        return Err(HashError::MalformedDigest {
            reason: "empty hex payload",
        });
    }

    let algorithm = HashAlgorithm::from_str(algo_str)?;

    let (domain, hex_str) = match rest.rsplit_once(':') {
        None => (None, rest),
        Some((tag, hex)) => {
            if hex.is_empty() {
                return Err(HashError::MalformedDigest {
                    reason: "empty hex payload",
                });
            }
            let tag = DomainTag::try_from_str(tag)
                .map_err(|reason| HashError::MalformedDigest { reason })?;
            (Some(tag), hex)
        }
    };

    let (bytes, byte_len) = decode_hex_bytes(algorithm, hex_str)?;

    match domain {
        None => Digest::new(algorithm, &bytes[..byte_len]),
        Some(tag) => Digest::with_domain(algorithm, tag, &bytes[..byte_len]),
    }
}

/// Parse only the hex portion, given an already-known algorithm.
///
/// Useful when a manifest declares its algorithm at the top and stores
/// each digest as bare hex below.
pub fn parse_hex(algorithm: HashAlgorithm, hex_str: &str) -> Result<Digest, HashError> {
    let (bytes, byte_len) = decode_hex_bytes(algorithm, hex_str)?;
    Digest::new(algorithm, &bytes[..byte_len])
}

fn decode_hex_bytes(
    algorithm: HashAlgorithm,
    hex_str: &str,
) -> Result<([u8; MAX_DIGEST_LEN], usize), HashError> {
    if hex_str.is_empty() {
        return Err(HashError::MalformedDigest {
            reason: "empty hex payload",
        });
    }
    if let Some(expected) = expected_hex_len_for(algorithm) {
        if hex_str.len() != expected {
            return Err(HashError::MalformedDigest {
                reason: "hex length does not match algorithm",
            });
        }
    }
    if hex_str.len() % 2 != 0 {
        return Err(HashError::MalformedDigest {
            reason: "odd hex length",
        });
    }

    let byte_len = hex_str.len() / 2;
    if byte_len > MAX_DIGEST_LEN {
        return Err(HashError::MalformedDigest {
            reason: "hex payload exceeds MAX_DIGEST_LEN",
        });
    }

    let mut bytes = [0u8; MAX_DIGEST_LEN];
    for (dst, pair) in bytes[..byte_len]
        .iter_mut()
        .zip(hex_str.as_bytes().chunks_exact(2))
    {
        let hi = hex_digit(pair[0])?;
        let lo = hex_digit(pair[1])?;
        *dst = (hi << 4) | lo;
    }
    Ok((bytes, byte_len))
}

/// Hex length in characters for a given algorithm, when it's fixed.
fn expected_hex_len_for(algo: HashAlgorithm) -> Option<usize> {
    match algo {
        HashAlgorithm::Sha256 => Some(64),
        HashAlgorithm::Sha512 => Some(128),
        HashAlgorithm::Sha3_256 => Some(64),
        HashAlgorithm::Crc32c => Some(8),
        HashAlgorithm::Blake3 => None, // default 32 (64 hex), extensible
    }
}

#[inline]
fn hex_digit(b: u8) -> Result<u8, HashError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        // Note: we do NOT accept b'A'..=b'F'. Uppercase hex is rejected.
        _ => Err(HashError::MalformedDigest {
            reason: "non-lowercase-hex character",
        }),
    }
}
