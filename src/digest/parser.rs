// src/digest/parser.rs

//! Parsing for [`Digest`] from the canonical text format.
//!
//! Strict by design: no whitespace trimming, no uppercase hex, no `0x`
//! prefix, no alternate separators. If the input was written by
//! [`super::encoding::encode`], it parses. If it wasn't, it probably
//! doesn't — and the error message says why.

use crate::algorithm::id::HashAlgorithm;
use crate::digest::digest::Digest;
use crate::error::HashError;

/// Parse a canonical `<algorithm>:<hex>` digest.
///
/// # Errors
///
/// - [`HashError::MalformedDigest`] for any structural problem
///   (no colon, empty algorithm, empty hex, odd hex length, non-hex
///   character, wrong hex length for the algorithm).
/// - [`HashError::UnknownAlgorithm`] if the algorithm identifier is
///   not recognized.
/// - [`HashError::AlgorithmMismatch`] is *not* produced here — it's for
///   higher-level verification (`verify`).
///
/// # Example
///
/// ```rust,ignore
/// # use resplix_hash::parse;
/// let d = parse("sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08").unwrap();
/// assert_eq!(d.algorithm(), resplix_hash::HashAlgorithm::Sha256);
/// ```
pub fn parse(s: &str) -> Result<Digest, HashError> {
    let (algo_str, hex_str) = s.split_once(':').ok_or(HashError::MalformedDigest {
        reason: "missing ':' separator",
    })?;

    if algo_str.is_empty() {
        return Err(HashError::MalformedDigest {
            reason: "empty algorithm identifier",
        });
    }
    if hex_str.is_empty() {
        return Err(HashError::MalformedDigest {
            reason: "empty hex payload",
        });
    }

    let algorithm = HashAlgorithm::from_str(algo_str)?;

    // Validate hex length before doing any per-character work, so we get
    // the specific error before a potentially expensive scan.
    let expected_len = expected_hex_len_for(algorithm);
    if let Some(expected) = expected_len {
        if hex_str.len() != expected {
            return Err(HashError::MalformedDigest {
                reason: "hex length does not match algorithm",
            });
        }
    }

    let byte_len = hex_str.len() / 2;
    let mut bytes = [0u8; crate::digest::digest::MAX_DIGEST_LEN];
    if byte_len > bytes.len() {
        return Err(HashError::MalformedDigest {
            reason: "hex payload exceeds MAX_DIGEST_LEN",
        });
    }

    let hex_bytes = hex_str.as_bytes();
    for i in 0..byte_len {
        let hi = hex_digit(hex_bytes[i * 2])?;
        let lo = hex_digit(hex_bytes[i * 2 + 1])?;
        bytes[i] = (hi << 4) | lo;
    }

    Digest::new(algorithm, &bytes[..byte_len])
}

/// Parse only the hex portion, given an already-known algorithm.
///
/// Useful when a manifest declares its algorithm at the top and stores
/// each digest as bare hex below.
pub fn parse_hex(algorithm: HashAlgorithm, hex_str: &str) -> Result<Digest, HashError> {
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
    let mut bytes = [0u8; crate::digest::digest::MAX_DIGEST_LEN];
    if byte_len > bytes.len() {
        return Err(HashError::MalformedDigest {
            reason: "hex payload exceeds MAX_DIGEST_LEN",
        });
    }
    let hex_bytes = hex_str.as_bytes();
    for i in 0..byte_len {
        let hi = hex_digit(hex_bytes[i * 2])?;
        let lo = hex_digit(hex_bytes[i * 2 + 1])?;
        bytes[i] = (hi << 4) | lo;
    }
    Digest::new(algorithm, &bytes[..byte_len])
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