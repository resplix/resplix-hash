// src/digest/digest.rs

use crate::algorithm::id::HashAlgorithm;
use crate::error::HashError;

/// Maximum fixed output size across all currently supported algorithms.
pub const MAX_DIGEST_LEN: usize = 64;

/// The result of hashing an input with a specific algorithm.
///
/// A `Digest` always knows which algorithm produced it. This is deliberate:
/// persisted digests and Merkle manifests need to remain interpretable
/// without out-of-band context.
///
/// The internal buffer is bounded at [`MAX_DIGEST_LEN`]. XOF output that
/// exceeds this is not supported by this type; see the `xof` module when it
/// lands.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Digest {
    algorithm: HashAlgorithm,
    bytes: [u8; MAX_DIGEST_LEN],
    len: u8,
}

impl Digest {
    /// Construct a digest, validating that the byte length matches the
    /// algorithm's fixed-output size.
    pub fn new(algorithm: HashAlgorithm, bytes: &[u8]) -> Result<Self, HashError> {
        let expected = expected_fixed_len(algorithm);
        match expected {
            Some(n) if bytes.len() == n => {
                let mut buf = [0u8; MAX_DIGEST_LEN];
                buf[..n].copy_from_slice(bytes);
                Ok(Self {
                    algorithm,
                    bytes: buf,
                    len: n as u8,
                })
            }
            Some(n) => Err(HashError::MalformedDigest {
                reason: if bytes.len() > n {
                    "digest longer than algorithm's output size"
                } else {
                    "digest shorter than algorithm's output size"
                },
            }),
            None => {
                // Extendable-output algorithms: accept any length up to MAX.
                if bytes.is_empty() || bytes.len() > MAX_DIGEST_LEN {
                    return Err(HashError::MalformedDigest {
                        reason: "extendable digest length out of range",
                    });
                }
                let n = bytes.len();
                let mut buf = [0u8; MAX_DIGEST_LEN];
                buf[..n].copy_from_slice(bytes);
                Ok(Self {
                    algorithm,
                    bytes: buf,
                    len: n as u8,
                })
            }
        }
    }

    pub const fn algorithm(&self) -> HashAlgorithm {
        self.algorithm
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    pub fn len(&self) -> usize {
        self.len as usize
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Returns the fixed output length for algorithms that mandate one.
/// Returns `None` for extendable-output algorithms.
fn expected_fixed_len(algo: HashAlgorithm) -> Option<usize> {
    match algo {
        HashAlgorithm::Sha256 => Some(32),
        HashAlgorithm::Sha512 => Some(64),
        HashAlgorithm::Sha3_256 => Some(32),
        HashAlgorithm::Crc32c => Some(4),
        HashAlgorithm::Blake3 => None, // default 32, but extensible
    }
}