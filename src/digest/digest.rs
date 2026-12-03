// src/digest/digest.rs

use crate::algorithm::id::HashAlgorithm;
use crate::domain::domain::DomainTag;
use crate::error::HashError;

/// Maximum fixed output size across all currently supported algorithms.
pub const MAX_DIGEST_LEN: usize = 64;

/// The result of hashing an input with a specific algorithm, optionally
/// under a domain separation tag.
///
/// A `Digest` always knows which algorithm produced it, and — when
/// produced by `hash_with_domain` or `hash_fields` — which domain tag
/// it was bound to. This is what lets persisted digests and Merkle
/// manifests be interpreted without out-of-band context.
///
/// The internal buffer is bounded at [`MAX_DIGEST_LEN`]. XOF output that
/// exceeds this is not supported by this type; see the `xof` module.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Digest {
    algorithm: HashAlgorithm,
    domain: Option<DomainTag>,
    bytes: [u8; MAX_DIGEST_LEN],
    len: u8,
}

impl Digest {
    /// Construct a digest without a domain tag.
    ///
    /// This is the constructor for plain hashes (from `hash`).
    /// For domain-separated digests, use [`Digest::with_domain`].
    pub fn new(algorithm: HashAlgorithm, bytes: &[u8]) -> Result<Self, HashError> {
        Self::build(algorithm, None, bytes)
    }

    /// Construct a domain-separated digest.
    ///
    /// Called by `hash_with_domain` and `hash_fields`; direct use is
    /// uncommon but supported when reconstructing digests from raw parts.
    pub fn with_domain(
        algorithm: HashAlgorithm,
        domain: DomainTag,
        bytes: &[u8],
    ) -> Result<Self, HashError> {
        Self::build(algorithm, Some(domain), bytes)
    }

    fn build(
        algorithm: HashAlgorithm,
        domain: Option<DomainTag>,
        bytes: &[u8],
    ) -> Result<Self, HashError> {
        let expected = expected_fixed_len(algorithm);
        match expected {
            Some(n) if bytes.len() == n => {
                let mut buf = [0u8; MAX_DIGEST_LEN];
                buf[..n].copy_from_slice(bytes);
                let len = u8::try_from(n).map_err(|_| HashError::MalformedDigest {
                    reason: "digest length exceeds MAX_DIGEST_LEN",
                })?;
                Ok(Self {
                    algorithm,
                    domain,
                    bytes: buf,
                    len,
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
                let len = u8::try_from(n).map_err(|_| HashError::MalformedDigest {
                    reason: "digest length exceeds MAX_DIGEST_LEN",
                })?;
                Ok(Self {
                    algorithm,
                    domain,
                    bytes: buf,
                    len,
                })
            }
        }
    }

    /// Algorithm that produced this digest.
    pub const fn algorithm(&self) -> HashAlgorithm {
        self.algorithm
    }

    /// Optional domain separation tag bound to this digest.
    pub fn domain(&self) -> Option<&DomainTag> {
        self.domain.as_ref()
    }

    /// Raw digest bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// Byte length of the digest.
    pub fn len(&self) -> usize {
        usize::from(self.len)
    }

    /// Return `true` if the digest has zero byte length.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl core::fmt::Debug for Digest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut s = f.debug_struct("Digest");
        s.field("algorithm", &self.algorithm);
        if let Some(d) = &self.domain {
            s.field("domain", d);
        }
        s.field("len", &self.len);
        s.finish_non_exhaustive()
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
