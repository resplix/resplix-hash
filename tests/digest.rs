// tests/digest.rs

//! Direct tests for `Digest` and `DigestId` invariants, length validation,
//! domain-tag attachment, and `Debug` formatting.

use resplix_hash::{Digest, DigestId, DomainTag, HashAlgorithm, HashError, MAX_DIGEST_LEN};

#[test]
fn fixed_digest_accepts_exact_length_only() {
    let valid = [0x11u8; 32];
    let d = Digest::new(HashAlgorithm::Sha256, &valid).unwrap();
    assert_eq!(d.algorithm(), HashAlgorithm::Sha256);
    assert_eq!(d.len(), 32);
    assert!(!d.is_empty());
    assert_eq!(d.as_bytes(), &valid);
    assert!(d.domain().is_none());

    assert!(matches!(
        Digest::new(HashAlgorithm::Sha256, &[0u8; 31]),
        Err(HashError::MalformedDigest { .. })
    ));
    assert!(matches!(
        Digest::new(HashAlgorithm::Sha256, &[0u8; 33]),
        Err(HashError::MalformedDigest { .. })
    ));
}

#[test]
fn extendable_digest_validates_bounds() {
    assert!(matches!(
        Digest::new(HashAlgorithm::Blake3, &[]),
        Err(HashError::MalformedDigest { .. })
    ));

    let max = [0x22u8; MAX_DIGEST_LEN];
    let d = Digest::new(HashAlgorithm::Blake3, &max).unwrap();
    assert_eq!(d.len(), MAX_DIGEST_LEN);

    let too_long = [0x22u8; MAX_DIGEST_LEN + 1];
    assert!(matches!(
        Digest::new(HashAlgorithm::Blake3, &too_long),
        Err(HashError::MalformedDigest { .. })
    ));
}

#[test]
fn digest_with_domain_preserves_tag_and_debug_format() {
    let tag = DomainTag::new("resplix.digest-test.v1");
    let d = Digest::with_domain(HashAlgorithm::Sha256, tag.clone(), &[0xab; 32]).unwrap();
    assert_eq!(d.domain(), Some(&tag));

    let dbg = format!("{d:?}");
    assert!(dbg.contains("Sha256"));
    assert!(dbg.contains("resplix.digest-test.v1"));

    let id = DigestId::from(d.clone());
    assert_eq!(id.algorithm(), HashAlgorithm::Sha256);
    assert_eq!(id.domain(), Some(&tag));
    assert_eq!(id.as_bytes(), d.as_bytes());
    assert_eq!(id.as_ref(), &d);
    assert_eq!(id.into_digest(), d);
}
