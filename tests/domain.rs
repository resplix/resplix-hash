// tests/domain.rs

//! Domain separation and framing behavior.

#![cfg(feature = "alloc")]

use resplix_hash::{hash, hash_fields, hash_with_domain, verify, DomainTag, HashAlgorithm};

#[allow(clippy::vec_init_then_push)]
fn algorithms() -> Vec<HashAlgorithm> {
    #[allow(unused_mut)]
    let mut v = Vec::new();
    #[cfg(feature = "sha2")]
    v.push(HashAlgorithm::Sha256);
    #[cfg(feature = "blake3")]
    v.push(HashAlgorithm::Blake3);
    v
}

// ---------------------------------------------------------------------------
// Domain separation: different tags, same input, different digest.
// ---------------------------------------------------------------------------

#[test]
fn different_domains_produce_different_digests() {
    let tag_a = DomainTag::new("resplix.test.a");
    let tag_b = DomainTag::new("resplix.test.b");
    let input = b"same input";

    for algo in algorithms() {
        let a = hash_with_domain(algo, &tag_a, input).unwrap();
        let b = hash_with_domain(algo, &tag_b, input).unwrap();
        assert_ne!(
            a.as_bytes(),
            b.as_bytes(),
            "domain tags did not separate for {algo}"
        );
        assert_eq!(a.len(), b.len());
        assert_eq!(a.algorithm(), algo);
        assert_eq!(b.algorithm(), algo);
        assert_eq!(a.domain(), Some(&tag_a));
        assert_eq!(b.domain(), Some(&tag_b));
    }
}

// ---------------------------------------------------------------------------
// Domain-separated hash differs from plain hash.
// ---------------------------------------------------------------------------

#[test]
fn domain_separated_differs_from_plain() {
    let tag = DomainTag::new("resplix.test.v1");
    let input = b"hello";

    for algo in algorithms() {
        let plain = hash(algo, input).unwrap();
        let domained = hash_with_domain(algo, &tag, input).unwrap();
        assert_ne!(plain.as_bytes(), domained.as_bytes());
        assert!(plain.domain().is_none());
        assert_eq!(domained.domain(), Some(&tag));
    }
}

// ---------------------------------------------------------------------------
// Verification respects domain tags.
// ---------------------------------------------------------------------------

#[test]
fn verify_domain_tagged_digest() {
    let tag = DomainTag::new("resplix.test.verify.v1");
    let input = b"authenticated payload";

    for algo in algorithms() {
        let d = hash_with_domain(algo, &tag, input).unwrap();
        verify(input, &d).unwrap();
        verify(b"tampered", &d).unwrap_err();
    }
}

// ---------------------------------------------------------------------------
// Framing: `hash("a", "bc")` differs from `hash("ab", "c")`.
// ---------------------------------------------------------------------------

#[test]
fn framing_disambiguates_boundaries() {
    let tag = DomainTag::new("resplix.test.framing");

    for algo in algorithms() {
        let a = hash_fields(algo, &tag, &[b"a", b"bc"]).unwrap();
        let b = hash_fields(algo, &tag, &[b"ab", b"c"]).unwrap();
        assert_ne!(
            a.as_bytes(),
            b.as_bytes(),
            "framing boundary not distinguished for {algo}"
        );
        assert_eq!(a.domain(), Some(&tag));
    }
}

// ---------------------------------------------------------------------------
// Framing: `hash([""])` differs from `hash([])`.
// ---------------------------------------------------------------------------

#[test]
fn empty_vs_single_empty_field() {
    let tag = DomainTag::new("resplix.test.v1");

    for algo in algorithms() {
        let empty_list = hash_fields(algo, &tag, &[]).unwrap();
        let one_empty = hash_fields(algo, &tag, &[b""]).unwrap();
        assert_ne!(empty_list.as_bytes(), one_empty.as_bytes());
    }
}

// ---------------------------------------------------------------------------
// DomainTag validation: empty and colon-containing tags are rejected.
// ---------------------------------------------------------------------------

#[test]
#[should_panic(expected = "tag must not be empty")]
fn empty_static_tag_panics() {
    let _ = DomainTag::new("");
}

#[test]
#[should_panic(expected = "tag must not be empty")]
fn empty_owned_tag_panics() {
    let _ = DomainTag::owned(String::new());
}

#[test]
#[should_panic(expected = "tag must not contain ':'")]
fn colon_static_tag_panics() {
    let _ = DomainTag::new("resplix:file.v1");
}

#[test]
#[should_panic(expected = "tag must not contain ':'")]
fn colon_owned_tag_panics() {
    let _ = DomainTag::owned("resplix:file.v1".to_string());
}

#[test]
fn try_from_str_validates_tags() {
    assert!(DomainTag::try_from_str("resplix.file.v1").is_ok());
    assert!(DomainTag::try_from_str("").is_err());
    assert!(DomainTag::try_from_str("resplix:file.v1").is_err());
}
