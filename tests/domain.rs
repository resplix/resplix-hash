// tests/domain.rs

//! Domain separation and framing behavior.

use resplix_hash::{hash, hash_fields, hash_with_domain, DomainTag, HashAlgorithm};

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
        assert_ne!(a.as_bytes(), b.as_bytes(), "domain tags did not separate for {}", algo);
        // Both are still the same length.
        assert_eq!(a.len(), b.len());
        // And the algorithm tag is preserved.
        assert_eq!(a.algorithm(), algo);
        assert_eq!(b.algorithm(), algo);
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
        assert_ne!(a.as_bytes(), b.as_bytes(), "framing boundary not distinguished for {}", algo);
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
// DomainTag::new with empty string panics (at compile time if it's in
// a const context; at runtime otherwise).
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