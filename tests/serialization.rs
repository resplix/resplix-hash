// tests/serialization.rs

//! Golden tests for the canonical digest text format.
//!
//! These tests use hard-coded strings, not strings derived from `encode`.
//! The point is that if `encode` ever changes, these tests fail *and tell
//! you exactly how the old and new formats differ*. A test that did
//! `assert_eq!(encode(&d), encode(&d))` would catch nothing.

#![cfg(feature = "alloc")]

use resplix_hash::{
    encode, encode_hex, hash, parse, parse_hex, Digest, DigestId, DomainTag, HashAlgorithm,
    HashError,
};

// ---------------------------------------------------------------------------
// Golden vectors: the format itself is the contract.
// ---------------------------------------------------------------------------

#[cfg(feature = "sha2")]
#[test]
fn golden_sha256_empty() {
    let d = hash(HashAlgorithm::Sha256, b"").unwrap();
    let s = encode(&d);
    assert_eq!(
        s,
        "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[cfg(feature = "sha2")]
#[test]
fn golden_sha256_abc() {
    let d = hash(HashAlgorithm::Sha256, b"abc").unwrap();
    assert_eq!(
        encode(&d),
        "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[cfg(feature = "sha2")]
#[test]
fn golden_sha512_abc() {
    let d = hash(HashAlgorithm::Sha512, b"abc").unwrap();
    assert_eq!(
        encode(&d),
        "sha512:ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
         2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );
}

#[cfg(feature = "sha3")]
#[test]
fn golden_sha3_256_abc() {
    let d = hash(HashAlgorithm::Sha3_256, b"abc").unwrap();
    assert_eq!(
        encode(&d),
        "sha3-256:3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    );
}

#[cfg(feature = "blake3")]
#[test]
fn golden_blake3_abc() {
    let d = hash(HashAlgorithm::Blake3, b"abc").unwrap();
    assert_eq!(
        encode(&d),
        "blake3:6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
    );
}

#[cfg(feature = "checksum")]
#[test]
fn golden_crc32c_123456789() {
    let d = hash(HashAlgorithm::Crc32c, b"123456789").unwrap();
    assert_eq!(encode(&d), "crc32c:e3069283");
}

// ---------------------------------------------------------------------------
// Round-trip: encode(parse(s)) == s for the canonical form.
// ---------------------------------------------------------------------------

#[cfg(feature = "sha2")]
#[test]
fn roundtrip_sha256() {
    let original = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let d = parse(original).unwrap();
    assert_eq!(encode(&d), original);
}

#[cfg(feature = "checksum")]
#[test]
fn roundtrip_crc32c() {
    let original = "crc32c:e3069283";
    let d = parse(original).unwrap();
    assert_eq!(encode(&d), original);
}

// ---------------------------------------------------------------------------
// encode_hex: same bytes, no prefix.
// ---------------------------------------------------------------------------

#[cfg(feature = "sha2")]
#[test]
fn encode_hex_strips_algorithm_prefix() {
    let d = hash(HashAlgorithm::Sha256, b"abc").unwrap();
    assert_eq!(
        encode_hex(&d),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

// ---------------------------------------------------------------------------
// parse_hex: hex only, algorithm supplied out-of-band.
// ---------------------------------------------------------------------------

#[cfg(feature = "sha2")]
#[test]
fn parse_hex_matches_parse_with_prefix() {
    let with_prefix = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let hex_only = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let from_prefix = parse(with_prefix).unwrap();
    let from_hex = parse_hex(HashAlgorithm::Sha256, hex_only).unwrap();
    assert_eq!(from_prefix, from_hex);
}

// ---------------------------------------------------------------------------
// Strictness tests: the parser rejects non-canonical input.
// ---------------------------------------------------------------------------

#[cfg(feature = "sha2")]
#[test]
fn parse_rejects_uppercase_hex() {
    let upper = "sha256:BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";
    match parse(upper) {
        Err(HashError::MalformedDigest { .. }) => {}
        other => panic!("expected MalformedDigest, got {other:?}"),
    }
}

#[cfg(feature = "sha2")]
#[test]
fn parse_rejects_missing_colon() {
    let no_colon = "sha256ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    match parse(no_colon) {
        Err(HashError::MalformedDigest { reason }) => {
            assert!(reason.contains("':'"), "unexpected reason: {reason}");
        }
        other => panic!("expected MalformedDigest, got {other:?}"),
    }
}

#[cfg(feature = "sha2")]
#[test]
fn parse_rejects_truncated_hex() {
    let truncated = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015a";
    match parse(truncated) {
        Err(HashError::MalformedDigest { reason }) => {
            assert!(reason.contains("length"), "unexpected reason: {reason}");
        }
        other => panic!("expected MalformedDigest, got {other:?}"),
    }
}

#[cfg(feature = "sha2")]
#[test]
fn parse_rejects_trailing_whitespace() {
    let s = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad ";
    match parse(s) {
        Err(HashError::MalformedDigest { .. }) => {}
        other => panic!("expected MalformedDigest, got {other:?}"),
    }
}

#[test]
fn parse_rejects_unknown_algorithm() {
    match parse("sha999:00") {
        Err(HashError::UnknownAlgorithm { identifier }) => {
            assert_eq!(identifier, "sha999");
        }
        other => panic!("expected UnknownAlgorithm, got {other:?}"),
    }
}

#[test]
fn parse_rejects_empty_algorithm() {
    match parse(":00") {
        Err(HashError::MalformedDigest { reason }) => {
            assert!(reason.contains("algorithm"), "unexpected reason: {reason}");
        }
        other => panic!("expected MalformedDigest, got {other:?}"),
    }
}

#[test]
fn parse_rejects_empty_hex() {
    match parse("sha256:") {
        Err(HashError::MalformedDigest { reason }) => {
            assert!(reason.contains("hex"), "unexpected reason: {reason}");
        }
        other => panic!("expected MalformedDigest, got {other:?}"),
    }
}

#[test]
fn parse_rejects_empty_domain_tag() {
    let s = "sha256::ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    match parse(s) {
        Err(HashError::MalformedDigest { reason }) => {
            assert!(reason.contains("empty"), "unexpected reason: {reason}");
        }
        other => panic!("expected MalformedDigest, got {other:?}"),
    }
}

#[test]
fn parse_rejects_empty_hex_after_domain() {
    match parse("sha256:resplix.file.v1:") {
        Err(HashError::MalformedDigest { reason }) => {
            assert!(reason.contains("hex"), "unexpected reason: {reason}");
        }
        other => panic!("expected MalformedDigest, got {other:?}"),
    }
}

#[test]
fn parse_rejects_non_hex_character() {
    match parse("sha256:zz7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") {
        Err(HashError::MalformedDigest { .. }) => {}
        other => panic!("expected MalformedDigest, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Identity tests: two algorithms with the same byte length do not collide.
// ---------------------------------------------------------------------------

#[cfg(all(feature = "sha2", feature = "sha3"))]
#[test]
fn sha256_and_sha3_256_do_not_collide_in_encoding() {
    let s256 = hash(HashAlgorithm::Sha256, b"abc").unwrap();
    let s3 = hash(HashAlgorithm::Sha3_256, b"abc").unwrap();
    assert_ne!(encode(&s256), encode(&s3));
    assert_eq!(
        parse(&encode(&s256)).unwrap().algorithm(),
        HashAlgorithm::Sha256
    );
    assert_eq!(
        parse(&encode(&s3)).unwrap().algorithm(),
        HashAlgorithm::Sha3_256
    );
}

// ---------------------------------------------------------------------------
// Stage 7.5: Domain-tagged digest serialization and parsing.
// ---------------------------------------------------------------------------

#[cfg(feature = "sha2")]
#[test]
fn golden_domain_tagged_digest() {
    use resplix_hash::hash_with_domain;
    let tag = DomainTag::new("resplix.file.v1");
    let d = hash_with_domain(HashAlgorithm::Sha256, &tag, b"abc").unwrap();
    let s = encode(&d);
    assert!(s.starts_with("sha256:resplix.file.v1:"), "got: {s}");
    assert_eq!(s.len(), "sha256:resplix.file.v1:".len() + 64);
}

#[cfg(feature = "sha2")]
#[test]
fn domain_tagged_roundtrip() {
    use resplix_hash::hash_with_domain;
    let tag = DomainTag::new("resplix.manifest.v1");
    let d = hash_with_domain(HashAlgorithm::Sha256, &tag, b"payload").unwrap();
    let encoded = encode(&d);
    let parsed = parse(&encoded).unwrap();
    assert_eq!(parsed.algorithm(), HashAlgorithm::Sha256);
    assert_eq!(
        parsed.domain().map(ToString::to_string),
        Some("resplix.manifest.v1".to_string())
    );
    assert_eq!(parsed.as_bytes(), d.as_bytes());
    assert_eq!(parsed, d);
}

#[cfg(feature = "sha2")]
#[test]
fn untagged_digest_parses_without_domain() {
    let s = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let d = parse(s).unwrap();
    assert!(d.domain().is_none());
}

#[cfg(feature = "sha2")]
#[test]
fn tagged_digest_parses_with_domain() {
    let s =
        "sha256:resplix.file.v1:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let d = parse(s).unwrap();
    assert_eq!(
        d.domain().map(ToString::to_string),
        Some("resplix.file.v1".to_string())
    );
    assert_eq!(d.len(), 32);
    assert_eq!(encode(&d), s);
}

#[cfg(feature = "sha2")]
#[test]
fn parse_rejects_tag_with_colon() {
    let s = "sha256:a:b:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    match parse(s) {
        Err(HashError::MalformedDigest { reason }) => {
            assert!(
                reason.contains("':'") || reason.contains("domain"),
                "unexpected reason: {reason}"
            );
        }
        other => panic!("expected MalformedDigest, got {other:?}"),
    }
}

#[cfg(feature = "sha2")]
#[test]
fn domain_tagged_and_untagged_are_not_equal() {
    let bytes = [0xaa; 32];
    let plain = Digest::new(HashAlgorithm::Sha256, &bytes).unwrap();
    let tagged = Digest::with_domain(
        HashAlgorithm::Sha256,
        DomainTag::new("resplix.file.v1"),
        &bytes,
    )
    .unwrap();
    let other_tagged = Digest::with_domain(
        HashAlgorithm::Sha256,
        DomainTag::new("resplix.manifest.v1"),
        &bytes,
    )
    .unwrap();

    assert_ne!(plain, tagged);
    assert_ne!(tagged, other_tagged);
}

#[cfg(feature = "sha2")]
#[test]
fn digest_id_roundtrip() {
    use resplix_hash::hash_with_domain;
    let d = hash_with_domain(
        HashAlgorithm::Sha256,
        &DomainTag::new("resplix.object.v1"),
        b"object payload",
    )
    .unwrap();
    let id = DigestId::new(d.clone());
    let encoded = id.to_string();
    let parsed: DigestId = encoded.parse().unwrap();
    assert_eq!(parsed, id);
    assert_eq!(parsed.as_digest(), &d);
}

// ---------------------------------------------------------------------------
// Serde: the JSON representation is the same string as `encode`.
// ---------------------------------------------------------------------------

#[cfg(all(feature = "serde", feature = "sha2"))]
#[test]
fn serde_serializes_to_canonical_string() {
    let d = hash(HashAlgorithm::Sha256, b"abc").unwrap();
    let json = serde_json::to_string(&d).unwrap();
    assert_eq!(
        json,
        "\"sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\""
    );
}

#[cfg(all(feature = "serde", feature = "sha2"))]
#[test]
fn serde_deserializes_from_canonical_string() {
    let json = "\"sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\"";
    let d: Digest = serde_json::from_str(json).unwrap();
    assert_eq!(d.algorithm(), HashAlgorithm::Sha256);
    assert_eq!(d.len(), 32);
    assert!(d.domain().is_none());
}

#[cfg(all(feature = "serde", feature = "sha2", feature = "blake3"))]
#[test]
fn serde_roundtrip_every_algorithm() {
    for algo in [
        HashAlgorithm::Sha256,
        HashAlgorithm::Sha512,
        HashAlgorithm::Blake3,
    ] {
        let d = hash(algo, b"roundtrip test").unwrap();
        let json = serde_json::to_string(&d).unwrap();
        let back: Digest = serde_json::from_str(&json).unwrap();
        assert_eq!(d, back, "roundtrip failed for {algo}");
    }
}

#[cfg(all(feature = "serde", feature = "sha2"))]
#[test]
fn serde_domain_tagged_roundtrip() {
    use resplix_hash::hash_with_domain;
    let tag = DomainTag::new("resplix.file.v1");
    let d = hash_with_domain(HashAlgorithm::Sha256, &tag, b"x").unwrap();
    let json = serde_json::to_string(&d).unwrap();
    assert!(json.contains("resplix.file.v1"), "json: {json}");
    let back: Digest = serde_json::from_str(&json).unwrap();
    assert_eq!(
        back.domain().map(ToString::to_string),
        Some("resplix.file.v1".to_string())
    );
    assert_eq!(back.as_bytes(), d.as_bytes());
    assert_eq!(back, d);
}

#[cfg(all(feature = "serde", feature = "sha2"))]
#[test]
fn serde_rejects_malformed_input() {
    let bad = "\"sha256:not-hex\"";
    match serde_json::from_str::<Digest>(bad) {
        Err(e) => {
            let msg = e.to_string();
            assert!(
                msg.contains("malformed digest")
                    || msg.contains("non-lowercase-hex")
                    || msg.contains("length"),
                "unexpected error: {msg}"
            );
        }
        Ok(_) => panic!("expected deserialize error"),
    }
}

#[cfg(all(feature = "serde", feature = "sha2"))]
#[test]
fn serde_serializes_digest_as_string_not_object() {
    let d = hash(HashAlgorithm::Sha256, b"abc").unwrap();
    let json = serde_json::to_string(&d).unwrap();
    assert!(json.starts_with('"'), "expected JSON string, got: {json}");
    assert!(
        !json.contains("algorithm"),
        "expected no object key: {json}"
    );
    assert!(!json.contains('{'), "expected no object: {json}");
}

#[cfg(all(feature = "serde", feature = "sha2"))]
#[test]
fn serde_works_inside_structs_and_vecs() {
    #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
    struct Manifest {
        entries: Vec<(String, Digest)>,
    }

    let d1 = hash(HashAlgorithm::Sha256, b"file1").unwrap();
    let d2 = hash(HashAlgorithm::Sha256, b"file2").unwrap();
    let manifest = Manifest {
        entries: vec![("a.txt".to_string(), d1), ("b.txt".to_string(), d2)],
    };

    let json = serde_json::to_string(&manifest).unwrap();
    assert!(json.contains("\"sha256:"));
    assert!(!json.contains("\"algorithm\""));

    let back: Manifest = serde_json::from_str(&json).unwrap();
    assert_eq!(manifest, back);
}

#[cfg(all(feature = "std", feature = "serde", feature = "sha2"))]
#[test]
fn serde_from_reader_works() {
    use std::io::Cursor;
    let json = "\"sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\"";
    let mut cursor = Cursor::new(json);
    let d: Digest = serde_json::from_reader(&mut cursor).unwrap();
    assert_eq!(d.algorithm(), HashAlgorithm::Sha256);
}
