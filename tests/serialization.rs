// tests/serialization.rs

//! Golden tests for the canonical digest text format.
//!
//! These tests use hard-coded strings, not strings derived from `encode`.
//! The point is that if `encode` ever changes, these tests fail *and tell
//! you exactly how the old and new formats differ*. A test that did
//! `assert_eq!(encode(&d), encode(&d))` would catch nothing.

#[cfg(feature = "std")]
use resplix_hash::{encode, encode_hex, hash, parse, parse_hex, HashAlgorithm, HashError};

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
//
// These are the tests that make "strict by design" real rather than
// aspirational. Each asserts an error and, where useful, the error reason.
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
    // 63 hex chars instead of 64.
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
fn parse_rejects_non_hex_character() {
    // 'z' is not a hex digit.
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
    // And parsing each gives back the right algorithm.
    assert_eq!(parse(&encode(&s256)).unwrap().algorithm(), HashAlgorithm::Sha256);
    assert_eq!(parse(&encode(&s3)).unwrap().algorithm(), HashAlgorithm::Sha3_256);
}

// ---------------------------------------------------------------------------
// Serde: the JSON representation is the same string as `encode`.
// ---------------------------------------------------------------------------

#[cfg(all(feature = "std", feature = "serde", feature = "sha2"))]
#[test]
fn serde_serializes_to_canonical_string() {
    let d = hash(HashAlgorithm::Sha256, b"abc").unwrap();
    let json = serde_json::to_string(&d).unwrap();
    assert_eq!(
        json,
        "\"sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\""
    );
}

#[cfg(all(feature = "std", feature = "serde", feature = "sha2"))]
#[test]
fn serde_deserializes_from_canonical_string() {
    let json = "\"sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\"";
    let d: Digest = serde_json::from_str(json).unwrap();
    assert_eq!(d.algorithm(), HashAlgorithm::Sha256);
    assert_eq!(d.len(), 32);
}

#[cfg(all(feature = "std", feature = "serde", feature = "sha2"))]
#[test]
fn serde_roundtrip() {
    for algo in [
        HashAlgorithm::Sha256,
        HashAlgorithm::Sha512,
    ] {
        let d = hash(algo, b"roundtrip test").unwrap();
        let json = serde_json::to_string(&d).unwrap();
        let back: Digest = serde_json::from_str(&json).unwrap();
        assert_eq!(d, back, "roundtrip failed for {}", algo);
    }
}

#[cfg(all(feature = "std", feature = "serde", feature = "sha2"))]
#[test]
fn serde_rejects_malformed_input() {
    let bad = "\"sha256:not-hex\"";
    match serde_json::from_str::<Digest>(bad) {
        Err(e) => {
            let msg = e.to_string();
            assert!(
                msg.contains("malformed digest") || msg.contains("length"),
                "unexpected error: {msg}"
            );
        }
        Ok(_) => panic!("expected deserialize error"),
    }
}

#[cfg(all(feature = "std", feature = "serde", feature = "sha2"))]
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
    // Spot-check that the digests are strings, not objects.
    assert!(json.contains("\"sha256:"));
    assert!(!json.contains("\"algorithm\""));

    let back: Manifest = serde_json::from_str(&json).unwrap();
    assert_eq!(manifest, back);
}

#[cfg(all(feature = "std", feature = "serde", feature = "sha2"))]
#[test]
fn serde_from_reader_works() {
    // Verify that `DeserializeOwned` is satisfiable — this is the property
    // that `Cow<'de, str>` gives us over `&'de str`.
    use std::io::Cursor;
    let json = "\"sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\"";
    let mut cursor = Cursor::new(json);
    let d: Digest = serde_json::from_reader(&mut cursor).unwrap();
    assert_eq!(d.algorithm(), HashAlgorithm::Sha256);
}


// ---------------------------------------------------------------------------
// Serde: the JSON representation is the same string as `encode`.
//
// These tests are the contract for the manifest wire format. If any of
// them change, the change is either a bug or a version bump.
// ---------------------------------------------------------------------------

#[cfg(all(feature = "serde", feature = "sha2"))]
#[test]
fn serde_serializes_to_canonical_string() {
    use resplix_hash::Digest;
    let d = hash(HashAlgorithm::Sha256, b"abc").unwrap();
    let json = serde_json::to_string(&d).unwrap();
    assert_eq!(
        json,
        "\"sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\""
    );
    let _: Option<Digest> = None; // trait import exercise
}

#[cfg(all(feature = "serde", feature = "sha2"))]
#[test]
fn serde_deserializes_from_canonical_string() {
    let json = "\"sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\"";
    let d: resplix_hash::Digest = serde_json::from_str(json).unwrap();
    assert_eq!(d.algorithm(), HashAlgorithm::Sha256);
    assert_eq!(d.len(), 32);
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
        let back: resplix_hash::Digest = serde_json::from_str(&json).unwrap();
        assert_eq!(d, back, "roundtrip failed for {}", algo);
    }
}

#[cfg(all(feature = "serde", feature = "sha2"))]
#[test]
fn serde_rejects_malformed_input() {
    let bad = "\"sha256:not-hex\"";
    match serde_json::from_str::<resplix_hash::Digest>(bad) {
        Err(e) => {
            let msg = e.to_string();
            assert!(
                msg.contains("malformed digest") || msg.contains("non-lowercase-hex"),
                "unexpected error: {msg}"
            );
        }
        Ok(_) => panic!("expected deserialize error"),
    }
}

#[cfg(all(feature = "serde", feature = "sha2"))]
#[test]
fn serde_serializes_digest_as_string_not_object() {
    // The single most important assertion in this file: if a future
    // change replaces the manual impl with `#[derive(Serialize)]`, the
    // JSON changes from a string to an object, and this test fails.
    let d = hash(HashAlgorithm::Sha256, b"abc").unwrap();
    let json = serde_json::to_string(&d).unwrap();
    assert!(json.starts_with('"'), "expected JSON string, got: {json}");
    assert!(!json.contains("algorithm"), "expected no object key: {json}");
    assert!(!json.contains('{'), "expected no object: {json}");
}

#[cfg(all(feature = "serde", feature = "sha2"))]
#[test]
fn serde_works_inside_structs_and_vecs() {
    // A manifest is a struct containing many digests. If serde works
    // standalone but not nested, the manifest use case is broken.
    #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
    struct Manifest {
        entries: Vec<(String, resplix_hash::Digest)>,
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
    // `from_reader` requires `DeserializeOwned`, which requires that the
    // impl doesn't borrow from `'de`. This test asserts that `Cow<'de, str>`
    // enables the reader path.
    use std::io::Cursor;
    let json = "\"sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\"";
    let mut cursor = Cursor::new(json);
    let d: resplix_hash::Digest = serde_json::from_reader(&mut cursor).unwrap();
    assert_eq!(d.algorithm(), HashAlgorithm::Sha256);
}