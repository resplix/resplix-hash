// tests/feature_gates.rs

//! Assert that the feature-gate contract holds.
//!
//! Each test is compiled only when the relevant feature flag has a
//! specific value. CI runs this file across the feature matrix:
//!
//! ```text
//! cargo test --test feature_gates --no-default-features
//! cargo test --test feature_gates --features alloc,sha2
//! cargo test --test feature_gates --features alloc,blake3
//! cargo test --test feature_gates --features alloc,sha3
//! cargo test --test feature_gates --features alloc,checksum
//! cargo test --test feature_gates --features full
//! ```

#[cfg(feature = "alloc")]
use resplix_hash::hash;
use resplix_hash::{HashAlgorithm, HashError};

// ---------------------------------------------------------------------------
// Disabled algorithms must produce AlgorithmNotEnabled, not panic, not
// silently succeed.
// ---------------------------------------------------------------------------

#[cfg(all(feature = "alloc", not(feature = "sha2")))]
#[test]
fn sha256_disabled_returns_algorithm_not_enabled() {
    match hash(HashAlgorithm::Sha256, b"test") {
        Err(HashError::AlgorithmNotEnabled { algorithm }) => {
            assert_eq!(algorithm, "sha256");
        }
        other => panic!("expected AlgorithmNotEnabled, got {other:?}"),
    }
}

#[cfg(all(feature = "alloc", not(feature = "sha2")))]
#[test]
fn sha512_disabled_returns_algorithm_not_enabled() {
    match hash(HashAlgorithm::Sha512, b"test") {
        Err(HashError::AlgorithmNotEnabled { algorithm }) => {
            assert_eq!(algorithm, "sha512");
        }
        other => panic!("expected AlgorithmNotEnabled, got {other:?}"),
    }
}

#[cfg(all(feature = "alloc", not(feature = "blake3")))]
#[test]
fn blake3_disabled_returns_algorithm_not_enabled() {
    match hash(HashAlgorithm::Blake3, b"test") {
        Err(HashError::AlgorithmNotEnabled { algorithm }) => {
            assert_eq!(algorithm, "blake3");
        }
        other => panic!("expected AlgorithmNotEnabled, got {other:?}"),
    }
}

#[cfg(all(feature = "alloc", not(feature = "sha3")))]
#[test]
fn sha3_256_disabled_returns_algorithm_not_enabled() {
    match hash(HashAlgorithm::Sha3_256, b"test") {
        Err(HashError::AlgorithmNotEnabled { algorithm }) => {
            assert_eq!(algorithm, "sha3-256");
        }
        other => panic!("expected AlgorithmNotEnabled, got {other:?}"),
    }
}

#[cfg(all(feature = "alloc", not(feature = "checksum")))]
#[test]
fn crc32c_disabled_returns_algorithm_not_enabled() {
    match hash(HashAlgorithm::Crc32c, b"test") {
        Err(HashError::AlgorithmNotEnabled { algorithm }) => {
            assert_eq!(algorithm, "crc32c");
        }
        other => panic!("expected AlgorithmNotEnabled, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Enabled algorithms must succeed.
// ---------------------------------------------------------------------------

#[cfg(all(feature = "alloc", feature = "sha2"))]
#[test]
fn sha256_enabled_succeeds() {
    let d = hash(HashAlgorithm::Sha256, b"test").unwrap();
    assert_eq!(d.algorithm(), HashAlgorithm::Sha256);
    assert_eq!(d.len(), 32);
}

#[cfg(all(feature = "alloc", feature = "sha2"))]
#[test]
fn sha512_enabled_succeeds() {
    let d = hash(HashAlgorithm::Sha512, b"test").unwrap();
    assert_eq!(d.algorithm(), HashAlgorithm::Sha512);
    assert_eq!(d.len(), 64);
}

#[cfg(all(feature = "alloc", feature = "blake3"))]
#[test]
fn blake3_enabled_succeeds() {
    let d = hash(HashAlgorithm::Blake3, b"test").unwrap();
    assert_eq!(d.algorithm(), HashAlgorithm::Blake3);
    assert_eq!(d.len(), 32);
}

#[cfg(all(feature = "alloc", feature = "sha3"))]
#[test]
fn sha3_256_enabled_succeeds() {
    let d = hash(HashAlgorithm::Sha3_256, b"test").unwrap();
    assert_eq!(d.algorithm(), HashAlgorithm::Sha3_256);
    assert_eq!(d.len(), 32);
}

#[cfg(all(feature = "alloc", feature = "checksum"))]
#[test]
fn crc32c_enabled_succeeds() {
    let d = hash(HashAlgorithm::Crc32c, b"test").unwrap();
    assert_eq!(d.algorithm(), HashAlgorithm::Crc32c);
    assert_eq!(d.len(), 4);
}

// ---------------------------------------------------------------------------
// Algorithm identity parsing is *independent* of feature gates.
//
// `HashAlgorithm::from_str` must succeed for every variant, even when the
// algorithm is not compiled in. This lets parser code (e.g. digest
// deserialization) work in a build that doesn't link every algorithm.
// ---------------------------------------------------------------------------

#[test]
fn from_str_parses_all_identifiers_regardless_of_features() {
    for (text, expected) in [
        ("sha256", HashAlgorithm::Sha256),
        ("sha512", HashAlgorithm::Sha512),
        ("sha3-256", HashAlgorithm::Sha3_256),
        ("blake3", HashAlgorithm::Blake3),
        ("crc32c", HashAlgorithm::Crc32c),
    ] {
        assert_eq!(
            HashAlgorithm::from_str(text).unwrap(),
            expected,
            "from_str({text:?})"
        );
    }
}

#[cfg(feature = "alloc")]
#[test]
fn from_str_rejects_unknown_identifiers() {
    match HashAlgorithm::from_str("sha256 ") {
        // trailing whitespace is not tolerated
        Err(HashError::UnknownAlgorithm { identifier }) => {
            assert_eq!(identifier, "sha256 ");
        }
        other => panic!("expected UnknownAlgorithm, got {other:?}"),
    }
}

#[cfg(not(feature = "alloc"))]
#[test]
fn from_str_rejects_unknown_identifiers_no_alloc() {
    match HashAlgorithm::from_str("sha256 ") {
        Err(HashError::MalformedDigest { .. }) => {}
        other => panic!("expected MalformedDigest, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Metadata is available regardless of which algorithms are compiled in.
// ---------------------------------------------------------------------------

#[test]
fn metadata_is_available_without_algorithm_features() {
    // This test must pass with --no-default-features. It only touches
    // AlgorithmMetadata, which has no dependency on any algorithm adapter.
    use resplix_hash::{AlgorithmMetadata, OutputKind};

    let md = AlgorithmMetadata::for_algorithm(HashAlgorithm::Sha256);
    assert_eq!(md.algorithm, HashAlgorithm::Sha256);
    assert!(md.cryptographic);
    assert_eq!(md.output, OutputKind::Fixed { length: 32 });

    let md = AlgorithmMetadata::for_algorithm(HashAlgorithm::Crc32c);
    assert!(!md.cryptographic);
    assert_eq!(md.output, OutputKind::Checksum { length: 4 });
}

#[cfg(all(feature = "alloc", feature = "sha2"))]
#[test]
fn hasher_new_succeeds_when_enabled() {
    let h = resplix_hash::Hasher::new(HashAlgorithm::Sha256).unwrap();
    assert_eq!(h.algorithm(), HashAlgorithm::Sha256);
}

#[cfg(all(feature = "parallel", not(feature = "blake3")))]
#[test]
fn parallel_batch_blake3_disabled() {
    let empty: &[&[u8]] = &[];
    match resplix_hash::execution::hash_batch_parallel(HashAlgorithm::Blake3, empty) {
        Err(HashError::AlgorithmNotEnabled { algorithm }) => {
            assert_eq!(algorithm, "blake3");
        }
        other => panic!(
            "expected AlgorithmNotEnabled, got {:?}",
            other.map(|_| "Vec<Digest>")
        ),
    }
}
