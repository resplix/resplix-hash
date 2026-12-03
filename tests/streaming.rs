// tests/streaming.rs

//! Streaming hasher and `io::` correctness.
//!
//! The central property is: for any input, `Hasher` produces the same
//! digest regardless of how the input is split into `update` calls,
//! and it matches `hash()`.

#![cfg(feature = "std")]

#![cfg(feature = "std")]

use resplix_hash::{hash, hash_reader, hash_reader_with_chunk_size, HashAlgorithm, Hasher};
use std::io::Cursor;

/// All algorithms that are compiled in and have a fixed-length output.
fn active_algorithms() -> Vec<HashAlgorithm> {
    #[allow(unused_mut)]
    let mut v = Vec::new();
    #[cfg(feature = "sha2")]
    {
        v.push(HashAlgorithm::Sha256);
        v.push(HashAlgorithm::Sha512);
    }
    #[cfg(feature = "sha3")]
    {
        v.push(HashAlgorithm::Sha3_256);
    }
    #[cfg(feature = "blake3")]
    {
        v.push(HashAlgorithm::Blake3);
    }
    #[cfg(feature = "checksum")]
    {
        v.push(HashAlgorithm::Crc32c);
    }
    v
}

// ---------------------------------------------------------------------------
// Streaming matches one-shot.
// ---------------------------------------------------------------------------

#[test]
fn streaming_matches_one_shot() {
    let input = b"the quick brown fox jumps over the lazy dog";
    for algo in active_algorithms() {
        let one_shot = hash(algo, input).unwrap();

        let mut h = Hasher::new(algo).unwrap();
        h.update(input);
        let streamed = h.finalize().unwrap();

        assert_eq!(one_shot, streamed, "mismatch for {}", algo);
    }
}

// ---------------------------------------------------------------------------
// Chunk-size independence: splitting input at any boundary gives the same
// digest.
// ---------------------------------------------------------------------------

#[test]
fn streaming_is_chunk_size_independent() {
    let input: Vec<u8> = (0..=255u8).cycle().take(10_000).collect();

    for algo in active_algorithms() {
        let reference = hash(algo, &input).unwrap();

        for chunk_size in [1, 2, 7, 63, 64, 65, 1000, 4096, 10_000] {
            let mut h = Hasher::new(algo).unwrap();
            for chunk in input.chunks(chunk_size) {
                h.update(chunk);
            }
            let streamed = h.finalize().unwrap();
            assert_eq!(
                reference, streamed,
                "chunk_size {chunk_size} mismatch for {}",
                algo
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Empty input: `Hasher::new(...).finalize()` must equal `hash(algo, b"")`.
// ---------------------------------------------------------------------------

#[test]
fn streaming_empty_input() {
    for algo in active_algorithms() {
        let one_shot = hash(algo, b"").unwrap();
        let streamed = Hasher::new(algo).unwrap().finalize().unwrap();
        assert_eq!(one_shot, streamed, "empty-input mismatch for {}", algo);
    }
}

// ---------------------------------------------------------------------------
// `hash_reader` matches one-shot for in-memory inputs.
// ---------------------------------------------------------------------------

#[test]
fn hash_reader_matches_one_shot() {
    let input: Vec<u8> = (0..=255u8).cycle().take(200_000).collect();
    for algo in active_algorithms() {
        let one_shot = hash(algo, &input).unwrap();
        let mut cursor = Cursor::new(&input);
        let from_reader = hash_reader(algo, &mut cursor).unwrap();
        assert_eq!(one_shot, from_reader, "reader mismatch for {}", algo);
    }
}

// ---------------------------------------------------------------------------
// `hash_reader` chunk size does not affect the digest.
// ---------------------------------------------------------------------------

#[test]
fn hash_reader_chunk_size_independent() {
    let input: Vec<u8> = (0..=255u8).cycle().take(100_000).collect();
    for algo in active_algorithms() {
        let reference = hash(algo, &input).unwrap();
        for chunk_size in [1, 4096, 64 * 1024, 100_000] {
            let mut cursor = Cursor::new(&input);
            let d = hash_reader_with_chunk_size(algo, &mut cursor, chunk_size).unwrap();
            assert_eq!(
                reference, d,
                "chunk_size {chunk_size} mismatch for {}",
                algo
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Feature-gate: `Hasher::new` fails on disabled algorithms.
// ---------------------------------------------------------------------------

#[cfg(not(feature = "sha2"))]
#[test]
fn hasher_new_sha256_disabled() {
    use resplix_hash::HashError;
    match Hasher::new(HashAlgorithm::Sha256) {
        Err(HashError::AlgorithmNotEnabled { .. }) => {}
        other => panic!("expected AlgorithmNotEnabled, got {:?}", other.map(|_| "Hasher")),
    }
}