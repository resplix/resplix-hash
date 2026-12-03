// tests/execution.rs

//! Sequential and parallel batch execution must agree.

#![cfg(feature = "alloc")]

use resplix_hash::execution::{hash_batch, hash_batch_owned};
use resplix_hash::{hash, HashAlgorithm};

#[cfg(feature = "parallel")]
use resplix_hash::execution::hash_batch_parallel;

#[allow(clippy::vec_init_then_push)]
fn active_algorithms() -> Vec<HashAlgorithm> {
    #[allow(unused_mut)]
    let mut v = Vec::new();
    #[cfg(feature = "sha2")]
    {
        v.push(HashAlgorithm::Sha256);
        v.push(HashAlgorithm::Sha512);
    }
    #[cfg(feature = "sha3")]
    v.push(HashAlgorithm::Sha3_256);
    #[cfg(feature = "blake3")]
    v.push(HashAlgorithm::Blake3);
    #[cfg(feature = "checksum")]
    v.push(HashAlgorithm::Crc32c);
    v
}

#[allow(clippy::cast_possible_truncation)]
fn sample_inputs() -> Vec<Vec<u8>> {
    (0..50u8)
        .map(|i| {
            let len = (usize::from(i) * 17) % 257;
            (0..len).map(|j| i.wrapping_add(j as u8)).collect()
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Sequential batch matches one-at-a-time `hash()`.
// ---------------------------------------------------------------------------

#[test]
fn sequential_batch_matches_one_at_a_time() {
    let owned = sample_inputs();
    let slices: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();

    for algo in active_algorithms() {
        let one_by_one: Vec<_> = slices.iter().map(|s| hash(algo, s).unwrap()).collect();
        let batched = hash_batch(algo, &slices).unwrap();
        assert_eq!(one_by_one, batched, "batch mismatch for {algo}");
    }
}

#[test]
fn owned_batch_matches_borrowed_batch() {
    let owned = sample_inputs();
    let slices: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();

    for algo in active_algorithms() {
        let a = hash_batch(algo, &slices).unwrap();
        let b = hash_batch_owned(algo, owned.clone()).unwrap();
        assert_eq!(a, b, "owned vs borrowed mismatch for {algo}");
    }
}

// ---------------------------------------------------------------------------
// Empty batch: no inputs, no digests, no error.
// ---------------------------------------------------------------------------

#[test]
fn empty_batch_is_ok() {
    for algo in active_algorithms() {
        let empty: &[&[u8]] = &[];
        assert_eq!(hash_batch(algo, empty).unwrap(), Vec::new());
        assert_eq!(hash_batch_owned(algo, Vec::new()).unwrap(), Vec::new());
    }
}

// ---------------------------------------------------------------------------
// Batch is order-preserving: digest[i] corresponds to input[i].
// ---------------------------------------------------------------------------

#[test]
fn batch_preserves_input_order() {
    let inputs: &[&[u8]] = &[b"first", b"second", b"third"];

    for algo in active_algorithms() {
        let digests = hash_batch(algo, inputs).unwrap();
        for (i, input) in inputs.iter().enumerate() {
            let expected = hash(algo, input).unwrap();
            assert_eq!(digests[i], expected, "position {i} wrong for {algo}");
        }
    }
}

// ---------------------------------------------------------------------------
// Parallel matches sequential, byte for byte.
// ---------------------------------------------------------------------------

#[cfg(feature = "parallel")]
#[test]
fn parallel_matches_sequential() {
    let owned = sample_inputs();
    let slices: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();

    for algo in active_algorithms() {
        let sequential = hash_batch(algo, &slices).unwrap();
        let parallel = hash_batch_parallel(algo, &slices).unwrap();
        assert_eq!(sequential, parallel, "parallel mismatch for {algo}");
    }
}

#[cfg(feature = "parallel")]
#[test]
fn parallel_empty_is_ok() {
    for algo in active_algorithms() {
        let empty: &[&[u8]] = &[];
        assert_eq!(hash_batch_parallel(algo, empty).unwrap(), Vec::new());
    }
}

#[cfg(feature = "parallel")]
#[test]
fn parallel_preserves_input_order() {
    let owned = sample_inputs();
    let slices: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();

    for algo in active_algorithms() {
        let parallel = hash_batch_parallel(algo, &slices).unwrap();
        for (i, input) in slices.iter().enumerate() {
            let expected = hash(algo, input).unwrap();
            assert_eq!(
                parallel[i], expected,
                "parallel position {i} wrong for {algo}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Feature gates: batch entry points fail correctly for disabled algorithms.
// ---------------------------------------------------------------------------

#[cfg(not(feature = "sha2"))]
#[test]
fn sequential_batch_sha256_disabled() {
    use resplix_hash::HashError;
    let empty: &[&[u8]] = &[];
    match hash_batch(HashAlgorithm::Sha256, empty) {
        Err(HashError::AlgorithmNotEnabled { .. }) => {}
        other => panic!(
            "expected AlgorithmNotEnabled, got {:?}",
            other.map(|_| "Vec<Digest>")
        ),
    }
}

#[cfg(all(feature = "parallel", not(feature = "sha2")))]
#[test]
fn parallel_batch_sha256_disabled() {
    use resplix_hash::HashError;
    let empty: &[&[u8]] = &[];
    match hash_batch_parallel(HashAlgorithm::Sha256, empty) {
        Err(HashError::AlgorithmNotEnabled { .. }) => {}
        other => panic!(
            "expected AlgorithmNotEnabled, got {:?}",
            other.map(|_| "Vec<Digest>")
        ),
    }
}
