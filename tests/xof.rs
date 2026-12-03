// tests/xof.rs

//! XOF behavior: prefix consistency, streaming fill, agreement between
//! one-shot and streaming.

#![cfg(all(feature = "alloc", feature = "blake3"))]

use resplix_hash::xof::{hash_xof, xof_reader};
use resplix_hash::HashAlgorithm;

#[test]
fn xof_prefix_consistency() {
    let input = b"the quick brown fox";
    let mut short = [0u8; 16];
    let mut long = [0u8; 128];

    hash_xof(HashAlgorithm::Blake3, input, &mut short).unwrap();
    hash_xof(HashAlgorithm::Blake3, input, &mut long).unwrap();
    assert_eq!(&long[..16], &short);
}

#[test]
fn xof_default_32_bytes_matches_fixed_hash() {
    // The BLAKE3 XOF's first 32 bytes must equal the fixed-output
    // digest. This is the property that makes `hash_xof` and `hash`
    // consistent for the same input.
    use resplix_hash::hash;
    let input = b"consistency test";
    let fixed = hash(HashAlgorithm::Blake3, input).unwrap();
    let mut xof = [0u8; 32];
    hash_xof(HashAlgorithm::Blake3, input, &mut xof).unwrap();
    assert_eq!(fixed.as_bytes(), &xof);
}

#[test]
fn xof_reader_matches_one_shot() {
    let input = b"streaming vs one-shot";
    let mut one_shot = [0u8; 100];
    hash_xof(HashAlgorithm::Blake3, input, &mut one_shot).unwrap();

    let mut reader = xof_reader(HashAlgorithm::Blake3, input).unwrap();
    let mut streamed = [0u8; 100];
    reader.fill(&mut streamed[..1]).unwrap();
    reader.fill(&mut streamed[1..50]).unwrap();
    reader.fill(&mut streamed[50..]).unwrap();
    assert_eq!(one_shot, streamed);
}

#[test]
fn xof_empty_output_is_ok() {
    let mut empty: [u8; 0] = [];
    hash_xof(HashAlgorithm::Blake3, b"input", &mut empty).unwrap();
}

#[test]
fn xof_empty_input_is_ok() {
    let mut out = [0u8; 32];
    hash_xof(HashAlgorithm::Blake3, b"", &mut out).unwrap();
    assert_ne!(out, [0u8; 32]); // output is not all-zero
}
