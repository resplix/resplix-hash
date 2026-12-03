// tests/vectors.rs

//! Known-answer tests for every adapter.
//!
//! Each algorithm's test asserts against hard-coded vectors from the
//! algorithm's specification, independent of the third-party crate
//! `resplix-hash` wraps. A bug in the wrapper (wrong input handling,
//! truncation, endianness) surfaces here, even if the underlying crate
//! is correct.

#![cfg(feature = "alloc")]

#![cfg(feature = "alloc")]

use resplix_hash::{hash, HashAlgorithm};

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4)
// ---------------------------------------------------------------------------

#[cfg(feature = "sha2")]
#[test]
fn sha256_empty() {
    let d = hash(HashAlgorithm::Sha256, b"").unwrap();
    assert_eq!(
        hex_literal::hex!("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        d.as_bytes()
    );
}

#[cfg(feature = "sha2")]
#[test]
fn sha256_abc() {
    let d = hash(HashAlgorithm::Sha256, b"abc").unwrap();
    assert_eq!(
        hex_literal::hex!("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        d.as_bytes()
    );
}

#[cfg(feature = "sha2")]
#[test]
fn sha256_long_nist_vector() {
    // "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq" (FIPS 180-4).
    let d = hash(
        HashAlgorithm::Sha256,
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
    )
    .unwrap();
    assert_eq!(
        hex_literal::hex!("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
        d.as_bytes()
    );
}

// ---------------------------------------------------------------------------
// SHA-512 (FIPS 180-4)
// ---------------------------------------------------------------------------

#[cfg(feature = "sha2")]
#[test]
fn sha512_empty() {
    let d = hash(HashAlgorithm::Sha512, b"").unwrap();
    assert_eq!(
        hex_literal::hex!(
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
             47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        ),
        d.as_bytes()
    );
}

#[cfg(feature = "sha2")]
#[test]
fn sha512_abc() {
    let d = hash(HashAlgorithm::Sha512, b"abc").unwrap();
    assert_eq!(
        hex_literal::hex!(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        ),
        d.as_bytes()
    );
}

// ---------------------------------------------------------------------------
// BLAKE3 (official test vectors from github.com/BLAKE3-team/BLAKE3)
// ---------------------------------------------------------------------------

#[cfg(feature = "blake3")]
#[test]
fn blake3_empty() {
    let d = hash(HashAlgorithm::Blake3, b"").unwrap();
    assert_eq!(
        hex_literal::hex!("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"),
        d.as_bytes()
    );
}

#[cfg(feature = "blake3")]
#[test]
fn blake3_abc() {
    let d = hash(HashAlgorithm::Blake3, b"abc").unwrap();
    assert_eq!(
        hex_literal::hex!("6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"),
        d.as_bytes()
    );
}

// ---------------------------------------------------------------------------
// Cross-checks: our adapters vs. the reference crates directly.
// ---------------------------------------------------------------------------

#[cfg(feature = "sha2")]
#[test]
fn sha256_matches_reference_crate() {
    use sha2::Digest as _;
    for input in [&b""[..], b"a", b"hello world", &[0u8; 1000][..]] {
        let ours = hash(HashAlgorithm::Sha256, input).unwrap();
        let reference = sha2::Sha256::digest(input);
        assert_eq!(ours.as_bytes(), reference.as_slice());
    }
}

#[cfg(feature = "blake3")]
#[test]
fn blake3_matches_reference_crate() {
    for input in [&b""[..], b"a", b"hello world", &[0u8; 1000][..]] {
        let ours = hash(HashAlgorithm::Blake3, input).unwrap();
        let reference = blake3::hash(input);
        assert_eq!(ours.as_bytes(), reference.as_bytes());
    }
}

// ---------------------------------------------------------------------------
// Cross-consistency: BLAKE3 FixedOutput and ExtendableOutput agree.
// ---------------------------------------------------------------------------

#[cfg(feature = "blake3")]
#[test]
fn blake3_fixed_and_extendable_agree_on_first_32_bytes() {
    use resplix_hash::traits::{ExtendableOutput, FixedOutput};
    use resplix_hash::algorithms::blake3::Blake3Adapter;

    let adapter = Blake3Adapter;
    let input = b"the quick brown fox";

    let mut fixed = [0u8; 32];
    adapter.hash_into(input, &mut fixed).unwrap();

    let mut xof_32 = [0u8; 32];
    adapter.hash_xof_into(input, &mut xof_32).unwrap();
    assert_eq!(fixed, xof_32);

    let mut xof_64 = [0u8; 64];
    adapter.hash_xof_into(input, &mut xof_64).unwrap();
    assert_eq!(&xof_64[..32], &fixed);
}

// ---------------------------------------------------------------------------
// SHA3-256 (FIPS 202 / NIST)
// ---------------------------------------------------------------------------

#[cfg(feature = "sha3")]
#[test]
fn sha3_256_empty() {
    let d = hash(HashAlgorithm::Sha3_256, b"").unwrap();
    assert_eq!(
        hex_literal::hex!("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"),
        d.as_bytes()
    );
}

#[cfg(feature = "sha3")]
#[test]
fn sha3_256_abc() {
    let d = hash(HashAlgorithm::Sha3_256, b"abc").unwrap();
    assert_eq!(
        hex_literal::hex!("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"),
        d.as_bytes()
    );
}

#[cfg(feature = "sha3")]
#[test]
fn sha3_256_matches_reference_crate() {
    use sha3::Digest as _;
    for input in [&b""[..], b"a", b"hello world", &[0u8; 1000][..]] {
        let ours = hash(HashAlgorithm::Sha3_256, input).unwrap();
        let reference = sha3::Sha3_256::digest(input);
        assert_eq!(ours.as_bytes(), reference.as_slice());
    }
}

#[cfg(all(feature = "sha2", feature = "sha3"))]
#[test]
fn sha3_256_differs_from_sha256() {
    // This is the property the manifest correctness of Digest relies on:
    // same length, same input, different bytes, different algorithm tag.
    let sha256 = hash(HashAlgorithm::Sha256, b"abc").unwrap();
    let sha3 = hash(HashAlgorithm::Sha3_256, b"abc").unwrap();
    assert_eq!(sha256.len(), sha3.len());
    assert_ne!(sha256.as_bytes(), sha3.as_bytes());
    assert_ne!(sha256.algorithm(), sha3.algorithm());
}

// ---------------------------------------------------------------------------
// CRC32C (RFC 3720 / Castagnoli)
// ---------------------------------------------------------------------------

#[cfg(feature = "checksum")]
#[test]
fn crc32c_empty() {
    let d = hash(HashAlgorithm::Crc32c, b"").unwrap();
    assert_eq!(d.as_bytes(), &[0x00, 0x00, 0x00, 0x00]);
}

#[cfg(feature = "checksum")]
#[test]
fn crc32c_abc() {
    // RFC 3720 reference: CRC-32C of "abc" is 0x364B3FB7.
    let d = hash(HashAlgorithm::Crc32c, b"abc").unwrap();
    assert_eq!(d.as_bytes(), &[0x36, 0x4b, 0x3f, 0xb7]);
}

#[cfg(feature = "checksum")]
#[test]
fn crc32c_123456789() {
    // RFC 3720 §B.4 canonical test vector: CRC-32C of "123456789" is
    // 0xE3069283. This one vector distinguishes the Castagnoli polynomial
    // from the Ethernet/ZIP polynomial (which gives 0xCBF43926).
    let d = hash(HashAlgorithm::Crc32c, b"123456789").unwrap();
    assert_eq!(d.as_bytes(), &[0xe3, 0x06, 0x92, 0x83]);
}

#[cfg(feature = "checksum")]
#[test]
fn crc32c_matches_reference_crate() {
    for input in [&b""[..], b"a", b"hello world", &[0u8; 1000][..]] {
        let ours = hash(HashAlgorithm::Crc32c, input).unwrap();
        let reference = crc32c::crc32c(input).to_be_bytes();
        assert_eq!(ours.as_bytes(), &reference);
    }
}