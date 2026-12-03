// tests/vectors.rs

//! Known-answer tests for every adapter.
//!
//! Each algorithm's test asserts against hard-coded vectors from the
//! algorithm's specification, independent of the third-party crate
//! `resplix-hash` wraps. A bug in the wrapper (wrong input handling,
//! truncation, endianness) surfaces here, even if the underlying crate
//! is correct.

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