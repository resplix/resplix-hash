// tests/compatibility.rs

//! Cross-checks against standard CLI hash formats (`sha256sum`, `sha512sum`,
//! `b3sum`) and golden manifest serialization round-trips.

#![cfg(feature = "std")]

#[cfg(feature = "sha2")]
use resplix_hash::{encode_hex, hash, parse_hex, HashAlgorithm};

/// Format a digest line in GNU coreutils `sha256sum` format: `<hex>  <path>`.
#[cfg(feature = "sha2")]
fn format_gnu_checksum_line(digest: &resplix_hash::Digest, path: &str) -> String {
    format!("{}  {path}", encode_hex(digest))
}

/// Parse a GNU coreutils `sha256sum` line (`<hex>  <path>` or `<hex> *<path>`).
#[cfg(feature = "sha2")]
fn parse_gnu_checksum_line(
    algorithm: HashAlgorithm,
    line: &str,
) -> Result<(resplix_hash::Digest, &str), resplix_hash::HashError> {
    let (hex_part, raw_path) = line
        .split_once("  ")
        .or_else(|| line.split_once(" *"))
        .ok_or(resplix_hash::HashError::MalformedDigest {
            reason: "expected '<hex>  <path>' checksum line",
        })?;
    let digest = parse_hex(algorithm, hex_part)?;
    Ok((digest, raw_path))
}

#[cfg(feature = "sha2")]
#[test]
fn matches_sha256sum_golden_vectors() {
    // Known `sha256sum` outputs for empty input, "abc", and "hello\n".
    let cases: &[(&[u8], &str, &str)] = &[
        (
            b"",
            "empty.bin",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  empty.bin",
        ),
        (
            b"abc",
            "abc.txt",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  abc.txt",
        ),
        (
            b"hello\n",
            "hello.txt",
            "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03  hello.txt",
        ),
    ];

    for (bytes, filename, expected_line) in cases {
        let digest = hash(HashAlgorithm::Sha256, bytes).unwrap();
        let formatted = format_gnu_checksum_line(&digest, filename);
        assert_eq!(formatted, *expected_line);

        let (parsed, parsed_path) =
            parse_gnu_checksum_line(HashAlgorithm::Sha256, &formatted).unwrap();
        assert_eq!(parsed_path, *filename);
        assert_eq!(parsed, digest);
    }
}

#[cfg(feature = "sha2")]
#[test]
fn matches_sha512sum_golden_vector() {
    let digest = hash(HashAlgorithm::Sha512, b"abc").unwrap();
    let line = format_gnu_checksum_line(&digest, "abc.txt");
    assert_eq!(
        line,
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
         2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f  abc.txt"
    );
    let (parsed, path) = parse_gnu_checksum_line(HashAlgorithm::Sha512, &line).unwrap();
    assert_eq!(path, "abc.txt");
    assert_eq!(parsed, digest);
}

#[cfg(feature = "blake3")]
#[test]
fn matches_b3sum_golden_vector() {
    use resplix_hash::{encode_hex, hash, parse_hex, HashAlgorithm};
    let digest = hash(HashAlgorithm::Blake3, b"abc").unwrap();
    let hex = encode_hex(&digest);
    assert_eq!(
        hex,
        "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
    );
    let parsed = parse_hex(HashAlgorithm::Blake3, &hex).unwrap();
    assert_eq!(parsed, digest);
}

#[cfg(all(feature = "serde", feature = "sha2"))]
#[test]
fn golden_manifest_json_roundtrip() {
    use resplix_hash::{encode, hash_with_domain, parse, Digest, DomainTag};
    use std::collections::BTreeMap;

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
    struct GoldenManifest {
        version: u32,
        entries: BTreeMap<String, Digest>,
    }

    // Verify we can deserialize a hand-crafted golden manifest containing both
    // Stage 4.5 untagged digests and Stage 7.5 domain-tagged digests.
    let golden_json = r#"{
  "version": 1,
  "entries": {
    "plain.txt": "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    "tagged.txt": "sha256:resplix.file.v1:2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"
  }
}"#;

    let manifest: GoldenManifest = serde_json::from_str(golden_json).unwrap();
    assert_eq!(manifest.version, 1);
    assert!(manifest.entries["plain.txt"].domain().is_none());
    assert_eq!(
        manifest.entries["tagged.txt"]
            .domain()
            .map(ToString::to_string),
        Some("resplix.file.v1".to_string())
    );

    // Round-trip back to JSON and re-parse.
    let serialized = serde_json::to_string_pretty(&manifest).unwrap();
    let reparsed: GoldenManifest = serde_json::from_str(&serialized).unwrap();
    assert_eq!(manifest, reparsed);

    // Also verify runtime construction of a domain-tagged manifest entry round-trips identically.
    let tag = DomainTag::new("resplix.file.v1");
    let computed = hash_with_domain(HashAlgorithm::Sha256, &tag, b"payload").unwrap();
    let encoded = encode(&computed);
    assert_eq!(parse(&encoded).unwrap(), computed);
}
