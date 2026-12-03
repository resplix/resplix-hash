# resplix-hash

A modular, algorithm-agnostic hashing library for content-addressed storage,
data integrity, Merkle trees, and distributed infrastructure.

`resplix-hash` wraps established Rust cryptographic and checksum crates behind
a uniform, self-describing `Digest` type, streaming `Hasher`, domain-separated
framing, XOF readers, and optional `rayon` batch parallelism — with strict
feature gating and `no_std` support.

## Why `resplix-hash`?

- **Self-describing digests**: every `Digest` carries its `HashAlgorithm` and
  optional `DomainTag`, serializing to `"<algorithm>:<hex>"` or
  `"<algorithm>:<domain>:<hex>"`.
- **Constant-time verification**: `verify()` compares digest bytes in constant
  time and automatically verifies against both `Digest::algorithm()` and any
  attached `Digest::domain()`.
- **Zero-by-default footprint**: `default = []` compiles under `#![no_std]`
  with `#![forbid(unsafe_code)]`. You opt in only to the algorithms and
  platform capabilities you need.
- **Streaming & I/O**: `Hasher`, `hash_reader`, and `hash_file` process
  arbitrarily large inputs in 64 KiB chunks (O(1) memory).
- **Domain separation & structured framing**: `hash_with_domain()` and
  `hash_fields()` length-prefix domain tags and individual fields to prevent
  cross-protocol and concatenation collisions.
- **Batch & parallel execution**: `hash_batch()` and `hash_batch_parallel()`
  produce byte-identical outputs across sequential and `rayon` execution.

---

## Supported Algorithms

Choose the algorithm that fits your security and throughput requirements:

| Algorithm | Variant | Wire ID | Output | Cryptographic | XOF | Feature | Recommended Use |
|---|---|---|---|---|---|---|---|
| SHA-256 | `HashAlgorithm::Sha256` | `"sha256"` | 32 bytes | Yes | No | `sha2` | Interoperable integrity, `sha256sum` compatibility, general content IDs |
| SHA-512 | `HashAlgorithm::Sha512` | `"sha512"` | 64 bytes | Yes | No | `sha2` | High-margin integrity, 64-bit-friendly targets |
| SHA3-256 | `HashAlgorithm::Sha3_256` | `"sha3-256"` | 32 bytes | Yes | No | `sha3` | Keccak sponge construction / SHA-3 compliance |
| BLAKE3 | `HashAlgorithm::Blake3` | `"blake3"` | 32 bytes (default) | Yes | Yes | `blake3` | High-throughput CAS, Merkle trees, key/stream derivation (`xof`) |
| CRC-32C | `HashAlgorithm::Crc32c` | `"crc32c"` | 4 bytes (big-endian) | **No** | No | `checksum` | Accidental corruption detection only (storage blocks, wire framing) |

> **Important:** `HashAlgorithm::Crc32c` is **not** collision- or preimage-resistant.
> Enforce cryptographic requirements at runtime using `Capabilities` or
> `AlgorithmMetadata::cryptographic` before accepting user-supplied digests.

---

## Feature Flags & Integration Recipes

`default = []` enables **no** algorithms and **no** `std`/`alloc`. If you call
`hash(...)` without enabling `alloc` (or `std`), or request an algorithm whose
feature flag is disabled, either the feature-gated API is omitted at compile
time or `HashError::AlgorithmNotEnabled` is returned at runtime.

### Complete Feature Matrix

| Feature | Implies | What It Enables |
|---|---|---|
| `default` | — | Core `no_std` types: `HashAlgorithm`, `AlgorithmMetadata`, `Capabilities`, `Digest`, `DigestId`, `DomainTag`, `HashError`, traits |
| `alloc` | — | `hash`, `verify`, `Hasher`, `encode`, `encode_hex`, `parse`, `parse_hex`, `hash_with_domain`, `hash_fields`, `execution::hash_batch`, `xof::{hash_xof, xof_reader}` |
| `std` | `alloc` | `hash_file`, `hash_reader`, `hash_reader_with_chunk_size`, `std::error::Error` for `HashError`, `std` acceleration in backend crates |
| `sha2` | `dep:sha2` | `Sha256` and `Sha512` adapters |
| `sha3` | `dep:sha3` | `Sha3_256` adapter |
| `blake3` | `dep:blake3` | `Blake3` adapter (fixed + XOF) |
| `checksum` | `dep:crc32c` | `Crc32c` adapter |
| `parallel` | `dep:rayon`, `std` | `execution::hash_batch_parallel` |
| `serde` | `dep:serde`, `alloc` | Canonical string `Serialize` / `Deserialize` for `Digest` and `DigestId` |
| `full` | `std`, `sha2`, `sha3`, `blake3`, `checksum`, `parallel`, `serde` | Everything |

### Common `Cargo.toml` Configurations

**Standard server / CLI application (most common):**
```toml
[dependencies]
resplix-hash = { version = "0.1", features = ["std", "sha2", "blake3", "serde"] }
```

**Everything enabled (batteries included):**
```toml
[dependencies]
resplix-hash = { version = "0.1", features = ["full"] }
```

**`no_std` + `alloc` (embedded / WASM / kernel):**
```toml
[dependencies]
resplix-hash = { version = "0.1", features = ["alloc", "blake3"] }
```

**Digest parsing & policy inspection only (zero crypto dependencies):**
```toml
[dependencies]
resplix-hash = { version = "0.1", features = ["alloc", "serde"] }
```

---

## Usage Guide

### 1. One-Shot Hashing & Constant-Time Verification

Use `hash` for in-memory slices and `verify` to check inputs in constant time:

```rust
use resplix_hash::{encode, hash, parse, verify, HashAlgorithm, HashError};

fn main() -> Result<(), HashError> {
    let digest = hash(HashAlgorithm::Sha256, b"hello world")?;
    let wire = encode(&digest);
    // "sha256:b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"

    let parsed = parse(&wire)?;
    verify(b"hello world", &parsed)?;

    assert!(matches!(
        verify(b"tampered", &parsed),
        Err(HashError::VerificationFailed)
    ));
    Ok(())
}
```

### 2. Streaming & File Hashing

Use `Hasher` for incremental chunks (network frames, async streams) and
`hash_file` / `hash_reader` for `std::io::Read` sources:

```rust
use std::io::Cursor;
use resplix_hash::{hash_file, hash_reader, HashAlgorithm, HashError, Hasher};

fn main() -> Result<(), HashError> {
    // Incremental streaming
    let mut hasher = Hasher::new(HashAlgorithm::Blake3)?;
    hasher.update(b"part one ");
    hasher.update(b"part two");
    let streamed = hasher.finalize()?;

    // Any std::io::Read source (64 KiB chunks)
    let mut cursor = Cursor::new(b"part one part two");
    let from_reader = hash_reader(HashAlgorithm::Blake3, &mut cursor)?;
    assert_eq!(streamed, from_reader);

    // Direct filesystem path
    let _cargo = hash_file(HashAlgorithm::Sha256, "Cargo.toml")?;
    Ok(())
}
```

### 3. Domain Separation & Structured Framing (Merkle Trees & Manifests)

Never hash concatenated fields directly (`hash(a || b)` collides with `hash(a' || b')`).
Use `DomainTag` with `hash_with_domain` or `hash_fields`:

- Domain tags are **self-describing** on `Digest`: a domain-tagged digest
  serializes as `<algorithm>:<domain>:<hex>` and preserves its tag across
  `encode`/`parse` and `serde` round-trips.
- Tags must be non-empty and must **not** contain `':'`.
- Every field and the field count in `hash_fields` are length-prefixed as
  little-endian `u64`.

```rust
use resplix_hash::{
    encode, hash_fields, hash_with_domain, parse, verify, DigestId, DomainTag, HashAlgorithm,
    HashError,
};

const LEAF_TAG: DomainTag = DomainTag::new("resplix.merkle-leaf.v1");
const NODE_TAG: DomainTag = DomainTag::new("resplix.merkle-node.v1");

fn main() -> Result<(), HashError> {
    let leaf = hash_with_domain(HashAlgorithm::Blake3, &LEAF_TAG, b"chunk bytes")?;
    let wire = encode(&leaf); // "blake3:resplix.merkle-leaf.v1:<hex>"

    let decoded = parse(&wire)?;
    assert_eq!(decoded.domain(), Some(&LEAF_TAG));
    verify(b"chunk bytes", &decoded)?;

    // Structured parent node: unambiguous field boundaries
    let parent = hash_fields(
        HashAlgorithm::Blake3,
        &NODE_TAG,
        &[leaf.as_bytes(), leaf.as_bytes()],
    )?;
    let object_id = DigestId::new(parent);
    println!("root object id: {object_id}");
    Ok(())
}
```

### 4. JSON Manifest Integration (`serde`)

With the `serde` feature enabled, `Digest` and `DigestId` serialize directly as
canonical strings (never JSON objects), keeping manifests compact and `jq`-friendly:

```rust
use std::collections::BTreeMap;
use resplix_hash::{hash, hash_with_domain, Digest, DomainTag, HashAlgorithm};

#[derive(serde::Serialize, serde::Deserialize)]
struct Manifest {
    version: u32,
    files: BTreeMap<String, Digest>,
}

fn build_manifest() -> Result<String, Box<dyn std::error::Error>> {
    let tag = DomainTag::new("resplix.file.v1");
    let mut files = BTreeMap::new();
    files.insert("README.md".into(), hash_with_domain(HashAlgorithm::Sha256, &tag, b"...")?);
    files.insert("plain.bin".into(), hash(HashAlgorithm::Sha256, b"abc")?);

    let manifest = Manifest { version: 1, files };
    Ok(serde_json::to_string_pretty(&manifest)?)
}
```

### 5. Batch & Parallel Hashing

`hash_batch` and `hash_batch_parallel` (requires `parallel`) produce identical
digests in input order:

```rust
use resplix_hash::execution::hash_batch;
#[cfg(feature = "parallel")]
use resplix_hash::execution::hash_batch_parallel;
use resplix_hash::{HashAlgorithm, HashError};

fn hash_chunks(chunks: &[&[u8]]) -> Result<Vec<resplix_hash::Digest>, HashError> {
    #[cfg(feature = "parallel")]
    if chunks.len() >= 16 {
        return hash_batch_parallel(HashAlgorithm::Blake3, chunks);
    }
    hash_batch(HashAlgorithm::Blake3, chunks)
}
```

### 6. Extendable Output Functions (XOF)

Derive arbitrary-length key material or deterministic streams using `xof`
(currently supported by `HashAlgorithm::Blake3`):

```rust
use resplix_hash::xof::{hash_xof, xof_reader};
use resplix_hash::{HashAlgorithm, HashError};

fn main() -> Result<(), HashError> {
    let mut key = [0u8; 64];
    hash_xof(HashAlgorithm::Blake3, b"session-seed", &mut key)?;

    let mut reader = xof_reader(HashAlgorithm::Blake3, b"session-seed")?;
    let mut first_16 = [0u8; 16];
    reader.fill(&mut first_16)?;
    assert_eq!(&key[..16], &first_16);
    Ok(())
}
```

### 7. Runtime Policy Enforcement via `Capabilities`

Reject weak or non-cryptographic algorithms before hashing or verifying:

```rust
use resplix_hash::{Capabilities, Capability, HashAlgorithm};

fn require_cryptographic(algo: HashAlgorithm) -> Result<(), &'static str> {
    if !algo.capabilities().contains(Capability::Cryptographic) {
        return Err("non-cryptographic algorithm rejected by policy");
    }
    Ok(())
}
```

---

## Canonical Wire Format Specification

Every `Digest` text representation uses one of two strict lowercase formats:

```text
<algorithm>:<lowercase-hex>
<algorithm>:<domain-tag>:<lowercase-hex>
```

Examples:
- Untagged: `sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`
- Domain-tagged: `sha256:resplix.file.v1:2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae`

`parse()` is intentionally strict:
- Rejects uppercase hex, `0x` prefixes, and leading/trailing whitespace.
- Rejects empty algorithm identifiers, empty domain tags, domain tags containing `':'`, and empty or mismatched-length hex payloads.
- Works independently of whether the algorithm's runtime implementation feature is enabled (`Digest` parsing never needs `sha2`/`blake3` compiled in).
- For interoperability with CLI tools like `sha256sum` or `b3sum`, use `encode_hex(&digest)` and `parse_hex(algo, hex)` (note: `encode_hex` discards any `DomainTag`).

---

## Error Handling

`HashError` is `#[non_exhaustive]`:

| Variant | Cause |
|---|---|
| `AlgorithmNotEnabled { algorithm }` | Requested `HashAlgorithm` feature flag is not enabled (or algorithm does not support XOF). |
| `UnknownAlgorithm { identifier }` | Unrecognized algorithm string in `HashAlgorithm::from_str` or `parse` (requires `alloc`). |
| `MalformedDigest { reason }` | Invalid digest text, invalid domain tag, or wrong byte length for the algorithm. |
| `AlgorithmMismatch { expected, found }` | Algorithm mismatch error type for downstream validators. |
| `VerificationFailed` | `verify()` found a digest mismatch. |
| `Io(String)` | Filesystem or `Read` I/O failure (requires `alloc`). |
| `AdapterBug(String)` | Internal invariant violation (requires `alloc`). |

---

## Examples, Benchmarks, and Verification

Run examples:

```bash
cargo run --example basic_hash --features "std sha2"
cargo run --example streaming --features "std sha2"
cargo run --example batch_hash --features "std sha2 parallel"
cargo run --example file_hash --features "std sha2" -- sha256 Cargo.toml
cargo run --example xof --features "std blake3"
```

Run Criterion benchmarks:

```bash
cargo bench --features full
```

Run tests across feature combinations:

```bash
cargo test --no-default-features
cargo test --no-default-features --features "alloc sha2"
cargo test --all-features
```

---

## MSRV & Security Policy

- **MSRV**: Rust `1.75` (edition `2021`).
- **Safety**: `#![forbid(unsafe_code)]` crate-wide.
- **Security**: See [SECURITY.md](SECURITY.md) for security boundaries and vulnerability reporting.
- **Contributing**: See [CONTRIBUTING.md](CONTRIBUTING.md).
- **Changelog**: See [CHANGELOG.md](CHANGELOG.md).

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT License ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option.
