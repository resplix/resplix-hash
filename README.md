# resplix-hash

A modular, algorithm-agnostic hashing library for content-addressed storage,
data integrity, Merkle trees, and distributed infrastructure.

`resplix-hash` wraps established Rust cryptographic and checksum crates behind
a uniform, self-describing `Digest` type, streaming `Hasher`, domain-separated
framing, XOF readers, and optional `rayon` batch parallelism — with strict
feature gating and `no_std` support.

## Highlights

- **Self-describing digests**: every `Digest` carries its `HashAlgorithm` and
  optional `DomainTag`, serializing to `"<algorithm>:<hex>"` or
  `"<algorithm>:<domain>:<hex>"`.
- **Constant-time verification**: `verify()` compares digest bytes in constant
  time and automatically honors any attached `DomainTag`.
- **Streaming & I/O**: `Hasher`, `hash_reader`, and `hash_file` process
  arbitrarily large inputs in fixed chunks without buffering.
- **Domain separation & structured framing**: `hash_with_domain()` and
  `hash_fields()` length-prefix tags and field boundaries to prevent
  cross-protocol and concatenation collisions.
- **Batch & parallel hashing**: `hash_batch()` and `hash_batch_parallel()`
  produce byte-identical results across sequential and `rayon` execution.
- **Zero-by-default footprint**: `default = []` compiles with `#![no_std]` and
  `#![forbid(unsafe_code)]`, pulling in only the algorithms and platform layers
  you enable.

## Feature flags

| Feature | Implies | Description |
|---|---|---|
| `default` | — | Bare `no_std` core (`HashAlgorithm`, `Capabilities`, `Digest`, `DomainTag`, `HashError`) with no enabled algorithms or allocations. |
| `alloc` | — | Enables `Digest` encoding/parsing (`encode`, `parse`), `hash`, `verify`, `Hasher`, `hash_batch`, `xof`, and `hash_with_domain`. |
| `std` | `alloc` | Enables `hash_file`, `hash_reader`, `std::error::Error` for `HashError`, and `std` support in algorithm crates. |
| `sha2` | `dep:sha2` | Enables `HashAlgorithm::Sha256` and `HashAlgorithm::Sha512`. |
| `sha3` | `dep:sha3` | Enables `HashAlgorithm::Sha3_256`. |
| `blake3` | `dep:blake3` | Enables `HashAlgorithm::Blake3` (including `xof::hash_xof` and `xof::xof_reader`). |
| `checksum` | `dep:crc32c` | Enables `HashAlgorithm::Crc32c` (non-cryptographic integrity checksum). |
| `parallel` | `dep:rayon`, `std` | Enables `execution::hash_batch_parallel`. |
| `serde` | `dep:serde`, `alloc` | Implements string `Serialize` / `Deserialize` for `Digest` and `DigestId`. |
| `full` | `std`, `sha2`, `sha3`, `blake3`, `checksum`, `parallel`, `serde` | Convenience bundle enabling all algorithms, `std`, `parallel`, and `serde`. |

## Installation

Add `resplix-hash` to your `Cargo.toml` with the features you need:

```toml
[dependencies]
resplix-hash = { version = "0.1", features = ["std", "sha2", "blake3"] }
```

Or enable everything:

```toml
[dependencies]
resplix-hash = { version = "0.1", features = ["full"] }
```

## Quick start

### One-shot hashing and constant-time verification

```rust
use resplix_hash::{encode, hash, parse, verify, HashAlgorithm};

fn main() -> Result<(), resplix_hash::HashError> {
    let digest = hash(HashAlgorithm::Sha256, b"hello world")?;
    let text = encode(&digest); // "sha256:b94d27b9..."

    let parsed = parse(&text)?;
    verify(b"hello world", &parsed)?;
    Ok(())
}
```

### Streaming and file hashing

```rust
use resplix_hash::{hash_file, HashAlgorithm, Hasher};

fn main() -> Result<(), resplix_hash::HashError> {
    let mut hasher = Hasher::new(HashAlgorithm::Blake3)?;
    hasher.update(b"chunk one ");
    hasher.update(b"chunk two");
    let streamed = hasher.finalize()?;

    // Or hash directly from disk in 64 KiB chunks:
    // let file_digest = hash_file(HashAlgorithm::Blake3, "Cargo.toml")?;
    assert_eq!(streamed.algorithm(), HashAlgorithm::Blake3);
    Ok(())
}
```

### Domain-separated hashing and structured framing

```rust
use resplix_hash::{encode, hash_fields, hash_with_domain, parse, verify, DomainTag, HashAlgorithm};

fn main() -> Result<(), resplix_hash::HashError> {
    let file_tag = DomainTag::new("resplix.file.v1");
    let digest = hash_with_domain(HashAlgorithm::Sha256, &file_tag, b"payload")?;

    // Encodes as "sha256:resplix.file.v1:<hex>"
    let wire = encode(&digest);
    let restored = parse(&wire)?;
    assert_eq!(restored.domain(), Some(&file_tag));
    verify(b"payload", &restored)?;

    // Structured fields are length-prefixed independently:
    let entry_tag = DomainTag::new("resplix.manifest-entry.v1");
    let a = hash_fields(HashAlgorithm::Sha256, &entry_tag, &[b"a", b"bc"])?;
    let b = hash_fields(HashAlgorithm::Sha256, &entry_tag, &[b"ab", b"c"])?;
    assert_ne!(a, b);
    Ok(())
}
```

### Batch hashing and extendable output (XOF)

```rust
use resplix_hash::execution::hash_batch;
use resplix_hash::xof::hash_xof;
use resplix_hash::HashAlgorithm;

fn main() -> Result<(), resplix_hash::HashError> {
    let items: &[&[u8]] = &[b"alpha", b"beta", b"gamma"];
    let digests = hash_batch(HashAlgorithm::Sha256, items)?;
    assert_eq!(digests.len(), 3);

    let mut key_material = [0u8; 64];
    hash_xof(HashAlgorithm::Blake3, b"seed", &mut key_material)?;
    Ok(())
}
```

### Policy checks via capabilities

```rust
use resplix_hash::{Capabilities, Capability, HashAlgorithm};

let sha256_caps = HashAlgorithm::Sha256.capabilities();
assert!(sha256_caps.contains(Capability::Cryptographic));

let crc_caps = HashAlgorithm::Crc32c.capabilities();
assert!(!crc_caps.contains(Capability::Cryptographic));
assert!(Capabilities::for_algorithm(HashAlgorithm::Blake3).contains(Capability::ExtendableOutput));
```

## Security notes

- `HashAlgorithm::Crc32c` is a non-cryptographic checksum for accidental
  corruption detection only. Check `AlgorithmMetadata::cryptographic` or
  `Capabilities::contains(Capability::Cryptographic)` when enforcing policy.
- `resplix-hash` uses `#![forbid(unsafe_code)]` and delegates all primitive
  computations to established crates (`sha2`, `sha3`, `blake3`, `crc32c`).
- See [SECURITY.md](SECURITY.md) for vulnerability reporting and security policy.

## Development

Run the full test suite and examples:

```bash
cargo test --all-features
cargo run --example basic_hash --features "std sha2"
cargo run --example streaming --features "std sha2"
cargo run --example batch_hash --features "std sha2 parallel"
cargo bench --features full
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines.

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT License ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option.
