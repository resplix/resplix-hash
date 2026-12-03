# resplix-hash

A modular, algorithm-agile hashing library for content-addressed storage,
data integrity, Merkle trees, and distributed infrastructure.

`resplix-hash` provides a consistent, `no_std`-capable Rust interface over
established hashing algorithms, with explicit algorithm identity, optional
domain separation embedded directly in `Digest`, streaming I/O helpers, XOF
support, and parallel batch execution.

> The goal is not to invent new cryptographic primitives. The goal is to
> make established algorithms composable and reliable across infrastructure.

## Supported Algorithms

| Algorithm | Variant | Wire ID | Output | Cryptographic | XOF | Feature Flag |
|---|---|---|---|---|---|---|
| SHA-256 | `HashAlgorithm::Sha256` | `sha256` | 32 bytes | Yes | No | `sha2` |
| SHA-512 | `HashAlgorithm::Sha512` | `sha512` | 64 bytes | Yes | No | `sha2` |
| SHA3-256 | `HashAlgorithm::Sha3_256` | `sha3-256` | 32 bytes | Yes | No | `sha3` |
| BLAKE3 | `HashAlgorithm::Blake3` | `blake3` | 32 bytes (extensible) | Yes | Yes | `blake3` |
| CRC-32C | `HashAlgorithm::Crc32c` | `crc32c` | 4 bytes (big-endian) | **No** (checksum) | No | `checksum` |

Cryptographic hashes and checksums serve different purposes. Query
`algo.capabilities()` or `algo.metadata()` before using an algorithm in a
security-sensitive path.

## Feature Flags

By default (`default = []`), `resplix-hash` builds in `no_std` mode with no
algorithms enabled so consumers only compile what they explicitly request.

| Feature | Enables | Notes |
|---|---|---|
| `default` | *(none)* | Pure `no_std` core types (`HashAlgorithm`, `Digest`, `Capabilities`, `traits`) |
| `alloc` | `HashError` string variants, `hash`, `Hasher`, `encode`/`parse`, `domain`, `execution`, `xof` | Usable in `no_std + alloc` environments |
| `std` | `alloc`, `io` (`hash_reader`, `hash_file`), `std::error::Error` impl | Standard library file and reader streaming |
| `sha2` | `Sha256`, `Sha512` | Wraps the `sha2` crate |
| `sha3` | `Sha3_256` | Wraps the `sha3` crate |
| `blake3` | `Blake3` (fixed-output + XOF) | Wraps the `blake3` crate |
| `checksum` | `Crc32c` | Wraps the `crc32c` crate |
| `parallel` | `execution::hash_batch_parallel` | Implies `std`; uses `rayon` |
| `serde` | `Serialize` / `Deserialize` for `Digest` | Implies `alloc`; serializes as canonical string |
| `full` | `std`, `sha2`, `sha3`, `blake3`, `checksum`, `parallel`, `serde` | Recommended bundle for application code |

Add `resplix-hash` to `Cargo.toml`:

```toml
[dependencies]
resplix-hash = { version = "0.1", features = ["full"] }
```

## Quick Start

### One-Shot Hashing and Constant-Time Verification

```rust
use resplix_hash::{encode, hash, parse, verify, HashAlgorithm};

let digest = hash(HashAlgorithm::Sha256, b"hello world").unwrap();
let wire = encode(&digest);
// "sha256:b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"

let parsed = parse(&wire).unwrap();
verify(b"hello world", &parsed).unwrap();
```

### Incremental Streaming and Files

```rust
use std::io::Cursor;
use resplix_hash::{hash_reader, HashAlgorithm, Hasher};

let mut hasher = Hasher::new(HashAlgorithm::Sha256).unwrap();
hasher.update(b"hello ");
hasher.update(b"world");
let streamed = hasher.finalize().unwrap();

let mut cursor = Cursor::new(b"hello world");
let from_reader = hash_reader(HashAlgorithm::Sha256, &mut cursor).unwrap();
assert_eq!(streamed, from_reader);
```

### Domain-Separated Hashing & Self-Describing Wire Format

`DomainTag` prevents cross-protocol collisions, and `hash_fields` frames each
field with its length so `["a", "bc"]` never collides with `["ab", "c"]`.
Domain-tagged digests embed their tag in the canonical three-segment wire
format:

```text
Plain digest:         <algorithm>:<lowercase-hex>
Domain-tagged digest: <algorithm>:<domain-tag>:<lowercase-hex>
```

```rust
use resplix_hash::{
    encode, hash_fields, hash_with_domain, parse, verify, DomainTag, HashAlgorithm,
};

let file_tag = DomainTag::new("resplix.file.v1");
let digest = hash_with_domain(HashAlgorithm::Sha256, &file_tag, b"file-bytes").unwrap();

// Serializes as "sha256:resplix.file.v1:<64 hex chars>"
let wire = encode(&digest);
let parsed = parse(&wire).unwrap();
assert_eq!(parsed.domain(), Some(&file_tag));
verify(b"file-bytes", &parsed).unwrap();

// Structured multi-field hashing
let entry_tag = DomainTag::new("resplix.manifest-entry.v1");
let entry = hash_fields(HashAlgorithm::Blake3, &entry_tag, &[b"path/to/file", b"payload"]).unwrap();
assert_eq!(entry.domain(), Some(&entry_tag));
```

### Extendable-Output Functions (XOF)

```rust
use resplix_hash::xof::{hash_xof, xof_reader};
use resplix_hash::HashAlgorithm;

let mut out = [0u8; 64];
hash_xof(HashAlgorithm::Blake3, b"seed", &mut out).unwrap();

let mut reader = xof_reader(HashAlgorithm::Blake3, b"seed").unwrap();
let mut streamed = [0u8; 64];
reader.fill(&mut streamed[..16]).unwrap();
reader.fill(&mut streamed[16..]).unwrap();
assert_eq!(out, streamed);
```

### Batch and Parallel Execution

```rust
use resplix_hash::execution::{hash_batch, hash_batch_parallel};
use resplix_hash::HashAlgorithm;

let chunks: &[&[u8]] = &[b"chunk-1", b"chunk-2", b"chunk-3"];
let seq = hash_batch(HashAlgorithm::Blake3, chunks).unwrap();
let par = hash_batch_parallel(HashAlgorithm::Blake3, chunks).unwrap();
assert_eq!(seq, par);
```

### Algorithm Capabilities

```rust
use resplix_hash::{Capabilities, Capability, HashAlgorithm};

assert!(HashAlgorithm::Sha256.capabilities().contains(Capability::Cryptographic));
assert!(!HashAlgorithm::Crc32c.capabilities().contains(Capability::Cryptographic));

let required = Capabilities::CRYPTOGRAPHIC | Capabilities::EXTENDABLE_OUTPUT;
assert!(HashAlgorithm::Blake3.capabilities().supports_all(required));
```

## Examples & Benchmarks

```bash
cargo run --example basic_hash --features "std sha2"
cargo run --example streaming --features "std sha2"
cargo run --example batch_hash --features "std sha2 parallel"
cargo run --example xof --features "std blake3"

cargo bench --all-features
```

## Security Considerations

- **Checksums are not security primitives:** `HashAlgorithm::Crc32c` only detects
  accidental corruption.
- **Digests do not authenticate origin:** Applications needing authenticity must
  combine hashing with a MAC, signature, or authenticated metadata.
- **No `unsafe` code:** `#![forbid(unsafe_code)]` is enforced across the crate.

See [SECURITY.md](SECURITY.md) for full details and vulnerability reporting.

## Minimum Supported Rust Version (MSRV)

Rust **1.75.0**. MSRV compatibility is verified in CI.

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
