# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-03

### Added

- Core algorithm identity (`HashAlgorithm`), static metadata (`AlgorithmMetadata`, `OutputKind`), and capability flags (`Capability`, `Capabilities`).
- Feature-gated algorithm adapters:
  - `sha2`: SHA-256 (`sha256`) and SHA-512 (`sha512`)
  - `sha3`: SHA3-256 (`sha3-256`)
  - `blake3`: BLAKE3 (`blake3`) with fixed-output and XOF support
  - `checksum`: CRC-32C (`crc32c`, non-cryptographic)
- One-shot hashing (`hash`), incremental streaming (`Hasher`), constant-time verification (`verify`), and `std::io::Read` / file helpers (`hash_reader`, `hash_reader_with_chunk_size`, `hash_file`).
- Self-describing `Digest` representation with optional `DomainTag` (`<algo>:<hex>` and `<algo>:<domain>:<hex>` wire formats), canonical text `encode` / `parse` / `encode_hex` / `parse_hex`, and `serde` support.
- Domain-separated and length-prefixed structured hashing (`DomainTag`, `hash_with_domain`, `hash_fields`, `framed_update`).
- Extendable-output (XOF) API (`xof::hash_xof`, `xof::xof_reader`, `XofReader`).
- Sequential and Rayon-backed parallel batch hashing (`execution::hash_batch`, `execution::hash_batch_owned`, `execution::hash_batch_parallel`).
- Comprehensive test suite (`vectors`, `streaming`, `serialization`, `domain`, `execution`, `xof`, `compatibility`, `integration`), Criterion benchmarks, examples, and CI/security/release workflows.
