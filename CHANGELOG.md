# Changelog

All notable changes to `resplix-hash` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-03

### Added
- Core `HashAlgorithm` identity (`Sha256`, `Sha512`, `Sha3_256`, `Blake3`, `Crc32c`), `AlgorithmMetadata`, and `Capabilities` bitset.
- Feature-gated adapters over `sha2`, `sha3`, `blake3`, and `crc32c` with `#![no_std]` and `#![forbid(unsafe_code)]` support.
- Self-describing `Digest` and `DigestId` types supporting optional `DomainTag` separation and canonical `<algorithm>[:<domain>]:<hex>` encoding and strict parsing.
- Optional `serde` string serialization/deserialization for `Digest` and `DigestId`.
- One-shot `hash()`, constant-time `verify()`, and incremental streaming `Hasher`.
- `std::io::Read` and filesystem helpers (`hash_reader`, `hash_reader_with_chunk_size`, `hash_file`).
- Domain-separated hashing (`hash_with_domain`) and length-prefixed field framing (`hash_fields`, `framed_update`).
- Sequential and `rayon`-parallel batch hashing (`hash_batch`, `hash_batch_owned`, `hash_batch_parallel`).
- BLAKE3 extendable-output functions (`xof::hash_xof`, `xof::xof_reader`, `XofReader`).
- Known-answer vector, streaming, serialization, domain, compatibility, XOF, and end-to-end integration tests, Criterion benchmarks, and examples.
- GitHub Actions CI, security audit (`cargo-audit`, `cargo-deny`, MSRV 1.75), and crates.io release workflows.
