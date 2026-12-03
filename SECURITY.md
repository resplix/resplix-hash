# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |

## Cryptographic & Integrity Boundaries

- **Algorithm delegation**: `resplix-hash` does not implement cryptographic
  primitives from scratch. All hashing primitives are delegated to audited,
  widely used Rust crates (`sha2`, `sha3`, `blake3`, `crc32c`).
- **No `unsafe` code**: The crate enforces `#![forbid(unsafe_code)]` at the
  crate root and in `[lints.rust]`.
- **Non-cryptographic checksums**: `HashAlgorithm::Crc32c` is intended solely
  for accidental corruption detection and **must not** be used for security
  verification, content authenticity, or adversarial integrity checks. Use
  `AlgorithmMetadata::cryptographic` or
  `Capabilities::contains(Capability::Cryptographic)` to enforce policy.
- **Constant-time verification**: `verify()` compares digest bytes in constant
  time and automatically binds verification to both `Digest::algorithm()` and
  any attached `Digest::domain()`.
- **Strict parsing**: `parse()` rejects uppercase hex, whitespace, missing or
  empty fields, and domain tags containing `':'`.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report security issues privately through GitHub Security Advisories
for this repository (or contact the maintainers directly via the repository's
private security reporting channel) with:

1. A description of the vulnerability and affected feature flags/versions.
2. Steps to reproduce or a minimal proof-of-concept test case.
3. Any known mitigations or suggested fixes.

We aim to acknowledge reports within 48 hours and coordinate a fix and advisory
before public disclosure.
