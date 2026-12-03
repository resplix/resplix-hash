# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |

## Security Boundaries & Guarantees

`resplix-hash` wraps established cryptographic and checksum crates (`sha2`, `sha3`, `blake3`, `crc32c`) behind a uniform API. It does **not** implement cryptographic primitives from scratch and forbids `unsafe` code (`#![forbid(unsafe_code)]`).

Keep the following boundaries in mind when integrating `resplix-hash`:

1. **Checksums are not cryptographic hashes.**
   `HashAlgorithm::Crc32c` has `AlgorithmMetadata::cryptographic == false` and lacks `Capability::Cryptographic`. Never use `Crc32c` to defend against intentional tampering or untrusted inputs; verify `algo.capabilities().contains(Capability::Cryptographic)` at policy boundaries.
2. **A digest is not authentication.**
   Plain and domain-separated digests provide integrity against accidental or unauthenticated modification only when the expected digest itself comes from a trusted source. Applications requiring authenticity must add a MAC, digital signature, or authenticated channel.
3. **Constant-time verification.**
   `resplix_hash::verify` compares digest bytes in constant time with respect to byte values to avoid leaking mismatch positions when verifying attacker-influenced digests.
4. **Strict canonical parsing.**
   `resplix_hash::parse` rejects uppercase hex, whitespace, empty or colon-containing domain tags, and unexpected lengths to prevent digest-malleability bugs in manifests.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities.

Instead, report vulnerabilities privately to the repository maintainers via GitHub Security Advisories (or your organization's security contact) with:

- A description of the issue and affected crate version / feature flags.
- Steps or a minimal test case to reproduce.
- Any relevant impact assessment.

We will acknowledge receipt within 72 hours and coordinate a fix and advisory before public disclosure.
