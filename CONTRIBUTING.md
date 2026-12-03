# Contributing to `resplix-hash`

Thank you for contributing to `resplix-hash`!

## Development Setup

- Rust toolchain `>= 1.75` (MSRV) with `rustfmt` and `clippy` components (see `rust-toolchain.toml`).
- Run the full test suite and doctests:

```bash
cargo test --all-features
cargo test --doc --all-features
```

- Check `no_std` and minimal feature combinations:

```bash
cargo check --no-default-features
cargo test --no-default-features --features "alloc sha2"
cargo test --features full
```

- Check formatting and lints (CI treats warnings as errors):

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
```

- Run Criterion benchmarks:

```bash
cargo bench --all-features
```

## Architecture & Conventions

- **No `unsafe` code:** `#![forbid(unsafe_code)]` is enforced crate-wide.
- **No custom cryptography:** New algorithms should wrap established, audited Rust crates behind `src/traits/` and feature-gate them in `Cargo.toml`.
- **`no_std` compatibility:** Core types (`HashAlgorithm`, `Capabilities`, `Digest`, `DomainTag::new`, `traits`) must compile with `--no-default-features`. Allocation-requiring paths use `alloc` (`#[cfg(feature = "alloc")]`), and filesystem/reader paths require `std` (`#[cfg(feature = "std")]`).
- **Stable identifiers & wire formats:** Never alter `HashAlgorithm::as_str()` or the `<algo>:<hex>` / `<algo>:<domain>:<hex>` encoding without a breaking semver release.
- **Tests:** Every new algorithm must include official known-answer vectors (`tests/vectors.rs`), streaming equivalence (`tests/streaming.rs`), golden serialization (`tests/serialization.rs`), and compatibility coverage (`tests/compatibility.rs`).

## Pull Request Checklist

1. Format code with `cargo fmt`.
2. Ensure `cargo clippy --all-targets --all-features -- -D warnings` passes cleanly.
3. Ensure `cargo test --all-features` and `cargo test --doc --all-features` pass.
4. Update `CHANGELOG.md` under `[Unreleased]` for user-facing changes.
