# Contributing to `resplix-hash`

Thank you for your interest in contributing! `resplix-hash` is infrastructure
code where correctness, deterministic serialization, and clean feature gating
matter most.

## Development Prerequisites

- Rust toolchain matching or newer than the MSRV (`1.75`, see `Cargo.toml`)
- `rustfmt` and `clippy` components (`rustup component add rustfmt clippy`)

## Running Checks Locally

```bash
# Format & lint
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo clippy --no-default-features -- -D warnings

# Run tests across key feature combinations
cargo test --no-default-features
cargo test --no-default-features --features "alloc sha2"
cargo test --all-features

# Build documentation cleanly
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
```

## Guidelines

1. **No custom cryptography**: Do not implement hash primitives by hand; wrap
   maintained, well-vetted crates behind `src/traits/` and feature gates.
2. **Preserve `no_std` and `#![forbid(unsafe_code)]`**: Any code compiled
   without `std` or `alloc` must continue to build under `--no-default-features`.
3. **Wire format stability**: The `<algorithm>[:<domain>]:<lowercase-hex>`
   format is a compatibility contract. Do not change existing golden vectors
   without an explicit breaking version bump.
4. **Tests & documentation**: Add known-answer or regression tests for every
   new behavior or bug fix, and update `CHANGELOG.md` under `[Unreleased]`.

## Pull Request Process

1. Fork the repository and create a topic branch from `main`.
2. Ensure all CI checks (`fmt`, `clippy`, feature matrix tests, `cargo doc`) pass.
3. Open a pull request describing the motivation, design tradeoffs, and test
   coverage.

## License

By contributing, you agree that your contributions will be dual-licensed under
`MIT OR Apache-2.0`.
