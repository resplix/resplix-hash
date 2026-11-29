# resplix-hash

A modular, algorithm-agile hashing library for content-addressed storage,
data integrity, Merkle trees, and distributed infrastructure.

`resplix-hash` aims to provide a consistent Rust interface over established
hashing algorithms, with an emphasis on correctness, streaming workloads,
algorithm identity, and integration into storage systems.

The project is being designed as foundational infrastructure for systems
such as content-addressed storage, data transfer verification, and
authenticated data structures.

> The goal is not to invent new cryptographic primitives. The goal is to
> make established algorithms composable and reliable across infrastructure.

## Design goals

- **Algorithm agility** — support multiple hashing algorithms through a
  consistent interface.
- **Explicit algorithm identity** — digests must identify the algorithm that
  produced them.
- **Streaming-first** — hash large files and data streams without requiring
  the entire input to reside in memory.
- **Correctness** — test against official vectors and verify incremental
  hashing behavior.
- **Composable primitives** — support integration with Merkle trees,
  content-addressed storage, and data integrity workflows.
- **Feature modularity** — allow consumers to enable only the algorithms
  and functionality they need.
- **Predictable performance** — benchmark throughput, latency, and
  allocation behavior across algorithms and input sizes.
- **No custom cryptography** — rely on established, maintained
  implementations rather than implementing cryptographic algorithms from
  scratch.

## Planned algorithm families

The exact initial supported set will be finalized during API design.

| Family | Planned algorithms | Intended use |
|---|---|---|
| Cryptographic hashes | SHA-256, SHA-512, SHA-3, BLAKE3 | Integrity, content IDs, Merkle trees |
| Checksums | CRC32C and additional CRC variants | Accidental corruption detection |
| Non-cryptographic hashes | xxHash and similar algorithms | Internal indexing and performance-sensitive workloads |
| Legacy algorithms | MD5 and SHA-1, if included | Compatibility and migration only |

Cryptographic hashes, checksums, and non-cryptographic hashes serve
different purposes. They will not be presented as interchangeable
security mechanisms.

## Planned capabilities

- One-shot hashing
- Incremental and streaming hashing
- Algorithm-aware digest representation
- Digest byte and hexadecimal conversion
- Runtime algorithm selection
- Compile-time feature selection
- Official test vectors
- Streaming equivalence tests
- Benchmark suite
- Stable, documented digest serialization
- Domain-separated hashing for structured data
- Integration support for Merkle trees and content-addressed storage

## Roadmap

The roadmap is intentionally staged. The public API and serialized digest
format should be designed before they become compatibility commitments.

### Phase 1 — Foundation

- [ ] Define crate goals, scope, and security boundaries
- [ ] Establish Rust edition, MSRV, and dependency policy
- [ ] Design algorithm identifiers
- [ ] Design the digest representation
- [ ] Design the hashing interface
- [ ] Define error handling and feature flags

### Phase 2 — Initial algorithms

- [ ] SHA-256
- [ ] BLAKE3
- [ ] SHA-512
- [ ] CRC32C
- [ ] Add algorithms through independent feature flags

### Phase 3 — Correctness and compatibility

- [ ] Official test vectors for every algorithm
- [ ] Empty-input and large-input tests
- [ ] Incremental hashing equivalence tests
- [ ] Digest serialization and parsing tests
- [ ] Compatibility tests for documented formats
- [ ] Fuzz digest parsing and serialization

### Phase 4 — Performance

- [ ] Criterion benchmark suite
- [ ] Small-input latency benchmarks
- [ ] Large-input throughput benchmarks
- [ ] Streaming benchmarks
- [ ] Allocation and memory-use evaluation
- [ ] Compare algorithm performance on supported targets

### Phase 5 — Structured hashing

- [ ] Domain separation
- [ ] Unambiguous structured-input framing
- [ ] Hashing support for chunks and manifests
- [ ] Define safe composition rules for Merkle-tree use

### Phase 6 — Infrastructure integration

- [ ] Integrate with the Resplix Merkle proof implementation
- [ ] Support content-addressed storage workflows
- [ ] Evaluate file and byte-range integrity use cases
- [ ] Evaluate multi-cloud transfer verification
- [ ] Document interoperability with provider checksums

### Phase 7 — Stability

- [ ] Review public API and compatibility guarantees
- [ ] Document algorithm security considerations
- [ ] Establish release and versioning policy
- [ ] Publish crate documentation
- [ ] Prepare crates.io release

## Security considerations

A digest alone does not establish who created the data or whether the
digest itself can be trusted.

Applications requiring authenticity may need keyed hashing, a MAC,
digital signatures, authenticated metadata, or a trusted channel.

Algorithm availability does not imply regulatory approval or certification.
For example, applications with FIPS requirements must evaluate the
specific cryptographic module and operating environment they use.

This library will document the intended security properties and
limitations of each supported algorithm.

## Non-goals

- Inventing new cryptographic algorithms
- Replacing cryptographic libraries or certification processes
- Treating checksums as protection against malicious modification
- Providing a complete Merkle-tree or storage engine in the hashing crate
- Guaranteeing compliance with a regulatory framework merely by using
  a supported hash algorithm

## Status

Early design stage.

The API, supported algorithms, feature flags, and serialized digest
format are not finalized. Breaking changes should be expected before
the first stable release.

## License

License to be selected before the first public release.
