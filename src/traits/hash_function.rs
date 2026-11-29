// src/traits/hash_function.rs

use crate::algorithm::id::HashAlgorithm;
use crate::algorithm::metadata::AlgorithmMetadata;

/// The minimum contract every algorithm adapter must satisfy.
///
/// `HashFunction` carries *identity* and *metadata* only. It does not
/// define how to hash anything — that's the job of [`FixedOutput`] or
/// [`ExtendableOutput`] (or both, for algorithms like BLAKE3 that support
/// each in different modes).
///
/// # Why split identity from hashing?
///
/// Because some callers only need to know *what* an algorithm is — for
/// example, code parsing a persisted digest needs to resolve the
/// algorithm tag without ever invoking it. Requiring those callers to
/// also depend on the hashing trait would drag in the algorithm's
/// implementation crate unnecessarily.
pub trait HashFunction {
    /// The stable algorithm identity this adapter implements.
    fn algorithm(&self) -> HashAlgorithm;

    /// Static metadata about this algorithm (output size, capabilities).
    ///
    /// Provided as a method (rather than an associated const) so that
    /// the return type stays `AlgorithmMetadata`, matching the
    /// `for_algorithm` constructor and allowing future adapters to
    /// override metadata if a feature flag changes behavior.
    fn metadata(&self) -> AlgorithmMetadata {
        AlgorithmMetadata::for_algorithm(self.algorithm())
    }
}