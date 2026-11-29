// src/traits/fixed_output.rs

use crate::algorithm::id::HashAlgorithm;
use crate::error::HashError;

use super::hash_function::HashFunction;

/// Algorithms that produce a fixed-length output from a complete input.
///
/// This is the "one-shot" contract: give me all the bytes, I give you the
/// digest. Streaming is handled separately by [`super::Hasher`] (see
/// `hash/hasher.rs`), which wraps a [`FixedOutput`] adapter and provides
/// the `update`/`finalize` state machine.
///
/// # Why not make this `Digest`-returning?
///
/// Because the trait lives *below* the public API. If `FixedOutput::hash`
/// returned a `Digest`, then implementing a new algorithm would require
/// constructing a `Digest`, which validates length and algorithm
/// consistency. That's the right behavior for the *public* API, but it's
/// busywork for the adapter author. Adapters return raw bytes; the layer
/// above wraps them.
pub trait FixedOutput: HashFunction {
    /// Length of the output in bytes.
    ///
    /// Must be a constant for a given adapter — the digest length of a
    /// fixed-output algorithm does not vary by input.
    fn output_len(&self) -> usize;

    /// Hash the complete input, writing the digest into `out`.
    ///
    /// `out` must be exactly `self.output_len()` bytes long. Implementations
    /// must not write past `out.len()`; violating this is a bug in the
    /// adapter, and will be caught in debug builds via the assertion below
    /// in [`hash_into`] wrapper.
    ///
    /// # Errors
    ///
    /// Implementations should not fail on well-formed inputs. Failures may
    /// occur for platform reasons (e.g., hardware acceleration unavailable
    /// and the adapter has no fallback) but these are exceptional.
    fn hash_into(&self, input: &[u8], out: &mut [u8]) -> Result<(), HashError>;
}