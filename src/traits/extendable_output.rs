// src/traits/extendable_output.rs

use crate::error::HashError;

use super::hash_function::HashFunction;

/// Algorithms that produce arbitrarily long output from a complete input.
///
/// This is the XOF (extendable-output function) contract. BLAKE3 is the
/// current example: it can produce its default 32-byte output, or you can
/// ask for 1 byte or 1000 bytes.
///
/// # Relationship to [`FixedOutput`](super::fixed_output::FixedOutput)
///
/// These traits are **independent**, not hierarchical. An adapter may
/// implement:
///
/// - `FixedOutput` only (SHA-256, SHA-512, SHA3-256, CRC32C)
/// - `ExtendableOutput` only (an XOF-only adapter)
/// - Both (BLAKE3, which supports both modes)
///
/// The public `hash()` function uses `FixedOutput` and produces a
/// standard-length `Digest`. Extended output is exposed via a separate
/// entry point in `xof/` (Stage 7), so that the common path never pays for
/// XOF flexibility it doesn't use.
pub trait ExtendableOutput: HashFunction {
    /// Write `out.len()` bytes of extended output from the input.
    ///
    /// The first `N` bytes of a call with `out.len() == N` must match the
    /// first `N` bytes of any longer call with the same input. This is
    /// the defining property of an XOF, and callers rely on it.
    ///
    /// # Errors
    ///
    /// As with [`FixedOutput::hash_into`](super::fixed_output::FixedOutput::hash_into),
    /// implementations should not fail on well-formed inputs; errors are exceptional.
    fn hash_xof_into(&self, input: &[u8], out: &mut [u8]) -> Result<(), HashError>;
}
