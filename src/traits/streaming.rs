// src/traits/streaming.rs

//! Streaming hashing contract.
//!
//! [`FixedOutput`](super::fixed_output::FixedOutput) is a *one-shot*
//! contract: give me all the bytes, here's the digest. Streaming is
//! different: bytes arrive incrementally, and the digest is produced at
//! the end. The two traits model two genuinely different use cases, and
//! neither subsumes the other.
//!
//! # Why not a single `StreamingHasher` trait?
//!
//! Because BLAKE3's XOF mode wants a different finalize than its
//! default 32-byte mode. Splitting `Update` from `Finalize` lets the
//! BLAKE3 adapter provide:
//!
//! - `Update` (once, shared by both modes)
//! - `FixedFinalize` (32 bytes, for `hash()`/`Hasher`)
//! - `ExtendableFinalize` (any length, for `xof::hash_xof()` — Stage 7)
//!
//! A single trait with both methods would force BLAKE3 to choose which
//! finalize it implements, or to make `finalize` generic over output
//! type — both worse than two traits that compose.

#[cfg(feature = "alloc")]
use crate::algorithm::id::HashAlgorithm;
use crate::error::HashError;

/// Streaming input: feed bytes incrementally.
///
/// `update` may be called any number of times, in any chunk size.
/// Implementations must guarantee that the digest produced after all
/// `update` calls is identical regardless of chunk boundaries.
pub trait Update {
    /// Append `data` to the hash state.
    fn update(&mut self, data: &[u8]);
}

/// Fixed-output finalization: produce `output_len` bytes and no more.
///
/// Consumes `self`. The output length is the same as
/// [`FixedOutput::output_len`](super::fixed_output::FixedOutput::output_len)
/// for the corresponding one-shot adapter — the two traits are siblings
/// over the same algorithm and must agree on length.
pub trait FixedFinalize: Sized {
    /// Length of the digest this will produce, in bytes.
    fn output_len(&self) -> usize;

    /// Consume the streaming hasher, writing the digest into `out`.
    ///
    /// `out` must be exactly `self.output_len()` bytes long.
    ///
    /// # Errors
    ///
    /// As per `FixedOutput::hash_into`: exceptional only.
    fn finalize_into(self, out: &mut [u8]) -> Result<(), HashError>;
}

/// An object-safe streaming hasher for a specific algorithm.
///
/// This is what `dispatch_streaming` returns in streaming mode. It is
/// object-safe and `Send + Sync`, so it can be stored in
/// `Box<dyn StreamingHasher>` — which is exactly what `crate::hash::Hasher`
/// does.
///
/// Implementations are created by internal dispatch and should not be
/// constructed by hand.
#[cfg(feature = "alloc")]
pub trait StreamingHasher: Update + Send + Sync {
    /// Algorithm identity (for diagnostics and `Hasher::algorithm`).
    fn algorithm(&self) -> HashAlgorithm;

    /// Length of the digest this will produce, in bytes.
    fn output_len(&self) -> usize;

    /// Consume the boxed streaming hasher, writing the digest into `out`.
    ///
    /// `out` must be exactly `self.output_len()` bytes long.
    fn finalize_into_boxed(self: alloc::boxed::Box<Self>, out: &mut [u8]) -> Result<(), HashError>;
}
