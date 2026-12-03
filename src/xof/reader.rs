// src/xof/reader.rs

//! Streaming extendable-output (XOF) readers.
//!
//! A [`XofReader`] produces pseudorandom bytes derived deterministically
//! from an input, with no fixed upper limit. The defining property is
//! **prefix consistency**: if you ask for 16 bytes, finalize, and ask
//! again for 32, the first 16 bytes of the second read are identical to
//! the first read.

use crate::error::HashError;

/// Streaming reader over XOF output.
///
/// Implementations are produced by [`super::xof_reader`]. They are
/// stateful: each `fill` call advances the stream.
pub trait XofReader {
    /// Fill `out` with the next `out.len()` bytes of XOF output.
    ///
    /// Consecutive calls produce consecutive bytes of the stream. On a
    /// fresh reader, the first `fill` produces bytes `[0..out.len())`;
    /// the next produces `[out.len()..2*out.len())`; and so on.
    ///
    /// # Errors
    ///
    /// As per the one-shot XOF adapter: exceptional only.
    fn fill(&mut self, out: &mut [u8]) -> Result<(), HashError>;
}
