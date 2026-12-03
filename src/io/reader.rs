// src/io/reader.rs

//! Hash a `std::io::Read` incrementally.

use std::io::Read;

use crate::algorithm::id::HashAlgorithm;
use crate::digest::digest::Digest;
use crate::error::HashError;
use crate::hash::Hasher;

/// Default chunk size for [`hash_reader`].
///
/// 64 KiB. This is a compromise:
///
/// - Large enough to amortize the per-`read` syscall cost.
/// - Small enough that the L1/L2 cache isn't thrashed between `read`
///   and `update` (both operate on the same buffer).
/// - Aligned to common filesystem block sizes (4 KiB × 16).
///
/// `sha256sum` uses 32 KiB. `b3sum` uses 64 KiB. Either is fine; 64 KiB
/// is the modern default and it matches `std::io::copy`'s internal
/// `DEFAULT_BUF_SIZE`.
pub const DEFAULT_CHUNK_SIZE: usize = 64 * 1024;

/// Hash the entire contents of `reader` with `algorithm`, returning
/// the digest.
///
/// Reads in [`DEFAULT_CHUNK_SIZE`] chunks and feeds them to a
/// [`Hasher`]. Memory usage is O(chunk_size), independent of input
/// length.
///
/// # Errors
///
/// - [`HashError::AlgorithmNotEnabled`] if `algorithm` isn't compiled in.
/// - [`HashError::Io`] if `reader` returns an I/O error.
///
/// # Example
///
/// ```rust,ignore
/// use std::io::Cursor;
/// use resplix_hash::{io::hash_reader, HashAlgorithm};
///
/// let mut cursor = Cursor::new(b"hello, world");
/// let d = hash_reader(HashAlgorithm::Sha256, &mut cursor).unwrap();
/// ```
pub fn hash_reader<R: Read>(
    algorithm: HashAlgorithm,
    reader: &mut R,
) -> Result<Digest, HashError> {
    hash_reader_with_chunk_size(algorithm, reader, DEFAULT_CHUNK_SIZE)
}

/// Like [`hash_reader`] but with a caller-specified chunk size.
///
/// Useful for benchmarking chunk-size sensitivity and for embedded
/// environments with constrained stacks (the buffer is allocated on
/// the stack by `std::io::Read::read`'s callers in some paths — but
/// we allocate it on the stack here, so very large chunk sizes will
/// bloat stack usage).
///
/// # Panics
///
/// Panics if `chunk_size == 0`. Zero-size chunks would loop forever,
/// and this is a programmer error, not a user input.
pub fn hash_reader_with_chunk_size<R: Read>(
    algorithm: HashAlgorithm,
    reader: &mut R,
    chunk_size: usize,
) -> Result<Digest, HashError> {
    assert!(chunk_size > 0, "hash_reader: chunk_size must be non-zero");

    let mut hasher = Hasher::new(algorithm)?;
    let mut buf = vec![0u8; chunk_size];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(HashError::from(e)),
        }
    }
    hasher.finalize()
}