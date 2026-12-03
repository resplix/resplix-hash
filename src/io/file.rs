// src/io/file.rs

//! Hash a file from the filesystem.

use std::fs::File;
use std::path::Path;

use crate::algorithm::id::HashAlgorithm;
use crate::digest::digest::Digest;
use crate::error::HashError;

use super::reader::hash_reader;

/// Hash the file at `path` with `algorithm`.
///
/// Opens the file, hashes its contents, and closes it. No metadata
/// (size, mtime, permissions) is checked — a file that's being written
/// while it's hashed will produce a digest of an inconsistent snapshot.
/// Callers that care should stat the file before and after, or take a
/// lock.
///
/// # Errors
///
/// - [`HashError::Io`] if the file can't be opened or read.
/// - [`HashError::AlgorithmNotEnabled`] if `algorithm` isn't compiled in.
///
/// # Example
///
/// ```rust,ignore
/// use resplix_hash::{io::hash_file, HashAlgorithm};
///
/// let d = hash_file(HashAlgorithm::Sha256, "target/example.txt").unwrap();
/// ```
pub fn hash_file<P: AsRef<Path>>(
    algorithm: HashAlgorithm,
    path: P,
) -> Result<Digest, HashError> {
    let mut file = File::open(path)?;
    hash_reader(algorithm, &mut file)
}