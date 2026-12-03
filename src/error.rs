// src/error.rs

use core::fmt;

/// Errors produced by resplix-hash operations.
///
/// This enum is `#[non_exhaustive]`: new variants may be added in minor
/// versions. Match with a trailing `_ =>` arm.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashError {
    /// The requested algorithm is not compiled into this build
    /// (feature gate disabled).
    AlgorithmNotEnabled { algorithm: &'static str },

    /// The requested algorithm identifier is not recognized.
    UnknownAlgorithm { identifier: String },

    /// A digest was parsed from text but is malformed.
    MalformedDigest { reason: &'static str },

    /// The digest's declared algorithm does not match what was expected.
    AlgorithmMismatch {
        expected: &'static str,
        found: &'static str,
    },

    /// A verification check failed (digest did not match input).
    VerificationFailed,

    /// I/O error during streaming or file hashing.
    Io(String),

    /// An adapter violated its contract. Indicates a bug in
    /// `resplix-hash` itself, not a problem with the caller's input.
    AdapterBug(String),
}

impl fmt::Display for HashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlgorithmNotEnabled { algorithm } => {
                write!(f, "algorithm '{algorithm}' is not enabled in this build")
            }
            Self::UnknownAlgorithm { identifier } => {
                write!(f, "unknown algorithm identifier: '{identifier}'")
            }
            Self::MalformedDigest { reason } => {
                write!(f, "malformed digest: {reason}")
            }
            Self::AlgorithmMismatch { expected, found } => {
                write!(
                    f,
                    "algorithm mismatch: expected '{expected}', found '{found}'"
                )
            }
            Self::VerificationFailed => write!(f, "digest verification failed"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
            Self::AdapterBug(msg) => write!(f, "adapter bug: {msg}"),
        }
    }
}

impl std::error::Error for HashError {}

#[cfg(feature = "std")]
impl From<std::io::Error> for HashError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}