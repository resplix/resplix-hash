// src/error.rs

use core::fmt;

#[cfg(feature = "alloc")]
use alloc::string::String;

/// Errors produced by `resplix-hash` operations.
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
    #[cfg(feature = "alloc")]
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
    #[cfg(feature = "alloc")]
    Io(String),

    /// An adapter violated its contract. Indicates a bug in
    /// `resplix-hash` itself, not a problem with the caller's input.
    #[cfg(feature = "alloc")]
    AdapterBug(String),
}

impl HashError {
    #[allow(dead_code)]
    pub(crate) fn adapter_length_mismatch(context: &str, expected: usize, got: usize) -> Self {
        #[cfg(feature = "alloc")]
        {
            Self::AdapterBug(alloc::format!(
                "{context}: expected {expected}-byte out, got {got}"
            ))
        }
        #[cfg(not(feature = "alloc"))]
        {
            let _ = (context, expected, got);
            Self::MalformedDigest {
                reason: "adapter output length mismatch",
            }
        }
    }
}

impl fmt::Display for HashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlgorithmNotEnabled { algorithm } => {
                write!(f, "algorithm '{algorithm}' is not enabled in this build")
            }
            #[cfg(feature = "alloc")]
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
            #[cfg(feature = "alloc")]
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
            #[cfg(feature = "alloc")]
            Self::AdapterBug(msg) => write!(f, "adapter bug: {msg}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for HashError {}

#[cfg(feature = "std")]
impl From<std::io::Error> for HashError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}
