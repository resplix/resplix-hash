// src/domain/mod.rs

//! Domain-separated and structured hashing.
//!
//! Prevents cross-protocol collisions and disambiguates field
//! boundaries. See [`DomainTag`] for the tag conventions.

#[allow(clippy::module_inception)]
pub mod domain;
#[cfg(feature = "alloc")]
pub mod framing;

pub use domain::DomainTag;
#[cfg(feature = "alloc")]
pub use domain::{hash_fields, hash_with_domain};
#[cfg(feature = "alloc")]
pub use framing::framed_update;
