// src/domain/mod.rs

//! Domain-separated and structured hashing.
//!
//! Prevents cross-protocol collisions and disambiguates field
//! boundaries. See [`DomainTag`] for the tag conventions.

pub mod domain;
pub mod framing;

pub use domain::{hash_fields, hash_with_domain, DomainTag};
pub use framing::framed_update;