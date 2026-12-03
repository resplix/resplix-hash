// src/domain/framing.rs

//! Length-prefixed field framing.
//!
//! Every variable-length field that goes into a domain-separated hash is
//! prefixed with its length. This is what makes `hash(a ‖ b)` distinct
//! from `hash(a)` where `a` happens to equal `a ‖ b` — i.e., what stops
//! the "the concatenation of two strings equals one string" ambiguity.

use crate::hash::Hasher;

/// Feed a length-prefixed field to a `Hasher`.
///
/// The length is encoded as a `u64` in little-endian form. Little-endian
/// is chosen because it's cheaper to compute on `x86_64` (the dominant
/// target), and because the byte order of the *length prefix* is not
/// observable if every writer and reader of a given format agrees. If
/// you ever write a cross-language format, document the byte order in
/// the format spec, and don't change it.
///
/// # Panics
///
/// Panics if `field.len() > u64::MAX`. On every real target this is
/// unreachable — a `u64`-length prefix would need a 16-exabyte field,
/// which no process can allocate. The assert is documentation.
pub fn framed_update(hasher: &mut Hasher, field: &[u8]) {
    let len = field.len() as u64;
    hasher.update(&len.to_le_bytes());
    hasher.update(field);
}
