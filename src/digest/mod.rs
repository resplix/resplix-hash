// src/digest/mod.rs

#[allow(clippy::module_inception)]
pub mod digest;
pub mod digest_id;
#[cfg(feature = "alloc")]
pub mod encoding;
#[cfg(feature = "alloc")]
pub mod parser;
#[cfg(feature = "serde")]
mod serde_impl;

pub use digest::{Digest, MAX_DIGEST_LEN};
pub use digest_id::DigestId;
#[cfg(feature = "alloc")]
pub use encoding::{encode, encode_hex};
#[cfg(feature = "alloc")]
pub use parser::{parse, parse_hex};
