// src/digest/mod.rs

pub mod digest;
pub use digest::{Digest, MAX_DIGEST_LEN};
pub mod digest_id;    // still empty, keep for future DigestId newtype
pub mod encoding;
pub mod parser;
pub use encoding::{encode, encode_hex};
pub use parser::{parse, parse_hex};
#[cfg(feature = "serde")]
mod serde;
#[cfg(feature = "serde")]
mod serde_impl;