// src/digest/serde_impl.rs

//! `serde` support for [`Digest`].
//!
//! The serialized representation is the canonical text format from
//! [`super::encoding::encode`]:
//!
//! ```text
//! "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
//! ```
//!
//! A `Digest` serializes to a JSON string, not an object. This is
//! deliberate: it keeps manifests readable, `jq`-friendly, and
//! byte-comparable with `sha256sum` output. A JSON object with separate
//! `algorithm` and `bytes` fields would be a *second* format to maintain,
//! and the two would eventually drift.
//!
//! Binary formats (bincode, MessagePack) are **not** supported by this
//! impl. `Digest` is intended for text formats. If you need bincode, use
//! a `#[serde(with = ...)]` adapter that serializes the digest as a
//! 66-byte array; don't try to make this impl work for both.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::digest::digest::Digest;
use crate::digest::encoding::encode;
use crate::digest::parser::parse;

impl Serialize for Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // `encode` allocates because the hex form isn't stored on the
        // Digest. That's the Stage 1 tradeoff: `Digest` is 66 bytes
        // (algorithm + [u8; 64] + len), which is the right size for
        // in-memory comparison and hashing, but doesn't hold the text
        // form. Allocation happens once per serialize call.
        serializer.serialize_str(&encode(self))
    }
}

impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // `Cow<'de, str>` gives us both paths:
        // - Borrowed: JSON from a `&str` buffer (the common case) never
        //   allocates.
        // - Owned: `serde_json::from_reader` and binary formats that
        //   can't borrow allocate exactly one `String` per digest.
        //
        // With `<&'de str as Deserialize>` the reader path wouldn't
        // compile (or would fail at runtime for serde_json), which is
        // the bug this impl avoids.
        #[cfg(not(feature = "std"))]
        use alloc::borrow::Cow;
        #[cfg(feature = "std")]
        use std::borrow::Cow;

        let s = <Cow<'de, str> as Deserialize>::deserialize(deserializer)?;
        parse(&s).map_err(serde::de::Error::custom)
    }
}