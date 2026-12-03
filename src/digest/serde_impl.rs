// src/digest/serde_impl.rs

//! `serde` support for [`Digest`].
//!
//! The serialized representation is the canonical text format from
//! [`super::encoding::encode`]:
//!
//! ```text
//! "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
//! "sha256:resplix.file.v1:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
//! ```
//!
//! A `Digest` serializes to a JSON string, not an object. This is
//! deliberate: it keeps manifests readable, `jq`-friendly, and
//! byte-comparable with standard checksum output. A JSON object with separate
//! `algorithm` and `bytes` fields would be a *second* format to maintain,
//! and the two would eventually drift.
//!
//! Binary formats (bincode, MessagePack) are **not** supported by this
//! impl. `Digest` is intended for text formats.

use alloc::borrow::Cow;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::digest::digest::Digest;
use crate::digest::encoding::encode;
use crate::digest::parser::parse;

impl Serialize for Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&encode(self))
    }
}

impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = <Cow<'de, str> as Deserialize>::deserialize(deserializer)?;
        parse(&s).map_err(serde::de::Error::custom)
    }
}
