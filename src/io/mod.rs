// src/io/mod.rs

//! File and reader hashing.
//!
//! Requires `std`. In `no_std + alloc` builds, only the in-memory
//! `Hasher` and one-shot `hash()` are available; feeding bytes from
//! a `Read` is a std-only capability.

pub mod file;
pub mod reader;

pub use file::hash_file;
pub use reader::{hash_reader, hash_reader_with_chunk_size, DEFAULT_CHUNK_SIZE};
