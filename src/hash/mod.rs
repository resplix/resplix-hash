// src/hash/mod.rs

pub mod hasher;
pub mod one_shot;
pub mod verify;

pub use hasher::Hasher;
pub use one_shot::hash;
pub use verify::verify;
mod dispatch_streaming;
