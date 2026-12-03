// examples/streaming.rs

//! Incremental `Hasher` and `std::io::Read` streaming example.
//!
//! Run with:
//!     cargo run --example streaming --features "std sha2"

use std::io::Cursor;

use resplix_hash::{encode, hash, hash_reader, HashAlgorithm, Hasher};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let payload: Vec<u8> = (0..=255u8).cycle().take(128 * 1024).collect();

    // 1. One-shot reference digest.
    let one_shot = hash(HashAlgorithm::Sha256, &payload)?;

    // 2. Incremental `Hasher` fed in arbitrary chunks.
    let mut hasher = Hasher::new(HashAlgorithm::Sha256)?;
    for chunk in payload.chunks(4096) {
        hasher.update(chunk);
    }
    let streamed = hasher.finalize()?;

    // 3. `hash_reader` over any `std::io::Read`.
    let mut cursor = Cursor::new(&payload);
    let from_reader = hash_reader(HashAlgorithm::Sha256, &mut cursor)?;

    assert_eq!(one_shot, streamed);
    assert_eq!(one_shot, from_reader);

    println!("all three modes agree: {}", encode(&streamed));
    Ok(())
}
