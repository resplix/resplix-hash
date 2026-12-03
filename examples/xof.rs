// examples/xof.rs

//! Demonstrate XOF output and prefix-consistency.
//! Run with:
//!     cargo run --example xof --features "std blake3"

use resplix_hash::{
    xof::{hash_xof, xof_reader},
    HashAlgorithm,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let input = b"the quick brown fox";

    // One-shot XOF
    let mut out = [0u8; 64];
    hash_xof(HashAlgorithm::Blake3, input, &mut out)?;
    println!("64 bytes:    {}", hex::encode(out));

    // Prefix consistency check
    let mut short = [0u8; 16];
    hash_xof(HashAlgorithm::Blake3, input, &mut short)?;
    assert_eq!(&out[..16], &short);
    println!("16-byte prefix matches: ok");

    // Streaming reader — fill in chunks
    let mut reader = xof_reader(HashAlgorithm::Blake3, input)?;
    let mut streamed = [0u8; 64];
    reader.fill(&mut streamed[..8])?;
    reader.fill(&mut streamed[8..24])?;
    reader.fill(&mut streamed[24..])?;
    assert_eq!(streamed, out, "streamed fill differs from one-shot");
    println!("streamed fill matches one-shot: ok");

    Ok(())
}
