// examples/basic_hash.rs

//! Compute and verify a SHA-256 digest of a short message.
//!
//! Run with:
//!
//! ```text
//! cargo run --example basic_hash --features "std sha2"
//! ```

use resplix_hash::{hash, verify, HashAlgorithm};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let message = b"the quick brown fox jumps over the lazy dog";

    let digest = hash(HashAlgorithm::Sha256, message)?;
    println!("algorithm: {}", digest.algorithm());
    println!("length:    {} bytes", digest.len());
    println!("hex:       {}", hex::encode(digest.as_bytes()));

    // Round-trip verify
    verify(message, &digest)?;
    println!("verify:    ok");

    // Wrong input must fail
    let wrong = verify(b"the quick brown cat jumps over the lazy dog", &digest);
    match wrong {
        Err(resplix_hash::HashError::VerificationFailed) => {
            println!("verify:    correctly rejected modified input");
        }
        other => return Err(format!("unexpected verify result: {other:?}").into()),
    }

    Ok(())
}
