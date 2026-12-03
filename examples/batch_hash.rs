// examples/batch_hash.rs

//! Sequential and (optionally) parallel batch hashing example.
//!
//! Run with:
//!
//! ```text
//! cargo run --example batch_hash --features "std sha2"
//! cargo run --example batch_hash --features "std sha2 parallel"
//! ```

use resplix_hash::execution::hash_batch;
use resplix_hash::{encode, HashAlgorithm};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let items: &[&[u8]] = &[b"chunk-0001", b"chunk-0002", b"chunk-0003", b"chunk-0004"];

    let seq = hash_batch(HashAlgorithm::Sha256, items)?;
    for (idx, digest) in seq.iter().enumerate() {
        println!("item {idx}: {}", encode(digest));
    }

    #[cfg(feature = "parallel")]
    {
        let par = resplix_hash::execution::hash_batch_parallel(HashAlgorithm::Sha256, items)?;
        assert_eq!(seq, par);
        println!(
            "parallel batch matched sequential batch ({} digests)",
            par.len()
        );
    }

    Ok(())
}
