// examples/file_hash.rs

//! Hash a file from the command line.
//!
//! Run with:
//!
//! ```text
//! cargo run --example file_hash --features "std sha2" -- <algorithm> <path>
//! ```
//!
//! Example:
//!
//! ```text
//! cargo run --example file_hash --features "std sha2" -- sha256 Cargo.toml
//! ```

use std::env;
use std::process::ExitCode;

use resplix_hash::{encode, hash_file, HashAlgorithm};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: file_hash <algorithm> <path>");
        eprintln!("  algorithms: sha256, sha512, sha3-256, blake3, crc32c");
        return ExitCode::from(2);
    }

    let algorithm = match HashAlgorithm::from_str(&args[1]) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    match hash_file(algorithm, &args[2]) {
        Ok(d) => {
            println!("{}", encode(&d));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
