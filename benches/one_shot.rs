// benches/one_shot.rs

//! One-shot `resplix_hash::hash` latency and throughput benchmarks.
//!
//! Run with:
//!
//! ```text
//! cargo bench --features full --bench one_shot
//! ```

use std::hint::black_box;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use resplix_hash::{hash, HashAlgorithm};

#[allow(clippy::vec_init_then_push)]
fn enabled_algorithms() -> Vec<HashAlgorithm> {
    #[allow(unused_mut)]
    let mut algos = Vec::new();
    #[cfg(feature = "sha2")]
    {
        algos.push(HashAlgorithm::Sha256);
        algos.push(HashAlgorithm::Sha512);
    }
    #[cfg(feature = "sha3")]
    algos.push(HashAlgorithm::Sha3_256);
    #[cfg(feature = "blake3")]
    algos.push(HashAlgorithm::Blake3);
    #[cfg(feature = "checksum")]
    algos.push(HashAlgorithm::Crc32c);
    algos
}

fn bench_one_shot(c: &mut Criterion) {
    let sizes: &[usize] = &[64, 1024, 64 * 1024, 1024 * 1024];

    for algo in enabled_algorithms() {
        let mut group = c.benchmark_group(format!("one_shot/{algo}"));
        for &size in sizes {
            let input = vec![0xab_u8; size];
            group.throughput(Throughput::Bytes(size as u64));
            group.bench_with_input(BenchmarkId::from_parameter(size), &input, |b, data| {
                b.iter(|| hash(algo, black_box(data)).unwrap());
            });
        }
        group.finish();
    }
}

criterion_group!(benches, bench_one_shot);
criterion_main!(benches);
