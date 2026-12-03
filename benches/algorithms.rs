// benches/algorithms.rs

//! Cross-algorithm comparison across representative payload sizes.
//!
//! Run with:
//!     cargo bench --features full --bench algorithms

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

fn bench_algorithms(c: &mut Criterion) {
    let algos = enabled_algorithms();
    let sizes: &[(&str, usize)] = &[("256B", 256), ("64KiB", 64 * 1024), ("1MiB", 1024 * 1024)];

    for &(label, size) in sizes {
        let input = vec![0xcd_u8; size];
        let mut group = c.benchmark_group(format!("algorithms/{label}"));
        group.throughput(Throughput::Bytes(size as u64));

        for &algo in &algos {
            group.bench_with_input(
                BenchmarkId::from_parameter(algo.as_str()),
                &input,
                |b, data| {
                    b.iter(|| hash(algo, black_box(data)).unwrap());
                },
            );
        }

        group.finish();
    }
}

criterion_group!(benches, bench_algorithms);
criterion_main!(benches);
