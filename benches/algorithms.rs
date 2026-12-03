// benches/algorithms.rs

//! Cross-algorithm comparison across small, medium, and large inputs,
//! including domain-separated hashing and BLAKE3 XOF.
//!
//! Run with:
//!     cargo bench --all-features --bench algorithms

use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use resplix_hash::{hash, hash_with_domain, DomainTag, HashAlgorithm};

#[cfg(feature = "blake3")]
use resplix_hash::xof::hash_xof;

fn active_algorithms() -> Vec<HashAlgorithm> {
    HashAlgorithm::ALL
        .iter()
        .copied()
        .filter(|algo| algo.is_enabled())
        .collect()
}

fn bench_algorithms(c: &mut Criterion) {
    let algorithms = active_algorithms();
    let sizes = [("64B", 64usize), ("4KiB", 4096), ("1MiB", 1 << 20)];
    let tag = DomainTag::new("resplix.bench.v1");

    for (label, size) in sizes {
        let input = vec![0x3cu8; size];
        let mut group = c.benchmark_group(format!("algorithms/{label}"));
        group.throughput(Throughput::Bytes(size as u64));

        for &algorithm in &algorithms {
            group.bench_with_input(
                BenchmarkId::new("plain", algorithm),
                &input,
                |b, data| b.iter(|| hash(algorithm, black_box(data)).unwrap()),
            );

            group.bench_with_input(
                BenchmarkId::new("domain", algorithm),
                &input,
                |b, data| {
                    b.iter(|| hash_with_domain(algorithm, &tag, black_box(data)).unwrap())
                },
            );
        }

        #[cfg(feature = "blake3")]
        {
            let mut xof_out = [0u8; 64];
            group.bench_with_input(
                BenchmarkId::new("xof_64B", "blake3"),
                &input,
                |b, data| {
                    b.iter(|| hash_xof(HashAlgorithm::Blake3, black_box(data), &mut xof_out).unwrap())
                },
            );
        }

        group.finish();
    }
}

criterion_group!(benches, bench_algorithms);
criterion_main!(benches);
