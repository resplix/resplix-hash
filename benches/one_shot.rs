// benches/one_shot.rs

//! Benchmark one-shot hashing (`resplix_hash::hash`) across algorithms and sizes.
//!
//! Run with:
//!     cargo bench --all-features --bench one_shot

use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use resplix_hash::{hash, HashAlgorithm};

fn active_algorithms() -> Vec<HashAlgorithm> {
    HashAlgorithm::ALL
        .iter()
        .copied()
        .filter(|algo| algo.is_enabled())
        .collect()
}

fn bench_one_shot(c: &mut Criterion) {
    let sizes = [64usize, 4096, 64 * 1024, 1 << 20];
    let algorithms = active_algorithms();

    for algorithm in algorithms {
        let mut group = c.benchmark_group(format!("one_shot/{algorithm}"));
        for size in sizes {
            let input = vec![0x5au8; size];
            group.throughput(Throughput::Bytes(size as u64));
            group.bench_with_input(BenchmarkId::from_parameter(size), &input, |b, data| {
                b.iter(|| hash(algorithm, black_box(data)).unwrap());
            });
        }
        group.finish();
    }
}

criterion_group!(benches, bench_one_shot);
criterion_main!(benches);
