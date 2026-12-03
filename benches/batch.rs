// benches/batch.rs

//! Compare sequential and parallel batch hashing.
//!
//! Run with:
//!     cargo bench --features "std parallel sha2 blake3" --bench batch
//!
//! The interesting comparison is:
//!   - sha256 over N inputs, sequential vs parallel
//!   - blake3 over N inputs, sequential vs parallel
//! for N in {1, 10, 100, 1000} and input_size in {64B, 4KiB, 1MiB}.
//!
//! The crossover (where parallel wins) is what informs `hash_batch_auto`
//! heuristics, if we ever add one.

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use resplix_hash::execution::{hash_batch, hash_batch_owned};

#[cfg(feature = "parallel")]
use resplix_hash::execution::hash_batch_parallel;

use resplix_hash::HashAlgorithm;

fn bench_batch(c: &mut Criterion) {
    let inputs_by_size: Vec<(usize, Vec<Vec<u8>>)> = vec![
        (64, (0..1_000).map(|i| vec![i as u8; 64]).collect()),
        (4096, (0..100).map(|i| vec![i as u8; 4096]).collect()),
        (1 << 20, (0..10).map(|i| vec![i as u8; 1 << 20]).collect()),
    ];

    let algorithms: Vec<HashAlgorithm> = {
        #[allow(unused_mut)]
        let mut v = Vec::new();
        #[cfg(feature = "sha2")]
        v.push(HashAlgorithm::Sha256);
        #[cfg(feature = "blake3")]
        v.push(HashAlgorithm::Blake3);
        v
    };

    for algorithm in algorithms {
        for (input_size, inputs) in &inputs_by_size {
            let slices: Vec<&[u8]> = inputs.iter().map(|v| v.as_slice()).collect();
            let total_bytes = (input_size * inputs.len()) as u64;

            let mut group = c.benchmark_group(format!("batch/{}/{}B", algorithm, input_size));
            group.throughput(Throughput::Bytes(total_bytes));

            group.bench_with_input(
                BenchmarkId::new("sequential", inputs.len()),
                &slices,
                |b, slices| b.iter(|| hash_batch(algorithm, slices).unwrap()),
            );

            group.bench_with_input(
                BenchmarkId::new("owned", inputs.len()),
                inputs,
                |b, inputs| {
                    b.iter(|| hash_batch_owned(algorithm, inputs.clone()).unwrap())
                },
            );

            #[cfg(feature = "parallel")]
            group.bench_with_input(
                BenchmarkId::new("parallel", inputs.len()),
                &slices,
                |b, slices| b.iter(|| hash_batch_parallel(algorithm, slices).unwrap()),
            );

            group.finish();
        }
    }
}

criterion_group!(benches, bench_batch);
criterion_main!(benches);