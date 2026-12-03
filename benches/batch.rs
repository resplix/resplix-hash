// benches/batch.rs

//! Compare sequential and parallel batch hashing.
//!
//! Run with:
//!
//! ```text
//! cargo bench --features "std parallel sha2 blake3" --bench batch
//! ```

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use resplix_hash::execution::{hash_batch, hash_batch_owned};

#[cfg(feature = "parallel")]
use resplix_hash::execution::hash_batch_parallel;

use resplix_hash::HashAlgorithm;

fn make_inputs(count: usize, size: usize) -> Vec<Vec<u8>> {
    (0u8..=255)
        .cycle()
        .take(count)
        .map(|b| vec![b; size])
        .collect()
}

#[allow(clippy::vec_init_then_push)]
fn bench_batch(c: &mut Criterion) {
    let inputs_by_size: Vec<(usize, Vec<Vec<u8>>)> = vec![
        (64, make_inputs(1_000, 64)),
        (4096, make_inputs(100, 4096)),
        (1 << 20, make_inputs(10, 1 << 20)),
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
            let slices: Vec<&[u8]> = inputs.iter().map(Vec::as_slice).collect();
            let total_bytes = (input_size * inputs.len()) as u64;

            let mut group = c.benchmark_group(format!("batch/{algorithm}/{input_size}B"));
            group.throughput(Throughput::Bytes(total_bytes));

            group.bench_with_input(
                BenchmarkId::new("sequential", inputs.len()),
                &slices,
                |b, slices| b.iter(|| hash_batch(algorithm, slices).unwrap()),
            );

            group.bench_with_input(
                BenchmarkId::new("owned", inputs.len()),
                inputs,
                |b, inputs| b.iter(|| hash_batch_owned(algorithm, inputs.clone()).unwrap()),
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
