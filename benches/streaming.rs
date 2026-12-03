// benches/streaming.rs

//! Benchmark incremental `Hasher` and `hash_reader_with_chunk_size`.
//!
//! Run with:
//!     cargo bench --all-features --bench streaming

use std::io::Cursor;

use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use resplix_hash::{hash_reader_with_chunk_size, HashAlgorithm, Hasher};

fn active_algorithms() -> Vec<HashAlgorithm> {
    HashAlgorithm::ALL
        .iter()
        .copied()
        .filter(|algo| algo.is_enabled())
        .collect()
}

fn bench_streaming(c: &mut Criterion) {
    const TOTAL_SIZE: usize = 1 << 20; // 1 MiB
    let chunk_sizes = [4 * 1024, 16 * 1024, 64 * 1024, 256 * 1024];
    let payload = vec![0xa5u8; TOTAL_SIZE];

    for algorithm in active_algorithms() {
        let mut group = c.benchmark_group(format!("streaming/{algorithm}/1MiB"));
        group.throughput(Throughput::Bytes(TOTAL_SIZE as u64));

        for chunk_size in chunk_sizes {
            group.bench_with_input(
                BenchmarkId::new("hasher_chunks", chunk_size),
                &chunk_size,
                |b, &cs| {
                    b.iter(|| {
                        let mut hasher = Hasher::new(algorithm).unwrap();
                        for chunk in black_box(&payload).chunks(cs) {
                            hasher.update(chunk);
                        }
                        hasher.finalize().unwrap()
                    });
                },
            );

            group.bench_with_input(
                BenchmarkId::new("hash_reader", chunk_size),
                &chunk_size,
                |b, &cs| {
                    b.iter(|| {
                        let mut cursor = Cursor::new(black_box(&payload));
                        hash_reader_with_chunk_size(algorithm, &mut cursor, cs).unwrap()
                    });
                },
            );
        }

        group.finish();
    }
}

criterion_group!(benches, bench_streaming);
criterion_main!(benches);
