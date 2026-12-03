// benches/streaming.rs

//! Streaming `Hasher` and `hash_reader` chunk-size sensitivity benchmarks.
//!
//! Run with:
//!     cargo bench --features full --bench streaming

use std::hint::black_box;
use std::io::Cursor;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use resplix_hash::{hash_reader_with_chunk_size, HashAlgorithm, Hasher};

#[allow(clippy::vec_init_then_push)]
fn enabled_algorithms() -> Vec<HashAlgorithm> {
    #[allow(unused_mut)]
    let mut algos = Vec::new();
    #[cfg(feature = "sha2")]
    algos.push(HashAlgorithm::Sha256);
    #[cfg(feature = "blake3")]
    algos.push(HashAlgorithm::Blake3);
    algos
}

fn bench_streaming(c: &mut Criterion) {
    const TOTAL_BYTES: usize = 1024 * 1024;
    let data = vec![0x5a_u8; TOTAL_BYTES];
    let chunk_sizes: &[usize] = &[64, 4096, 64 * 1024];

    for algo in enabled_algorithms() {
        let mut group = c.benchmark_group(format!("streaming/{algo}"));
        group.throughput(Throughput::Bytes(TOTAL_BYTES as u64));

        for &chunk_size in chunk_sizes {
            group.bench_with_input(
                BenchmarkId::new("hasher_chunks", chunk_size),
                &chunk_size,
                |b, &cs| {
                    b.iter(|| {
                        let mut hasher = Hasher::new(algo).unwrap();
                        for chunk in black_box(&data).chunks(cs) {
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
                        let mut cursor = Cursor::new(black_box(&data));
                        hash_reader_with_chunk_size(algo, &mut cursor, cs).unwrap()
                    });
                },
            );
        }

        group.finish();
    }
}

criterion_group!(benches, bench_streaming);
criterion_main!(benches);
