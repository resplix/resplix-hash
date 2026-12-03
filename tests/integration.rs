// tests/integration.rs

//! End-to-end integration tests: hash a directory of files, build a manifest,
//! verify every entry, detect tampered or missing files, and compare batch modes.

#![cfg(feature = "std")]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use resplix_hash::{encode, hash_file, parse, verify, Digest, HashAlgorithm, HashError};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("resplix_hash_{prefix}_{pid}_{id}"));
        fs::create_dir_all(&path).expect("failed to create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn collect_files_sorted(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|res| res.unwrap().path())
        .collect();
    entries.sort();

    for entry in entries {
        if entry.is_dir() {
            collect_files_sorted(root, &entry, out);
        } else if entry.is_file() {
            let rel = entry.strip_prefix(root).unwrap().to_path_buf();
            out.push(rel);
        }
    }
}

fn build_manifest(root: &Path, algo: HashAlgorithm) -> BTreeMap<String, String> {
    let mut files = Vec::new();
    collect_files_sorted(root, root, &mut files);

    let mut manifest = BTreeMap::new();
    for rel in files {
        let digest = hash_file(algo, root.join(&rel)).unwrap();
        let key = rel.to_string_lossy().replace('\\', "/");
        manifest.insert(key, encode(&digest));
    }
    manifest
}

fn verify_manifest(root: &Path, manifest: &BTreeMap<String, String>) -> Result<(), String> {
    for (rel, encoded_digest) in manifest {
        let expected: Digest = parse(encoded_digest)
            .map_err(|e| format!("invalid manifest digest for {rel}: {e}"))?;
        let full_path = root.join(rel);
        let bytes = fs::read(&full_path).map_err(|e| format!("failed to read {rel}: {e}"))?;
        verify(&bytes, &expected).map_err(|e| format!("verification failed for {rel}: {e}"))?;
    }
    Ok(())
}

#[cfg(feature = "sha2")]
#[test]
fn directory_manifest_build_verify_and_tamper_detection() {
    let tmp = TempDir::new("e2e_manifest");
    let root = tmp.path();

    fs::write(root.join("alpha.txt"), b"alpha contents").unwrap();
    fs::create_dir_all(root.join("nested/sub")).unwrap();
    fs::write(root.join("nested/beta.bin"), vec![0x42u8; 150_000]).unwrap();
    fs::write(root.join("nested/sub/empty.dat"), b"").unwrap();

    // 1. Build manifest from directory tree.
    let manifest = build_manifest(root, HashAlgorithm::Sha256);
    assert_eq!(manifest.len(), 3);
    assert!(manifest.contains_key("alpha.txt"));
    assert!(manifest.contains_key("nested/beta.bin"));
    assert!(manifest.contains_key("nested/sub/empty.dat"));

    // 2. Verify all entries succeed untouched.
    verify_manifest(root, &manifest).unwrap();

    // 3. Tamper with a single byte in nested/beta.bin and confirm detection.
    let target = root.join("nested/beta.bin");
    let mut tampered = fs::read(&target).unwrap();
    tampered[75_000] ^= 0x01;
    fs::write(&target, tampered).unwrap();

    let err = verify_manifest(root, &manifest).unwrap_err();
    assert!(
        err.contains("nested/beta.bin") && err.contains("verification failed"),
        "unexpected error: {err}"
    );

    // 4. Remove a file and confirm missing-file detection.
    fs::remove_file(root.join("alpha.txt")).unwrap();
    let err = verify_manifest(root, &manifest).unwrap_err();
    assert!(err.contains("alpha.txt"), "unexpected error: {err}");
}

#[cfg(all(feature = "sha2", feature = "blake3"))]
#[test]
fn multi_algorithm_file_hashing_and_cross_verification() {
    let tmp = TempDir::new("multi_algo");
    let file_path = tmp.path().join("payload.bin");
    let payload: Vec<u8> = (0..=255u8).cycle().take(128 * 1024).collect();
    fs::write(&file_path, &payload).unwrap();

    let sha_digest = hash_file(HashAlgorithm::Sha256, &file_path).unwrap();
    let blake_digest = hash_file(HashAlgorithm::Blake3, &file_path).unwrap();

    assert_ne!(sha_digest, blake_digest);
    verify(&payload, &sha_digest).unwrap();
    verify(&payload, &blake_digest).unwrap();

    // Missing file returns HashError::Io.
    match hash_file(HashAlgorithm::Sha256, tmp.path().join("does_not_exist.bin")) {
        Err(HashError::Io(_)) => {}
        other => panic!("expected HashError::Io, got {other:?}"),
    }
}

#[cfg(all(feature = "sha2", feature = "parallel"))]
#[test]
#[allow(clippy::cast_possible_truncation)]
fn sequential_and_parallel_batch_agree_end_to_end() {
    use resplix_hash::execution::{hash_batch, hash_batch_owned, hash_batch_parallel};

    let payloads: Vec<Vec<u8>> = (0..64).map(|i| vec![i as u8; 1024 + (i * 37)]).collect();
    let slices: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();

    let seq = hash_batch(HashAlgorithm::Sha256, &slices).unwrap();
    let par = hash_batch_parallel(HashAlgorithm::Sha256, &slices).unwrap();
    let owned = hash_batch_owned(HashAlgorithm::Sha256, payloads.clone()).unwrap();

    assert_eq!(seq, par);
    assert_eq!(seq, owned);
    for (payload, digest) in payloads.iter().zip(par.iter()) {
        verify(payload, digest).unwrap();
    }
}

#[cfg(all(feature = "serde", feature = "sha2"))]
#[test]
fn domain_separated_manifest_root_end_to_end() {
    use resplix_hash::{hash_fields, DomainTag};

    let tmp = TempDir::new("domain_manifest");
    fs::write(tmp.path().join("a.txt"), b"hello").unwrap();
    fs::write(tmp.path().join("b.txt"), b"world").unwrap();

    let manifest = build_manifest(tmp.path(), HashAlgorithm::Sha256);
    let json = serde_json::to_string(&manifest).unwrap();

    let manifest_tag = DomainTag::new("resplix.manifest.v1");
    let root_digest = hash_fields(
        HashAlgorithm::Sha256,
        &manifest_tag,
        &[b"manifest-v1", json.as_bytes()],
    )
    .unwrap();

    let encoded_root = encode(&root_digest);
    assert!(encoded_root.starts_with("sha256:resplix.manifest.v1:"));
    let decoded_root = parse(&encoded_root).unwrap();
    assert_eq!(decoded_root, root_digest);
}
