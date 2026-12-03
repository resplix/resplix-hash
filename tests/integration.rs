// tests/integration.rs

//! End-to-end integration tests: hash a directory tree of files, build a
//! manifest, verify every entry, and detect a tampered file.

#![cfg(feature = "std")]
#![allow(dead_code, unused_imports)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use resplix_hash::{
    encode, hash_file, parse, verify, Capability, Digest, DomainTag, HashAlgorithm, HashError,
};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("resplix-hash-{prefix}-{pid}-{id}"));
        if path.exists() {
            let _ = fs::remove_dir_all(&path);
        }
        fs::create_dir_all(&path).unwrap();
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

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|res| res.unwrap().path())
        .collect();
    entries.sort();

    for path in entries {
        if path.is_dir() {
            collect_files(root, &path, out);
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
}

fn build_text_manifest(root: &Path, algo: HashAlgorithm) -> BTreeMap<String, String> {
    assert!(
        algo.capabilities().contains(Capability::Cryptographic),
        "refusing to build integrity manifest with non-cryptographic algorithm {algo}"
    );
    let mut files = Vec::new();
    collect_files(root, root, &mut files);

    let mut manifest = BTreeMap::new();
    for (rel, abs) in files {
        let digest = hash_file(algo, &abs).unwrap();
        manifest.insert(rel, encode(&digest));
    }
    manifest
}

fn verify_text_manifest(root: &Path, manifest: &BTreeMap<String, String>) -> Result<(), (String, HashError)> {
    for (rel, encoded) in manifest {
        let expected = parse(encoded).map_err(|e| (rel.clone(), e))?;
        let abs = root.join(rel);
        let bytes = fs::read(&abs).map_err(|e| (rel.clone(), HashError::from(e)))?;
        verify(&bytes, &expected).map_err(|e| (rel.clone(), e))?;
    }
    Ok(())
}

#[cfg(feature = "sha2")]
#[test]
fn directory_manifest_verify_and_detect_tamper() {
    let dir = TempDir::new("e2e-sha256");
    let root = dir.path();

    fs::create_dir_all(root.join("nested")).unwrap();
    fs::write(root.join("empty.bin"), b"").unwrap();
    fs::write(root.join("hello.txt"), b"hello resplix\n").unwrap();
    // Large enough (> 64 KiB default chunk size) to span multiple reader chunks.
    let large_payload: Vec<u8> = (0..=255u8).cycle().take(150_000).collect();
    fs::write(root.join("nested/large.bin"), &large_payload).unwrap();

    // Build manifest.
    let manifest = build_text_manifest(root, HashAlgorithm::Sha256);
    assert_eq!(manifest.len(), 3);

    // Every entry verifies cleanly.
    verify_text_manifest(root, &manifest).unwrap();

    // Tamper with a single byte in nested/large.bin.
    let mut tampered = large_payload;
    tampered[99_999] ^= 0x01;
    fs::write(root.join("nested/large.bin"), &tampered).unwrap();

    match verify_text_manifest(root, &manifest) {
        Err((path, HashError::VerificationFailed)) => {
            assert_eq!(path, "nested/large.bin");
        }
        other => panic!("expected VerificationFailed on nested/large.bin, got {other:?}"),
    }
}

#[cfg(all(feature = "serde", feature = "blake3", feature = "sha2"))]
#[test]
fn domain_tagged_json_manifest_end_to_end() {
    use resplix_hash::hash_with_domain;

    #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
    struct FileManifest {
        entries: BTreeMap<String, Digest>,
    }

    let dir = TempDir::new("e2e-json");
    let root = dir.path();
    fs::write(root.join("a.txt"), b"alpha").unwrap();
    fs::write(root.join("b.txt"), b"beta").unwrap();

    let file_tag = DomainTag::new("resplix.file.v1");
    let mut entries = BTreeMap::new();
    for (name, algo) in [
        ("a.txt", HashAlgorithm::Sha256),
        ("b.txt", HashAlgorithm::Blake3),
    ] {
        let bytes = fs::read(root.join(name)).unwrap();
        let digest = hash_with_domain(algo, &file_tag, &bytes).unwrap();
        entries.insert(name.to_string(), digest);
    }

    let manifest = FileManifest { entries };
    let json = serde_json::to_string_pretty(&manifest).unwrap();
    assert!(json.contains("sha256:resplix.file.v1:"));
    assert!(json.contains("blake3:resplix.file.v1:"));

    let loaded: FileManifest = serde_json::from_str(&json).unwrap();
    for (name, expected) in &loaded.entries {
        let bytes = fs::read(root.join(name)).unwrap();
        verify(&bytes, expected).unwrap();
    }

    // Tamper with a.txt.
    fs::write(root.join("a.txt"), b"ALPHA").unwrap();
    let tampered_bytes = fs::read(root.join("a.txt")).unwrap();
    assert_eq!(
        verify(&tampered_bytes, &loaded.entries["a.txt"]),
        Err(HashError::VerificationFailed)
    );
}
