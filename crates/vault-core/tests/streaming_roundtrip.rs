use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};
use tempfile::TempDir;
use vault_core::{
    inspect_backup, restore_backup, run_backup, verify_backup, BackupConfig, CompressionMode,
    LocalDirSink, VaultError, MANIFEST_FILENAME,
};

/// Fast Argon2id parameters strictly for unit tests (production defaults are 64 MiB / t=3 / p=4).
const TEST_KDF: (u32, u32, u32) = (8 * 1024, 1, 1);

fn populate_sample_tree(root: &Path) {
    fs::create_dir_all(root.join("docs/nested")).unwrap();
    fs::create_dir_all(root.join("empty_dir")).unwrap();
    fs::create_dir_all(root.join("media")).unwrap();

    fs::write(
        root.join("docs/readme.txt"),
        b"VaultDrive end-to-end streaming encryption test payload.\n",
    )
    .unwrap();
    fs::write(
        root.join("docs/nested/notes.json"),
        br#"{"secret": true, "items": [1, 2, 3, 4, 5]}"#,
    )
    .unwrap();

    // 5.5 MiB of incompressible random bytes so even with Zstd enabled we force multiple 2 MiB chunks.
    let mut rng = StdRng::seed_from_u64(0x5EED_CAFE_1234_5678);
    let mut blob_a = vec![0u8; 3 * 1024 * 1024 + 123_457];
    rng.fill_bytes(&mut blob_a);
    fs::write(root.join("media/random_a.bin"), &blob_a).unwrap();

    let mut blob_b = vec![0u8; 2 * 1024 * 1024 + 409_613];
    rng.fill_bytes(&mut blob_b);
    fs::write(root.join("media/random_b.bin"), &blob_b).unwrap();

    // Zero-byte file edge case.
    fs::write(root.join("docs/empty.txt"), b"").unwrap();
}

fn assert_trees_equal(orig: &Path, restored: &Path) {
    for rel in [
        "docs/readme.txt",
        "docs/nested/notes.json",
        "docs/empty.txt",
        "media/random_a.bin",
        "media/random_b.bin",
    ] {
        let a = fs::read(orig.join(rel)).expect("read original");
        let b = fs::read(restored.join(rel)).expect("read restored");
        assert_eq!(a, b, "file mismatch for {rel}");
    }
    assert!(restored.join("empty_dir").is_dir(), "empty_dir missing");
}

#[test]
fn multi_chunk_roundtrip_zstd_and_uncompressed() {
    for compression in [CompressionMode::Zstd, CompressionMode::None] {
        let src_dir = TempDir::new().unwrap();
        let vault_dir = TempDir::new().unwrap();
        let restore_dir = TempDir::new().unwrap();

        populate_sample_tree(src_dir.path());

        let chunk_limit = 2 * 1024 * 1024; // 2 MiB chunks to exercise multi-chunk splits
        let mut cfg = BackupConfig::new(src_dir.path().to_path_buf(), "CorrectHorseBatteryStaple!".into());
        cfg.chunk_size_limit = chunk_limit;
        cfg.compression = compression;
        cfg.kdf_override = Some(TEST_KDF);

        let sink = LocalDirSink::new(vault_dir.path().to_path_buf()).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let res = run_backup(&cfg, sink, cancel, |_| {}).expect("backup should succeed");

        assert!(
            res.metadata.chunks.len() >= 3,
            "expected >= 3 chunks for {:?}, got {}",
            compression,
            res.metadata.chunks.len()
        );

        // Verify every single chunk strictly obeys the configured chunk size ceiling.
        for rec in &res.metadata.chunks {
            let chunk_path = vault_dir.path().join(&rec.filename);
            let actual_len = fs::metadata(&chunk_path).unwrap().len();
            assert_eq!(actual_len, rec.encrypted_bytes);
            assert!(
                actual_len <= chunk_limit,
                "chunk {} exceeded limit: {} > {}",
                rec.filename,
                actual_len,
                chunk_limit
            );
        }

        // Verify manifest inspection & full cryptographic verification.
        let (_, inspected) = inspect_backup(vault_dir.path(), "CorrectHorseBatteryStaple!").unwrap();
        assert_eq!(inspected.total_source_files, 5);

        let (_, _, verified_files) =
            verify_backup(vault_dir.path(), "CorrectHorseBatteryStaple!", |_| {}).unwrap();
        assert_eq!(verified_files, 5);

        // Full restore and byte-for-byte comparison.
        let (_, _, restored_files) = restore_backup(
            vault_dir.path(),
            restore_dir.path(),
            "CorrectHorseBatteryStaple!",
            |_| {},
        )
        .unwrap();
        assert_eq!(restored_files, 5);
        assert_trees_equal(src_dir.path(), restore_dir.path());
    }
}

#[test]
fn tamper_and_wrong_passphrase_are_rejected() {
    let src_dir = TempDir::new().unwrap();
    let vault_dir = TempDir::new().unwrap();
    populate_sample_tree(src_dir.path());

    let mut cfg = BackupConfig::new(src_dir.path().to_path_buf(), "SuperSecretPass#42".into());
    cfg.chunk_size_limit = 2 * 1024 * 1024;
    cfg.compression = CompressionMode::Zstd;
    cfg.kdf_override = Some(TEST_KDF);

    let sink = LocalDirSink::new(vault_dir.path().to_path_buf()).unwrap();
    let res = run_backup(&cfg, sink, Arc::new(AtomicBool::new(false)), |_| {}).unwrap();
    assert!(res.metadata.chunks.len() >= 3);

    // 1. Wrong passphrase must fail authentication.
    let err = verify_backup(vault_dir.path(), "WrongPassphrase", |_| {}).unwrap_err();
    assert!(matches!(err, VaultError::AuthenticationFailed));

    // 2. Flipping a single bit in chunk 2 must fail authentication/integrity.
    let chunk2_path = vault_dir.path().join(&res.metadata.chunks[1].filename);
    let orig_chunk2 = fs::read(&chunk2_path).unwrap();
    let mut corrupted = orig_chunk2.clone();
    corrupted[100] ^= 0x01;
    fs::write(&chunk2_path, &corrupted).unwrap();
    assert!(verify_backup(vault_dir.path(), "SuperSecretPass#42", |_| {}).is_err());
    fs::write(&chunk2_path, &orig_chunk2).unwrap();

    // 3. Appending 1 trailing byte after chunk 1's closing frame must fail.
    let chunk1_path = vault_dir.path().join(&res.metadata.chunks[0].filename);
    let orig_chunk1 = fs::read(&chunk1_path).unwrap();
    let mut appended = orig_chunk1.clone();
    appended.push(0xAA);
    fs::write(&chunk1_path, &appended).unwrap();
    assert!(verify_backup(vault_dir.path(), "SuperSecretPass#42", |_| {}).is_err());
    fs::write(&chunk1_path, &orig_chunk1).unwrap();

    // 4. Swapping chunk 1 and chunk 2 must fail (HKDF chunk_index + AAD protection).
    fs::write(&chunk1_path, &orig_chunk2).unwrap();
    fs::write(&chunk2_path, &orig_chunk1).unwrap();
    assert!(verify_backup(vault_dir.path(), "SuperSecretPass#42", |_| {}).is_err());
    fs::write(&chunk1_path, &orig_chunk1).unwrap();
    fs::write(&chunk2_path, &orig_chunk2).unwrap();

    // 5. Tampering with outer manifest chunk_count must fail manifest AAD verification.
    let manifest_path = vault_dir.path().join(MANIFEST_FILENAME);
    let orig_manifest = fs::read_to_string(&manifest_path).unwrap();
    let mut val: serde_json::Value = serde_json::from_str(&orig_manifest).unwrap();
    val["chunk_count"] = serde_json::json!(1);
    fs::write(&manifest_path, serde_json::to_vec_pretty(&val).unwrap()).unwrap();
    let err = inspect_backup(vault_dir.path(), "SuperSecretPass#42").unwrap_err();
    assert!(matches!(err, VaultError::AuthenticationFailed));
    fs::write(&manifest_path, orig_manifest).unwrap();

    // Confirm unmodified backup still verifies cleanly.
    verify_backup(vault_dir.path(), "SuperSecretPass#42", |_| {}).unwrap();
}

#[test]
fn empty_folder_roundtrip_and_cancellation() {
    // Empty folder edge case
    let empty_src = TempDir::new().unwrap();
    let vault_dir = TempDir::new().unwrap();
    let restore_dir = TempDir::new().unwrap();

    let mut cfg = BackupConfig::new(empty_src.path().to_path_buf(), "EmptyFolderPass!".into());
    cfg.kdf_override = Some(TEST_KDF);
    let sink = LocalDirSink::new(vault_dir.path().to_path_buf()).unwrap();
    let res = run_backup(&cfg, sink, Arc::new(AtomicBool::new(false)), |_| {}).unwrap();
    assert_eq!(res.metadata.chunks.len(), 1);
    assert_eq!(res.metadata.total_source_files, 0);

    let (_, _, count) =
        restore_backup(vault_dir.path(), restore_dir.path(), "EmptyFolderPass!", |_| {}).unwrap();
    assert_eq!(count, 0);

    // Pre-cancelled backup must return VaultError::Cancelled cleanly.
    let cancel = Arc::new(AtomicBool::new(true));
    cancel.store(true, Ordering::Relaxed);
    let vault_dir2 = TempDir::new().unwrap();
    let sink2 = LocalDirSink::new(vault_dir2.path().to_path_buf()).unwrap();
    let err = run_backup(&cfg, sink2, cancel, |_| {}).err().unwrap();
    assert!(matches!(err, VaultError::Cancelled));
}

#[test]
fn local_only_manifest_never_writes_to_sink_and_restores_separately() {
    let src_dir = TempDir::new().unwrap();
    let remote_chunks_dir = TempDir::new().unwrap();
    let local_manifest_dir = TempDir::new().unwrap();
    let restore_dir = TempDir::new().unwrap();

    populate_sample_tree(src_dir.path());

    let local_manifest_path = local_manifest_dir.path().join("my_secret_backup.vdrv.json");
    let mut cfg = BackupConfig::new(src_dir.path().to_path_buf(), "SplitKnowledgePass!77".into());
    cfg.chunk_size_limit = 2 * 1024 * 1024;
    cfg.compression = CompressionMode::Zstd;
    cfg.manifest_delivery = vault_core::ManifestDelivery::LocalOnly(local_manifest_path.clone());
    cfg.kdf_override = Some(TEST_KDF);

    let sink = LocalDirSink::new(remote_chunks_dir.path().to_path_buf()).unwrap();
    let res = run_backup(&cfg, sink, Arc::new(AtomicBool::new(false)), |_| {}).unwrap();

    // Remote sink must NOT contain manifest.vdrv.json at all!
    assert!(
        !remote_chunks_dir.path().join(MANIFEST_FILENAME).exists(),
        "LocalOnly mode must never write manifest to remote sink"
    );
    assert!(local_manifest_path.is_file());
    assert_eq!(res.local_manifest_path.as_deref(), Some(local_manifest_path.as_path()));

    // Verify & restore using the separate local manifest file + chunks-only directory.
    let (_, _, verified) = vault_core::verify_backup_with_manifest(
        remote_chunks_dir.path(),
        &local_manifest_path,
        "SplitKnowledgePass!77",
        |_| {},
    )
    .unwrap();
    assert_eq!(verified, 5);

    let (_, _, restored) = vault_core::restore_backup_with_manifest(
        remote_chunks_dir.path(),
        &local_manifest_path,
        restore_dir.path(),
        "SplitKnowledgePass!77",
        |_| {},
    )
    .unwrap();
    assert_eq!(restored, 5);
    assert_trees_equal(src_dir.path(), restore_dir.path());
}
