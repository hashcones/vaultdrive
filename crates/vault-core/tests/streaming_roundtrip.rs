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

#[test]
fn v2_single_chunk_and_cross_chunk_random_access_restore() {
    let src_dir = TempDir::new().unwrap();
    let all_chunks_dir = TempDir::new().unwrap();
    let manifest_dir = TempDir::new().unwrap();

    fs::create_dir_all(src_dir.path().join("alpha")).unwrap();
    fs::create_dir_all(src_dir.path().join("middle")).unwrap();
    fs::create_dir_all(src_dir.path().join("zeta")).unwrap();

    // Deterministic incompressible payloads forcing a 5+ chunk layout at 1 MiB chunk limit.
    let mut rng = StdRng::seed_from_u64(0x1234_ABCD_9876_5432);
    let mut pad1 = vec![0u8; 1_400_000];
    rng.fill_bytes(&mut pad1);
    fs::write(src_dir.path().join("alpha/01_pad.bin"), &pad1).unwrap();

    let mut span_file = vec![0u8; 1_500_000];
    rng.fill_bytes(&mut span_file);
    fs::write(src_dir.path().join("middle/02_spanning.bin"), &span_file).unwrap();

    let mut pad2 = vec![0u8; 1_200_000];
    rng.fill_bytes(&mut pad2);
    fs::write(src_dir.path().join("middle/03_pad2.bin"), &pad2).unwrap();

    // Small file sitting late in the backup (in a later chunk by itself or with neighbors).
    let target_bytes = b"Exact single-chunk random-access target file content!\n".repeat(400);
    fs::write(src_dir.path().join("zeta/needle.txt"), &target_bytes).unwrap();

    let manifest_path = manifest_dir.path().join("v2_random.vdrv.json");
    let pass = "RandomAccessV2Pass!99";
    let mut cfg = BackupConfig::new(src_dir.path().to_path_buf(), pass.into());
    cfg.chunk_size_limit = 1024 * 1024; // 1 MiB chunks
    cfg.compression = CompressionMode::Zstd;
    cfg.format = vault_core::BackupFormat::V2RandomAccess;
    cfg.manifest_delivery = vault_core::ManifestDelivery::LocalOnly(manifest_path.clone());
    cfg.kdf_override = Some(TEST_KDF);

    let sink = LocalDirSink::new(all_chunks_dir.path().to_path_buf()).unwrap();
    let res = run_backup(&cfg, sink, Arc::new(AtomicBool::new(false)), |_| {}).unwrap();
    assert!(
        res.metadata.chunks.len() >= 4,
        "expected >= 4 chunks, got {}",
        res.metadata.chunks.len()
    );

    // 1. List files using ONLY the manifest (NO chunks directory passed!).
    let (_, _, listed) = vault_core::list_backup_files(
        None,
        &manifest_path,
        pass,
        &["zeta/needle.txt".to_string()],
    )
    .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].relative_path, "zeta/needle.txt");
    assert!(
        listed[0].chunks.len() < res.metadata.chunks.len(),
        "needle.txt should require strictly fewer chunks than the entire backup"
    );

    // 2. Copy ONLY the required chunk(s) for `zeta/needle.txt` into an isolated directory.
    let single_chunk_dir = TempDir::new().unwrap();
    for cname in &listed[0].chunks {
        fs::copy(all_chunks_dir.path().join(cname), single_chunk_dir.path().join(cname)).unwrap();
    }

    // Restore ONLY `zeta/needle.txt` without any of the earlier chunks present!
    let out_single = TempDir::new().unwrap();
    let (_, _, count) = vault_core::restore_backup_filtered(
        single_chunk_dir.path(),
        &manifest_path,
        out_single.path(),
        pass,
        &["*needle.txt".to_string()],
        |_| {},
    )
    .unwrap();
    assert_eq!(count, 1);
    assert_eq!(
        fs::read(out_single.path().join("zeta/needle.txt")).unwrap(),
        target_bytes
    );

    // 3. Test cross-chunk-boundary file (`middle/02_spanning.bin`) with ONLY its chunks present!
    let (_, _, span_list) = vault_core::list_backup_files(
        None,
        &manifest_path,
        pass,
        &["middle/02_spanning.bin".to_string()],
    )
    .unwrap();
    assert!(span_list[0].chunks.len() >= 2, "02_spanning.bin should span >= 2 chunks");
    let span_chunk_dir = TempDir::new().unwrap();
    for cname in &span_list[0].chunks {
        fs::copy(all_chunks_dir.path().join(cname), span_chunk_dir.path().join(cname)).unwrap();
    }
    let out_span = TempDir::new().unwrap();
    let (_, _, span_count) = vault_core::restore_backup_filtered(
        span_chunk_dir.path(),
        &manifest_path,
        out_span.path(),
        pass,
        &["middle/02_spanning.bin".to_string()],
        |_| {},
    )
    .unwrap();
    assert_eq!(span_count, 1);
    assert_eq!(
        fs::read(out_span.path().join("middle/02_spanning.bin")).unwrap(),
        span_file
    );

    // 4. Attempting to restore a file whose chunk is NOT present must fail cleanly naming the chunk.
    let out_missing = TempDir::new().unwrap();
    let err = vault_core::restore_backup_filtered(
        single_chunk_dir.path(),
        &manifest_path,
        out_missing.path(),
        pass,
        &["alpha/01_pad.bin".to_string()],
        |_| {},
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("chunk_000001.vdrv"),
        "expected missing chunk name in error, got: {err}"
    );

    // 5. Tampering with a byte inside the target chunk must fail AEAD auth and leave no partial output file!
    let target_chunk_path = single_chunk_dir.path().join(&listed[0].chunks[0]);
    let mut bytes = fs::read(&target_chunk_path).unwrap();
    let last_idx = bytes.len() - 10;
    bytes[last_idx] ^= 0xFF;
    fs::write(&target_chunk_path, &bytes).unwrap();
    let out_tamper = TempDir::new().unwrap();
    assert!(vault_core::restore_backup_filtered(
        single_chunk_dir.path(),
        &manifest_path,
        out_tamper.path(),
        pass,
        &["zeta/needle.txt".to_string()],
        |_| {},
    )
    .is_err());
    assert!(!out_tamper.path().join("zeta/needle.txt").exists());
}

#[test]
fn v1_legacy_backup_remains_fully_compatible_including_filtered_restore() {
    let src_dir = TempDir::new().unwrap();
    let vault_dir = TempDir::new().unwrap();
    let full_restore_dir = TempDir::new().unwrap();
    let filtered_restore_dir = TempDir::new().unwrap();

    populate_sample_tree(src_dir.path());

    let pass = "LegacyV1BackupPass!2026";
    let mut cfg = BackupConfig::new(src_dir.path().to_path_buf(), pass.into());
    cfg.format = vault_core::BackupFormat::V1TarStream;
    cfg.chunk_size_limit = 2 * 1024 * 1024;
    cfg.compression = CompressionMode::Zstd;
    cfg.kdf_override = Some(TEST_KDF);

    let sink = LocalDirSink::new(vault_dir.path().to_path_buf()).unwrap();
    let res = run_backup(&cfg, sink, Arc::new(AtomicBool::new(false)), |_| {}).unwrap();
    assert_eq!(res.manifest.format, vault_core::MANIFEST_FORMAT_ID);

    // Full verify + full restore on v1
    let (_, _, verified) = verify_backup(vault_dir.path(), pass, |_| {}).unwrap();
    assert_eq!(verified, 5);
    let (_, _, restored) = restore_backup(vault_dir.path(), full_restore_dir.path(), pass, |_| {}).unwrap();
    assert_eq!(restored, 5);
    assert_trees_equal(src_dir.path(), full_restore_dir.path());

    // Filtered restore on v1 (extracts only matching file)
    let manifest_path = vault_dir.path().join(MANIFEST_FILENAME);
    let (_, _, filtered_count) = vault_core::restore_backup_filtered(
        vault_dir.path(),
        &manifest_path,
        filtered_restore_dir.path(),
        pass,
        &["docs/*.json".to_string()],
        |_| {},
    )
    .unwrap();
    assert_eq!(filtered_count, 1);
    assert!(filtered_restore_dir.path().join("docs/nested/notes.json").is_file());
    assert!(!filtered_restore_dir.path().join("media/random_a.bin").exists());
}

#[test]
fn v2_reusable_zstd_and_smart_skip_mixed_files() {
    let src_dir = TempDir::new().unwrap();
    let vault_dir = TempDir::new().unwrap();
    let restore_dir = TempDir::new().unwrap();
    let selective_dir = TempDir::new().unwrap();

    fs::create_dir_all(src_dir.path().join("many")).unwrap();
    fs::create_dir_all(src_dir.path().join("media")).unwrap();

    // 1. Compressible text file (>= 256 bytes) -> MUST be Zstd-compressed.
    let big_log = "2026-12-29 INFO VaultDrive streaming encryption log line\n".repeat(200);
    fs::write(src_dir.path().join("app.log"), &big_log).unwrap();

    // 2. Tiny file (< 256 bytes) -> auto-skipped to CompressionMode::None.
    fs::write(src_dir.path().join("tiny.txt"), b"short note").unwrap();

    // 3. Recognized already-compressed extensions (case-insensitive) -> auto-skipped to None.
    let fake_mp4 = vec![0xABu8; 4096];
    fs::write(src_dir.path().join("media/clip.MP4"), &fake_mp4).unwrap();
    let fake_zip = vec![0xCDu8; 4096];
    fs::write(src_dir.path().join("media/archive.zip"), &fake_zip).unwrap();

    // 4. 250 distinct small compressible files exercising reusable ZSTD_CCtx reinit().
    for i in 0..250u32 {
        let body = format!("File #{i:03} repeatable payload ").repeat(40);
        fs::write(src_dir.path().join(format!("many/f_{i:03}.txt")), body).unwrap();
    }

    let pass = "ReusableZstdSmartSkip!21";
    let mut cfg = BackupConfig::new(src_dir.path().to_path_buf(), pass.into());
    cfg.compression = CompressionMode::Zstd;
    cfg.zstd_level = 6;
    cfg.kdf_override = Some(TEST_KDF);

    let sink = LocalDirSink::new(vault_dir.path().to_path_buf()).unwrap();
    let res = run_backup(&cfg, sink, Arc::new(AtomicBool::new(false)), |_| {}).unwrap();

    let find = |p: &str| {
        res.metadata
            .files
            .iter()
            .find(|f| f.relative_path == p)
            .expect(p)
    };

    let log_entry = find("app.log");
    assert_eq!(log_entry.compression, CompressionMode::Zstd);
    assert!(log_entry.stored_size < log_entry.original_size);

    let tiny_entry = find("tiny.txt");
    assert_eq!(tiny_entry.compression, CompressionMode::None);
    assert_eq!(tiny_entry.stored_size, tiny_entry.original_size);

    let mp4_entry = find("media/clip.MP4");
    assert_eq!(mp4_entry.compression, CompressionMode::None);
    assert_eq!(mp4_entry.stored_size, mp4_entry.original_size);

    let zip_entry = find("media/archive.zip");
    assert_eq!(zip_entry.compression, CompressionMode::None);

    let small_entry = find("many/f_123.txt");
    assert_eq!(small_entry.compression, CompressionMode::Zstd);
    assert!(small_entry.stored_size < small_entry.original_size);

    // Full verify & full restore
    let (_, _, verified) = verify_backup(vault_dir.path(), pass, |_| {}).unwrap();
    assert_eq!(verified, 254);
    let (_, _, restored) = restore_backup(vault_dir.path(), restore_dir.path(), pass, |_| {}).unwrap();
    assert_eq!(restored, 254);

    assert_eq!(fs::read_to_string(restore_dir.path().join("app.log")).unwrap(), big_log);
    assert_eq!(fs::read(restore_dir.path().join("tiny.txt")).unwrap(), b"short note");
    assert_eq!(fs::read(restore_dir.path().join("media/clip.MP4")).unwrap(), fake_mp4);
    assert_eq!(
        fs::read_to_string(restore_dir.path().join("many/f_249.txt")).unwrap(),
        format!("File #{:03} repeatable payload ", 249).repeat(40)
    );

    // Selective random-access restore of BOTH a Zstd file and an auto-skipped MP4 file
    let manifest_path = vault_dir.path().join(MANIFEST_FILENAME);
    let (_, _, sel_count) = vault_core::restore_backup_filtered(
        vault_dir.path(),
        &manifest_path,
        selective_dir.path(),
        pass,
        &["media/clip.MP4".to_string(), "many/f_099.txt".to_string()],
        |_| {},
    )
    .unwrap();
    assert_eq!(sel_count, 2);
    assert_eq!(fs::read(selective_dir.path().join("media/clip.MP4")).unwrap(), fake_mp4);
    assert_eq!(
        fs::read_to_string(selective_dir.path().join("many/f_099.txt")).unwrap(),
        format!("File #{:03} repeatable payload ", 99).repeat(40)
    );
}

#[test]
fn auto_delete_per_chunk_preserves_mid_chunk_file_and_writes_recoverable_checkpoint() {
    use std::sync::Mutex;

    let src_dir = TempDir::new().unwrap();
    let chunks_dir = TempDir::new().unwrap();
    let manifest_dir = TempDir::new().unwrap();
    let final_restore_dir = TempDir::new().unwrap();

    fs::create_dir_all(src_dir.path().join("sub")).unwrap();

    let mut rng = StdRng::seed_from_u64(0xCAFE_BEEF_7777_1111);
    let mut first = vec![0u8; 700_000];
    rng.fill_bytes(&mut first);
    let mut spanning = vec![0u8; 1_600_000];
    rng.fill_bytes(&mut spanning);
    let mut last = vec![0u8; 400_000];
    rng.fill_bytes(&mut last);

    let p_first = src_dir.path().join("01_first.bin");
    let p_spanning = src_dir.path().join("sub/02_spanning.bin");
    let p_last = src_dir.path().join("sub/03_last.bin");
    fs::write(&p_first, &first).unwrap();
    fs::write(&p_spanning, &spanning).unwrap();
    fs::write(&p_last, &last).unwrap();

    let manifest_path = manifest_dir.path().join("per_chunk.vdrv.json");
    let pass = "PerChunkAutoDelete!11";
    let mut cfg = BackupConfig::new(src_dir.path().to_path_buf(), pass.into());
    cfg.chunk_size_limit = 1024 * 1024; // 1 MiB chunks
    cfg.compression = CompressionMode::None;
    cfg.manifest_delivery = vault_core::ManifestDelivery::LocalOnly(manifest_path.clone());
    cfg.auto_delete = vault_core::AutoDeleteMode::PerChunk;
    cfg.kdf_override = Some(TEST_KDF);

    let mid_chunk_checked = Arc::new(Mutex::new(false));
    let mid_flag = Arc::clone(&mid_chunk_checked);
    let p_first_c = p_first.clone();
    let p_span_c = p_spanning.clone();
    let p_last_c = p_last.clone();
    let mpath_c = manifest_path.clone();
    let cdir_c = chunks_dir.path().to_path_buf();
    let first_expected = first.clone();

    let sink = LocalDirSink::new(chunks_dir.path().to_path_buf()).unwrap();
    let res = run_backup(&cfg, sink, Arc::new(AtomicBool::new(false)), move |ev| {
        if let vault_core::PipelineEvent::LocalFilesDeleted {
            files_deleted,
            after_chunk: Some(0),
            ..
        } = ev
        {
            // Right after chunk #0 finishes uploading (while 02_spanning.bin is mid-chunk):
            assert_eq!(files_deleted, 1);
            assert!(!p_first_c.exists(), "01_first.bin must be deleted after chunk 0");
            assert!(
                p_span_c.exists(),
                "mid-chunk file 02_spanning.bin MUST NOT be deleted yet"
            );
            assert!(p_last_c.exists(), "03_last.bin must still exist");
            assert!(
                mpath_c.is_file(),
                "crash-safety checkpoint manifest must exist BEFORE local deletion"
            );

            // Prove 01_first.bin is already recoverable from the checkpoint manifest mid-backup!
            let cp_restore = TempDir::new().unwrap();
            let (_, _, cnt) = vault_core::restore_backup_filtered(
                &cdir_c,
                &mpath_c,
                cp_restore.path(),
                "PerChunkAutoDelete!11",
                &["01_first.bin".to_string()],
                |_| {},
            )
            .unwrap();
            assert_eq!(cnt, 1);
            assert_eq!(
                fs::read(cp_restore.path().join("01_first.bin")).unwrap(),
                first_expected
            );
            *mid_flag.lock().unwrap() = true;
        }
    })
    .unwrap();

    assert!(
        *mid_chunk_checked.lock().unwrap(),
        "expected per-chunk deletion event right after chunk 0"
    );
    assert_eq!(res.local_files_deleted, 3);
    assert_eq!(res.local_bytes_freed, (first.len() + spanning.len() + last.len()) as u64);

    // After full completion: all source files deleted, empty subdir pruned, source_dir preserved.
    assert!(!p_first.exists());
    assert!(!p_spanning.exists());
    assert!(!p_last.exists());
    assert!(!src_dir.path().join("sub").exists());
    assert!(src_dir.path().is_dir());

    // Full restore from final backup must reproduce every file byte-for-byte.
    let (_, _, restored) = vault_core::restore_backup_with_manifest(
        chunks_dir.path(),
        &manifest_path,
        final_restore_dir.path(),
        pass,
        |_| {},
    )
    .unwrap();
    assert_eq!(restored, 3);
    assert_eq!(fs::read(final_restore_dir.path().join("01_first.bin")).unwrap(), first);
    assert_eq!(
        fs::read(final_restore_dir.path().join("sub/02_spanning.bin")).unwrap(),
        spanning
    );
    assert_eq!(
        fs::read(final_restore_dir.path().join("sub/03_last.bin")).unwrap(),
        last
    );
}

#[test]
fn auto_delete_after_all_chunks_and_cancel_safety() {
    let src_dir = TempDir::new().unwrap();
    let chunks_dir = TempDir::new().unwrap();
    let restore_dir = TempDir::new().unwrap();

    fs::create_dir_all(src_dir.path().join("nested")).unwrap();
    let mut rng = StdRng::seed_from_u64(0xDEAD_BEEF_4242);
    let mut data1 = vec![0u8; 1_200_000];
    rng.fill_bytes(&mut data1);
    let mut data2 = vec![0u8; 800_000];
    rng.fill_bytes(&mut data2);

    let p1 = src_dir.path().join("a.bin");
    let p2 = src_dir.path().join("nested/b.bin");
    fs::write(&p1, &data1).unwrap();
    fs::write(&p2, &data2).unwrap();

    let pass = "AfterAllAutoDelete!22";
    let mut cfg = BackupConfig::new(src_dir.path().to_path_buf(), pass.into());
    cfg.chunk_size_limit = 1024 * 1024;
    cfg.compression = CompressionMode::None;
    cfg.auto_delete = vault_core::AutoDeleteMode::AfterAllChunks;
    cfg.kdf_override = Some(TEST_KDF);

    // 1. Cancel after chunk 0 -> ZERO local files may be deleted!
    let cancel_dir = TempDir::new().unwrap();
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let cancel_cb = Arc::clone(&cancel_flag);
    let sink_cancel = LocalDirSink::new(cancel_dir.path().to_path_buf()).unwrap();
    let err = run_backup(&cfg, sink_cancel, cancel_flag, move |ev| {
        if matches!(ev, vault_core::PipelineEvent::ChunkCompleted { .. }) {
            cancel_cb.store(true, Ordering::Relaxed);
        }
    })
    .err()
    .unwrap();
    assert!(matches!(err, VaultError::Cancelled));
    assert!(p1.is_file(), "cancelled AfterAllChunks must NOT delete a.bin");
    assert!(p2.is_file(), "cancelled AfterAllChunks must NOT delete b.bin");

    // 2. Full run -> nothing deleted during chunks, ALL deleted only at completion!
    let p1_c = p1.clone();
    let p2_c = p2.clone();
    let sink = LocalDirSink::new(chunks_dir.path().to_path_buf()).unwrap();
    let res = run_backup(&cfg, sink, Arc::new(AtomicBool::new(false)), move |ev| {
        if matches!(ev, vault_core::PipelineEvent::ChunkCompleted { .. }) {
            assert!(p1_c.is_file(), "AfterAllChunks must keep files until all chunks finish");
            assert!(p2_c.is_file(), "AfterAllChunks must keep files until all chunks finish");
        }
    })
    .unwrap();

    assert_eq!(res.local_files_deleted, 2);
    assert!(!p1.exists());
    assert!(!p2.exists());
    assert!(!src_dir.path().join("nested").exists());

    let (_, _, restored) = restore_backup(chunks_dir.path(), restore_dir.path(), pass, |_| {}).unwrap();
    assert_eq!(restored, 2);
    assert_eq!(fs::read(restore_dir.path().join("a.bin")).unwrap(), data1);
    assert_eq!(fs::read(restore_dir.path().join("nested/b.bin")).unwrap(), data2);
}
