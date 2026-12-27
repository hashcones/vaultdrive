use std::fs;
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use tempfile::TempDir;
use vault_core::{run_backup, BackupConfig, CompressionMode, LocalDirSink};

#[test]
fn cli_info_verify_and_restore_end_to_end() {
    let src = TempDir::new().unwrap();
    let vault = TempDir::new().unwrap();
    let restored = TempDir::new().unwrap();

    fs::create_dir_all(src.path().join("sub")).unwrap();
    fs::write(src.path().join("hello.txt"), b"hello from vaultdrive cli test").unwrap();
    fs::write(src.path().join("sub/data.bin"), vec![0x5Au8; 1_500_000]).unwrap();

    let passphrase = "CliTestPassphrase!99";
    let mut cfg = BackupConfig::new(src.path().to_path_buf(), passphrase.into());
    cfg.chunk_size_limit = 1024 * 1024;
    cfg.compression = CompressionMode::Zstd;
    cfg.kdf_override = Some((8 * 1024, 1, 1));

    let sink = LocalDirSink::new(vault.path().to_path_buf()).unwrap();
    run_backup(&cfg, sink, Arc::new(AtomicBool::new(false)), |_| {}).unwrap();

    let bin = env!("CARGO_BIN_EXE_vault-decrypt");

    // 1. info --no-decrypt
    let out = Command::new(bin)
        .args(["info", "--no-decrypt", "--input"])
        .arg(vault.path())
        .output()
        .unwrap();
    assert!(out.status.success(), "info failed: {}", String::from_utf8_lossy(&out.stderr));

    // 2. verify using --passphrase-env
    let out = Command::new(bin)
        .env("VD_TEST_PASS", passphrase)
        .args(["--passphrase-env", "VD_TEST_PASS", "verify", "--input"])
        .arg(vault.path())
        .output()
        .unwrap();
    assert!(out.status.success(), "verify failed: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("VERIFIED OK"), "unexpected verify output: {stdout}");

    // 3. restore using --passphrase-env
    let out = Command::new(bin)
        .env("VD_TEST_PASS", passphrase)
        .args(["--passphrase-env", "VD_TEST_PASS", "restore", "--input"])
        .arg(vault.path())
        .arg("--output")
        .arg(restored.path())
        .output()
        .unwrap();
    assert!(out.status.success(), "restore failed: {}", String::from_utf8_lossy(&out.stderr));

    assert_eq!(
        fs::read(restored.path().join("hello.txt")).unwrap(),
        b"hello from vaultdrive cli test"
    );
    assert_eq!(
        fs::read(restored.path().join("sub/data.bin")).unwrap(),
        vec![0x5Au8; 1_500_000]
    );
}

#[test]
fn cli_separate_local_manifest_verify_and_restore() {
    let src = TempDir::new().unwrap();
    let chunks_only = TempDir::new().unwrap();
    let manifest_dir = TempDir::new().unwrap();
    let restored = TempDir::new().unwrap();

    fs::write(src.path().join("secret.txt"), b"split-knowledge backup payload").unwrap();

    let manifest_file = manifest_dir.path().join("local_only.vdrv.json");
    let passphrase = "LocalManifestPass!42";
    let mut cfg = BackupConfig::new(src.path().to_path_buf(), passphrase.into());
    cfg.manifest_delivery = vault_core::ManifestDelivery::LocalOnly(manifest_file.clone());
    cfg.kdf_override = Some((8 * 1024, 1, 1));

    let sink = LocalDirSink::new(chunks_only.path().to_path_buf()).unwrap();
    run_backup(&cfg, sink, Arc::new(AtomicBool::new(false)), |_| {}).unwrap();

    assert!(!chunks_only.path().join("manifest.vdrv.json").exists());
    assert!(manifest_file.is_file());

    let bin = env!("CARGO_BIN_EXE_vault-decrypt");

    // info with --manifest only (no --input required)
    let out = Command::new(bin)
        .args(["--manifest"])
        .arg(&manifest_file)
        .args(["info", "--no-decrypt"])
        .output()
        .unwrap();
    assert!(out.status.success(), "info failed: {}", String::from_utf8_lossy(&out.stderr));

    // restore using --manifest <file> and --input <chunks_only>
    let out = Command::new(bin)
        .env("VD_TEST_PASS", passphrase)
        .args(["--passphrase-env", "VD_TEST_PASS", "--manifest"])
        .arg(&manifest_file)
        .args(["restore", "--input"])
        .arg(chunks_only.path())
        .arg("--output")
        .arg(restored.path())
        .output()
        .unwrap();
    assert!(out.status.success(), "restore failed: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        fs::read(restored.path().join("secret.txt")).unwrap(),
        b"split-knowledge backup payload"
    );
}
