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

#[test]
fn cli_v2_list_and_single_chunk_filtered_restore() {
    let src = TempDir::new().unwrap();
    let all_chunks = TempDir::new().unwrap();
    let manifest_dir = TempDir::new().unwrap();
    let partial_chunks = TempDir::new().unwrap();
    let restored = TempDir::new().unwrap();

    fs::create_dir_all(src.path().join("a")).unwrap();
    fs::create_dir_all(src.path().join("z")).unwrap();
    // Incompressible pattern (pseudo-random via LCG) so a/big.bin fills chunk 1 & 2, pushing z/pickme.txt to chunk 2+.
    let mut big = vec![0u8; 2_200_000];
    let mut s: u64 = 0x9E37_79B9_7F4A_7C15;
    for b in &mut big {
        s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
        *b = (s >> 56) as u8;
    }
    fs::write(src.path().join("a/big.bin"), &big).unwrap();
    fs::write(src.path().join("z/pickme.txt"), b"found in single chunk via CLI!").unwrap();

    let manifest_file = manifest_dir.path().join("v2_cli.vdrv.json");
    let passphrase = "CliV2RandomPass!88";
    let mut cfg = BackupConfig::new(src.path().to_path_buf(), passphrase.into());
    cfg.chunk_size_limit = 1024 * 1024;
    cfg.manifest_delivery = vault_core::ManifestDelivery::LocalOnly(manifest_file.clone());
    cfg.kdf_override = Some((8 * 1024, 1, 1));

    let sink = LocalDirSink::new(all_chunks.path().to_path_buf()).unwrap();
    let res = run_backup(&cfg, sink, Arc::new(AtomicBool::new(false)), |_| {}).unwrap();
    assert!(res.metadata.chunks.len() >= 3);

    let bin = env!("CARGO_BIN_EXE_vault-decrypt");

    // 1. Run `vault-decrypt -m <manifest> list --filter "z/*"` with ZERO chunks provided!
    let out = Command::new(bin)
        .env("VD_TEST_PASS", passphrase)
        .args(["--passphrase-env", "VD_TEST_PASS", "--manifest"])
        .arg(&manifest_file)
        .args(["list", "--filter", "z/*"])
        .output()
        .unwrap();
    assert!(out.status.success(), "list failed: {}", String::from_utf8_lossy(&out.stderr));
    let list_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(list_stdout.contains("z/pickme.txt"), "missing file in list: {list_stdout}");

    // Copy ONLY the chunk(s) containing z/pickme.txt (omit chunk_000001.vdrv!)
    let entry = res
        .metadata
        .files
        .iter()
        .find(|f| f.relative_path == "z/pickme.txt")
        .unwrap();
    for cname in entry.required_chunk_filenames() {
        fs::copy(all_chunks.path().join(&cname), partial_chunks.path().join(&cname)).unwrap();
    }
    assert!(!partial_chunks.path().join("chunk_000001.vdrv").exists());

    // 2. Restore ONLY z/pickme.txt from partial_chunks (without chunk 1)!
    let out = Command::new(bin)
        .env("VD_TEST_PASS", passphrase)
        .args(["--passphrase-env", "VD_TEST_PASS", "--manifest"])
        .arg(&manifest_file)
        .args(["restore", "--input"])
        .arg(partial_chunks.path())
        .arg("--output")
        .arg(restored.path())
        .args(["--filter", "z/pickme.txt"])
        .output()
        .unwrap();
    assert!(out.status.success(), "filtered restore failed: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        fs::read(restored.path().join("z/pickme.txt")).unwrap(),
        b"found in single chunk via CLI!"
    );
    assert!(!restored.path().join("a/big.bin").exists());
}
