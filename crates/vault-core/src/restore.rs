use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::path::{Component, Path, PathBuf};

use crate::crypto::{open_manifest, ChunkSource, ChunkedDecryptor, MasterKey};
use crate::error::{Result, VaultError};
use crate::format::{
    BackupMetadata, ChunkRecord, CompressionMode, VaultManifest, MANIFEST_FILENAME,
};

/// Chunk source reading encrypted chunk files from a local directory.
pub struct LocalDirSource {
    input_dir: PathBuf,
}

impl LocalDirSource {
    pub fn new(input_dir: PathBuf) -> Self {
        Self { input_dir }
    }
}

impl ChunkSource for LocalDirSource {
    type Reader = BufReader<File>;

    fn open_chunk(&mut self, record: &ChunkRecord) -> Result<Self::Reader> {
        // Ensure filename from manifest cannot escape input_dir.
        let fname = Path::new(&record.filename);
        if fname.components().count() != 1
            || !matches!(fname.components().next(), Some(Component::Normal(_)))
        {
            return Err(VaultError::UnsafePath(record.filename.clone()));
        }
        let path = self.input_dir.join(fname);
        let file = File::open(&path).map_err(|e| VaultError::IntegrityMismatch {
            chunk_index: record.index,
            details: format!("failed to open chunk {}: {e}", path.display()),
        })?;
        Ok(BufReader::with_capacity(256 * 1024, file))
    }
}

/// Progress events emitted during backup restore or verification.
#[derive(Debug, Clone)]
pub enum RestoreEvent {
    ManifestDecrypted {
        metadata: BackupMetadata,
    },
    ChunkVerified {
        chunk_index: u32,
        total_chunks: u32,
        encrypted_bytes: u64,
    },
    FileRestored {
        relative_path: String,
        bytes: u64,
    },
}

/// Read the outer unencrypted manifest JSON from a specific file path without needing the passphrase.
pub fn read_manifest_file(manifest_path: &Path) -> Result<VaultManifest> {
    let data = fs::read(manifest_path)?;
    let manifest: VaultManifest = serde_json::from_slice(&data)?;
    Ok(manifest)
}

/// Read the outer unencrypted `manifest.vdrv.json` from `input_dir` without needing the passphrase.
pub fn read_manifest(input_dir: &Path) -> Result<VaultManifest> {
    read_manifest_file(&input_dir.join(MANIFEST_FILENAME))
}

/// Derive key and decrypt backup metadata from a specific manifest file path.
pub fn inspect_backup_with_manifest(
    manifest_path: &Path,
    passphrase: &str,
) -> Result<(VaultManifest, BackupMetadata)> {
    let manifest = read_manifest_file(manifest_path)?;
    let master_key = MasterKey::derive(passphrase, &manifest.kdf)?;
    let metadata = open_manifest(&manifest, &master_key)?;
    Ok((manifest, metadata))
}

/// Derive key and decrypt the backup manifest metadata inside `input_dir` without touching chunk files.
pub fn inspect_backup(
    input_dir: &Path,
    passphrase: &str,
) -> Result<(VaultManifest, BackupMetadata)> {
    inspect_backup_with_manifest(&input_dir.join(MANIFEST_FILENAME), passphrase)
}

/// Verify a backup using an explicit local manifest file and a directory containing the encrypted chunks.
pub fn verify_backup_with_manifest<F>(
    chunks_dir: &Path,
    manifest_path: &Path,
    passphrase: &str,
    on_event: F,
) -> Result<(VaultManifest, BackupMetadata, u64)>
where
    F: Fn(RestoreEvent) + 'static,
{
    let manifest = read_manifest_file(manifest_path)?;
    let master_key = MasterKey::derive(passphrase, &manifest.kdf)?;
    let metadata = open_manifest(&manifest, &master_key)?;
    on_event(RestoreEvent::ManifestDecrypted {
        metadata: metadata.clone(),
    });

    let total_chunks = manifest.chunk_count;
    let on_event = std::rc::Rc::new(on_event);
    let cb_chunk = std::rc::Rc::clone(&on_event);

    let source = LocalDirSource::new(chunks_dir.to_path_buf());
    let decryptor = ChunkedDecryptor::new(
        master_key,
        &manifest,
        &metadata,
        source,
        Some(Box::new(move |chunk_index, encrypted_bytes| {
            cb_chunk(RestoreEvent::ChunkVerified {
                chunk_index,
                total_chunks,
                encrypted_bytes,
            });
        })),
    )?;

    let files_verified = match manifest.compression {
        CompressionMode::None => verify_tar_stream(decryptor)?,
        CompressionMode::Zstd => {
            let mut decoder = zstd::stream::read::Decoder::new(decryptor)?;
            let count = verify_tar_stream(&mut decoder)?;
            // Drain any remaining zstd framing bytes so the underlying decryptor verifies END_OF_STREAM.
            let mut sink = io::sink();
            io::copy(&mut decoder, &mut sink)?;
            count
        }
    };

    Ok((manifest, metadata, files_verified))
}

/// Verify the manifest, every chunk's SHA-256 & AES-256-GCM authentication tags,
/// decompression stream, and tar archive structure without writing any restored files to disk.
pub fn verify_backup<F>(
    input_dir: &Path,
    passphrase: &str,
    on_event: F,
) -> Result<(VaultManifest, BackupMetadata, u64)>
where
    F: Fn(RestoreEvent) + 'static,
{
    verify_backup_with_manifest(
        input_dir,
        &input_dir.join(MANIFEST_FILENAME),
        passphrase,
        on_event,
    )
}

fn verify_tar_stream<R: Read>(reader: R) -> Result<u64> {
    let mut archive = tar::Archive::new(reader);
    let mut files = 0u64;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let rel = entry.path()?.into_owned();
        validate_safe_extract_path(&rel)?;
        if entry.header().entry_type().is_file() {
            io::copy(&mut entry, &mut io::sink())?;
            files += 1;
        }
    }
    // Drain remaining tar padding blocks so ChunkedDecryptor reaches EOF and validates final chunk SHA-256.
    let mut reader = archive.into_inner();
    io::copy(&mut reader, &mut io::sink())?;
    Ok(files)
}

/// Decrypt, verify, and safely extract all chunks from `chunks_dir` using an explicit `manifest_path`.
pub fn restore_backup_with_manifest<F>(
    chunks_dir: &Path,
    manifest_path: &Path,
    output_dir: &Path,
    passphrase: &str,
    on_event: F,
) -> Result<(VaultManifest, BackupMetadata, u64)>
where
    F: Fn(RestoreEvent) + 'static,
{
    let manifest = read_manifest_file(manifest_path)?;
    let master_key = MasterKey::derive(passphrase, &manifest.kdf)?;
    let metadata = open_manifest(&manifest, &master_key)?;
    on_event(RestoreEvent::ManifestDecrypted {
        metadata: metadata.clone(),
    });

    fs::create_dir_all(output_dir)?;

    let total_chunks = manifest.chunk_count;
    let on_event = std::rc::Rc::new(on_event);
    let cb_chunk = std::rc::Rc::clone(&on_event);

    let source = LocalDirSource::new(chunks_dir.to_path_buf());
    let decryptor = ChunkedDecryptor::new(
        master_key,
        &manifest,
        &metadata,
        source,
        Some(Box::new(move |chunk_index, encrypted_bytes| {
            cb_chunk(RestoreEvent::ChunkVerified {
                chunk_index,
                total_chunks,
                encrypted_bytes,
            });
        })),
    )?;

    let files_restored = match manifest.compression {
        CompressionMode::None => extract_tar_stream(decryptor, output_dir, &*on_event)?,
        CompressionMode::Zstd => {
            let mut decoder = zstd::stream::read::Decoder::new(decryptor)?;
            let count = extract_tar_stream(&mut decoder, output_dir, &*on_event)?;
            // Drain any trailing zstd epilogue so final chunk SHA-256 and END_OF_STREAM are verified.
            io::copy(&mut decoder, &mut io::sink())?;
            count
        }
    };

    Ok((manifest, metadata, files_restored))
}

/// Decrypt, verify, and safely extract all chunks from `input_dir` into `output_dir`.
pub fn restore_backup<F>(
    input_dir: &Path,
    output_dir: &Path,
    passphrase: &str,
    on_event: F,
) -> Result<(VaultManifest, BackupMetadata, u64)>
where
    F: Fn(RestoreEvent) + 'static,
{
    restore_backup_with_manifest(
        input_dir,
        &input_dir.join(MANIFEST_FILENAME),
        output_dir,
        passphrase,
        on_event,
    )
}

fn validate_safe_extract_path(rel: &Path) -> Result<PathBuf> {
    if rel.is_absolute() {
        return Err(VaultError::UnsafePath(rel.display().to_string()));
    }
    let mut clean = PathBuf::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(VaultError::UnsafePath(rel.display().to_string()));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(VaultError::UnsafePath("empty archive entry path".into()));
    }
    Ok(clean)
}

fn extract_tar_stream<R: Read>(
    reader: R,
    output_dir: &Path,
    on_event: &dyn Fn(RestoreEvent),
) -> Result<u64> {
    let mut archive = tar::Archive::new(reader);
    let mut files_restored = 0u64;

    for entry in archive.entries()? {
        let mut entry = entry?;
        let raw_path = entry.path()?.into_owned();
        let safe_rel = validate_safe_extract_path(&raw_path)?;
        let target_path = output_dir.join(&safe_rel);

        let entry_type = entry.header().entry_type();
        if entry_type.is_dir() {
            fs::create_dir_all(&target_path)?;
        } else if entry_type.is_file() {
            if let Some(parent) = target_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out_file = File::create(&target_path)?;
            let bytes = io::copy(&mut entry, &mut out_file)?;
            files_restored += 1;
            on_event(RestoreEvent::FileRestored {
                relative_path: safe_rel.to_string_lossy().replace('\\', "/"),
                bytes,
            });
        } else if entry_type.is_symlink() || entry_type.is_hard_link() {
            return Err(VaultError::UnsafePath(format!(
                "refusing to extract link entry: {}",
                safe_rel.display()
            )));
        }
    }

    // Drain remaining tar end-of-archive zero blocks so ChunkedDecryptor reaches EOF and checks final SHA-256.
    let mut reader = archive.into_inner();
    io::copy(&mut reader, &mut io::sink())?;

    Ok(files_restored)
}
