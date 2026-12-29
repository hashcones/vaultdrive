use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::crypto::{
    open_manifest, ChunkSource, ChunkedDecryptor, MasterKey, RandomAccessFileReader,
};
use crate::error::{Result, VaultError};
use crate::format::{
    chunk_filename, BackupFormat, BackupMetadata, ChunkRecord, CompressionMode, FileIndexEntry,
    VaultManifest, MANIFEST_FILENAME,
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

/// Summary of an archived file returned by `list_backup_files`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedFile {
    pub relative_path: String,
    pub original_size: u64,
    pub stored_size: Option<u64>,
    pub chunks: Vec<String>,
}

/// Case-insensitive glob + directory-prefix filter matcher (supports `*` and `?`, normalizes `\` to `/`).
pub fn matches_any_filter(relative_path: &str, filters: &[String]) -> bool {
    if filters.is_empty() {
        return true;
    }
    let norm_path = relative_path.replace('\\', "/").to_ascii_lowercase();
    filters.iter().any(|raw| {
        let pat = raw
            .trim()
            .replace('\\', "/")
            .trim_start_matches("./")
            .trim_end_matches('/')
            .to_ascii_lowercase();
        if pat.is_empty() {
            return true;
        }
        if pat.contains('*') || pat.contains('?') {
            glob_match(&pat, &norm_path)
        } else {
            norm_path == pat
                || norm_path.starts_with(&format!("{pat}/"))
                || norm_path.ends_with(&format!("/{pat}"))
        }
    })
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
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

/// List archived files matching `filters` (or all files when `filters` is empty).
///
/// - For **v2** backups: reads ONLY the encrypted manifest (requires zero chunks on disk) and reports
///   the exact chunk filename(s) needed for each file.
/// - For **v1** backups: streams the chunks in `chunks_dir` to enumerate the tar archive.
pub fn list_backup_files(
    chunks_dir: Option<&Path>,
    manifest_path: &Path,
    passphrase: &str,
    filters: &[String],
) -> Result<(VaultManifest, BackupMetadata, Vec<ListedFile>)> {
    let manifest = read_manifest_file(manifest_path)?;
    let format = manifest.backup_format()?;
    let master_key = MasterKey::derive(passphrase, &manifest.kdf)?;
    let metadata = open_manifest(&manifest, &master_key)?;

    match format {
        BackupFormat::V2RandomAccess => {
            let listed = metadata
                .files
                .iter()
                .filter(|f| matches_any_filter(&f.relative_path, filters))
                .map(|f| ListedFile {
                    relative_path: f.relative_path.clone(),
                    original_size: f.original_size,
                    stored_size: Some(f.stored_size),
                    chunks: f.required_chunk_filenames(),
                })
                .collect();
            Ok((manifest, metadata, listed))
        }
        BackupFormat::V1TarStream => {
            let dir = chunks_dir.ok_or_else(|| {
                VaultError::InvalidConfig(
                    "v1 tar-stream backups require --input <chunks_dir> to list files".into(),
                )
            })?;
            let source = LocalDirSource::new(dir.to_path_buf());
            let decryptor = ChunkedDecryptor::new(master_key, &manifest, &metadata, source, None)?;
            let listed = match manifest.compression {
                CompressionMode::None => list_tar_stream(decryptor, filters)?,
                CompressionMode::Zstd => {
                    let mut decoder = zstd::stream::read::Decoder::new(decryptor)?;
                    let items = list_tar_stream(&mut decoder, filters)?;
                    io::copy(&mut decoder, &mut io::sink())?;
                    items
                }
            };
            Ok((manifest, metadata, listed))
        }
    }
}

fn list_tar_stream<R: Read>(reader: R, filters: &[String]) -> Result<Vec<ListedFile>> {
    let mut archive = tar::Archive::new(reader);
    let mut listed = Vec::new();
    for entry in archive.entries()? {
        let mut entry = entry?;
        let rel = entry.path()?.into_owned();
        let safe = validate_safe_extract_path(&rel)?;
        if entry.header().entry_type().is_file() {
            let rel_str = safe.to_string_lossy().replace('\\', "/");
            let size = entry.header().size()?;
            io::copy(&mut entry, &mut io::sink())?;
            if matches_any_filter(&rel_str, filters) {
                listed.push(ListedFile {
                    relative_path: rel_str,
                    original_size: size,
                    stored_size: None,
                    chunks: vec!["all v1 chunks".to_string()],
                });
            }
        }
    }
    let mut reader = archive.into_inner();
    io::copy(&mut reader, &mut io::sink())?;
    Ok(listed)
}

/// Verify a backup (v1 or v2) using an explicit local manifest file and a directory containing all chunks.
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
    let format = manifest.backup_format()?;
    let master_key = MasterKey::derive(passphrase, &manifest.kdf)?;
    let metadata = open_manifest(&manifest, &master_key)?;
    on_event(RestoreEvent::ManifestDecrypted {
        metadata: metadata.clone(),
    });

    let total_chunks = manifest.chunk_count;
    let on_event = std::rc::Rc::new(on_event);
    let cb_chunk = std::rc::Rc::clone(&on_event);

    let source = LocalDirSource::new(chunks_dir.to_path_buf());
    let mut decryptor = ChunkedDecryptor::new(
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

    let files_verified = match format {
        BackupFormat::V1TarStream => match manifest.compression {
            CompressionMode::None => verify_tar_stream(decryptor)?,
            CompressionMode::Zstd => {
                let mut decoder = zstd::stream::read::Decoder::new(decryptor)?;
                let count = verify_tar_stream(&mut decoder)?;
                io::copy(&mut decoder, &mut io::sink())?;
                count
            }
        },
        BackupFormat::V2RandomAccess => {
            verify_v2_stream(&mut decryptor, &metadata.files)?;
            // Drain to EOF so ChunkedDecryptor validates final chunk SHA-256 and END_OF_STREAM.
            let extra = io::copy(&mut decryptor, &mut io::sink())?;
            if extra != 0 {
                return Err(VaultError::InvalidFormat(format!(
                    "unexpected {extra} trailing plaintext bytes after last indexed v2 file"
                )));
            }
            metadata.files.len() as u64
        }
    };

    Ok((manifest, metadata, files_verified))
}

/// Verify the manifest, every chunk's SHA-256 & AES-256-GCM authentication tags,
/// decompression stream, and all archived files without writing restored files to disk.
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

fn verify_v2_stream<R: Read>(decryptor: &mut R, files: &[FileIndexEntry]) -> Result<()> {
    for entry in files {
        let _ = validate_safe_extract_path(Path::new(&entry.relative_path))?;
        let mut sink = HashingWriter::new(io::sink());
        let bytes = read_and_decode_v2_entry(decryptor, entry, &mut sink)?;
        verify_decoded_file(entry, bytes, &sink.finalize_hex())?;
    }
    Ok(())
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
    let mut reader = archive.into_inner();
    io::copy(&mut reader, &mut io::sink())?;
    Ok(files)
}

/// Decrypt, verify, and restore either all files (when `filters` is empty) or only matching files.
///
/// - For **v2** backups with non-empty `filters`, performs **true single-chunk random access**:
///   opens ONLY the chunk(s) required by the matching file(s) and seeks directly to their AES-256-GCM frames.
/// - For **v2** backups with empty `filters`, streams sequentially through all chunks verifying every chunk
///   and every file SHA-256.
/// - For **v1** backups, streams the tar archive and extracts all or only matching files.
pub fn restore_backup_filtered<F>(
    chunks_dir: &Path,
    manifest_path: &Path,
    output_dir: &Path,
    passphrase: &str,
    filters: &[String],
    on_event: F,
) -> Result<(VaultManifest, BackupMetadata, u64)>
where
    F: Fn(RestoreEvent) + 'static,
{
    let manifest = read_manifest_file(manifest_path)?;
    let format = manifest.backup_format()?;
    let master_key = MasterKey::derive(passphrase, &manifest.kdf)?;
    let metadata = open_manifest(&manifest, &master_key)?;
    on_event(RestoreEvent::ManifestDecrypted {
        metadata: metadata.clone(),
    });

    fs::create_dir_all(output_dir)?;

    let total_chunks = manifest.chunk_count;
    let on_event = std::rc::Rc::new(on_event);

    let files_restored = match format {
        BackupFormat::V2RandomAccess if !filters.is_empty() => restore_v2_random_access(
            chunks_dir,
            output_dir,
            &master_key,
            &manifest,
            &metadata,
            filters,
            &*on_event,
        )?,
        BackupFormat::V2RandomAccess => {
            // Create all indexed directories (including empty directories).
            for dir_rel in &metadata.directories {
                let safe_dir = validate_safe_extract_path(Path::new(dir_rel))?;
                fs::create_dir_all(output_dir.join(safe_dir))?;
            }
            let cb_chunk = std::rc::Rc::clone(&on_event);
            let source = LocalDirSource::new(chunks_dir.to_path_buf());
            let mut decryptor = ChunkedDecryptor::new(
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
            let count =
                extract_v2_full_stream(&mut decryptor, &metadata.files, output_dir, &*on_event)?;
            let extra = io::copy(&mut decryptor, &mut io::sink())?;
            if extra != 0 {
                return Err(VaultError::InvalidFormat(format!(
                    "unexpected {extra} trailing plaintext bytes after last indexed v2 file"
                )));
            }
            count
        }
        BackupFormat::V1TarStream => {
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
            match manifest.compression {
                CompressionMode::None => {
                    extract_tar_stream(decryptor, output_dir, filters, &*on_event)?
                }
                CompressionMode::Zstd => {
                    let mut decoder = zstd::stream::read::Decoder::new(decryptor)?;
                    let count = extract_tar_stream(&mut decoder, output_dir, filters, &*on_event)?;
                    io::copy(&mut decoder, &mut io::sink())?;
                    count
                }
            }
        }
    };

    Ok((manifest, metadata, files_restored))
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
    restore_backup_filtered(
        chunks_dir,
        manifest_path,
        output_dir,
        passphrase,
        &[],
        on_event,
    )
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
    restore_backup_filtered(
        input_dir,
        &input_dir.join(MANIFEST_FILENAME),
        output_dir,
        passphrase,
        &[],
        on_event,
    )
}

fn restore_v2_random_access(
    chunks_dir: &Path,
    output_dir: &Path,
    master_key: &MasterKey,
    manifest: &VaultManifest,
    metadata: &BackupMetadata,
    filters: &[String],
    on_event: &dyn Fn(RestoreEvent),
) -> Result<u64> {
    let matched: Vec<&FileIndexEntry> = metadata
        .files
        .iter()
        .filter(|f| matches_any_filter(&f.relative_path, filters))
        .collect();

    if matched.is_empty() {
        return Ok(0);
    }

    // Pre-check minimal set of required chunks so the user immediately gets the exact Drive filenames to download.
    let mut missing_chunks: BTreeSet<String> = BTreeSet::new();
    let mut first_missing_idx: Option<u32> = None;
    for entry in &matched {
        for chunk_idx in entry.required_chunks() {
            let fname = chunk_filename(chunk_idx);
            if !chunks_dir.join(&fname).is_file() {
                if first_missing_idx.is_none() {
                    first_missing_idx = Some(chunk_idx);
                }
                missing_chunks.insert(fname);
            }
        }
    }
    if let Some(first_idx) = first_missing_idx {
        let list: Vec<String> = missing_chunks.into_iter().collect();
        return Err(VaultError::IntegrityMismatch {
            chunk_index: first_idx,
            details: format!(
                "missing required chunk(s) in {}: {} — download only those chunk(s) from Google Drive and re-run",
                chunks_dir.display(),
                list.join(", ")
            ),
        });
    }

    let mut restored_count = 0u64;
    for entry in matched {
        let safe_rel = validate_safe_extract_path(Path::new(&entry.relative_path))?;
        let target_path = output_dir.join(&safe_rel);
        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let res: Result<u64> = (|| {
            let mut out_file = HashingWriter::new(File::create(&target_path)?);
            let bytes = if entry.stored_size == 0 {
                0
            } else {
                let mut ra_reader =
                    RandomAccessFileReader::open(chunks_dir, master_key.clone(), manifest, entry)?;
                match entry.compression {
                    CompressionMode::None => io::copy(&mut ra_reader, &mut out_file)?,
                    CompressionMode::Zstd => {
                        let mut decoder = zstd::stream::read::Decoder::new(&mut ra_reader)?;
                        let n = io::copy(&mut decoder, &mut out_file)?;
                        // Ensure any remaining zstd epilogue bytes in the stored payload are consumed.
                        io::copy(&mut ra_reader, &mut io::sink())?;
                        n
                    }
                }
            };
            out_file.flush()?;
            verify_decoded_file(entry, bytes, &out_file.finalize_hex())?;
            Ok(bytes)
        })();

        match res {
            Ok(bytes) => {
                restored_count += 1;
                on_event(RestoreEvent::FileRestored {
                    relative_path: entry.relative_path.clone(),
                    bytes,
                });
            }
            Err(err) => {
                let _ = fs::remove_file(&target_path);
                return Err(err);
            }
        }
    }

    Ok(restored_count)
}

fn extract_v2_full_stream<R: Read>(
    decryptor: &mut R,
    files: &[FileIndexEntry],
    output_dir: &Path,
    on_event: &dyn Fn(RestoreEvent),
) -> Result<u64> {
    let mut restored_count = 0u64;
    for entry in files {
        let safe_rel = validate_safe_extract_path(Path::new(&entry.relative_path))?;
        let target_path = output_dir.join(&safe_rel);
        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let res: Result<u64> = (|| {
            let mut out_file = HashingWriter::new(File::create(&target_path)?);
            let bytes = read_and_decode_v2_entry(decryptor, entry, &mut out_file)?;
            out_file.flush()?;
            verify_decoded_file(entry, bytes, &out_file.finalize_hex())?;
            Ok(bytes)
        })();

        match res {
            Ok(bytes) => {
                restored_count += 1;
                on_event(RestoreEvent::FileRestored {
                    relative_path: entry.relative_path.clone(),
                    bytes,
                });
            }
            Err(err) => {
                let _ = fs::remove_file(&target_path);
                return Err(err);
            }
        }
    }
    Ok(restored_count)
}

fn read_and_decode_v2_entry<R: Read, W: Write>(
    decryptor: &mut R,
    entry: &FileIndexEntry,
    out: &mut W,
) -> Result<u64> {
    if entry.stored_size == 0 {
        return Ok(0);
    }
    let mut limited = decryptor.take(entry.stored_size);
    let written = match entry.compression {
        CompressionMode::None => io::copy(&mut limited, out)?,
        CompressionMode::Zstd => {
            let mut decoder = zstd::stream::read::Decoder::new(&mut limited)?;
            io::copy(&mut decoder, out)?
        }
    };
    if limited.limit() > 0 {
        // Drain any remaining zstd trailing bytes so sequential cursor stays aligned for the next file.
        io::copy(&mut limited, &mut io::sink())?;
    }
    Ok(written)
}

fn verify_decoded_file(
    entry: &FileIndexEntry,
    actual_size: u64,
    actual_sha256_hex: &str,
) -> Result<()> {
    if actual_size != entry.original_size {
        return Err(VaultError::IntegrityMismatch {
            chunk_index: entry.start_chunk,
            details: format!(
                "file '{}' size mismatch: decoded {} bytes, manifest expects {}",
                entry.relative_path, actual_size, entry.original_size
            ),
        });
    }
    if actual_sha256_hex != entry.sha256_hex {
        return Err(VaultError::IntegrityMismatch {
            chunk_index: entry.start_chunk,
            details: format!(
                "file '{}' SHA-256 mismatch: computed {}, manifest expects {}",
                entry.relative_path, actual_sha256_hex, entry.sha256_hex
            ),
        });
    }
    Ok(())
}

struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
}

impl<W: Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
        }
    }

    fn finalize_hex(self) -> String {
        hex::encode(self.hasher.finalize())
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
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
    filters: &[String],
    on_event: &dyn Fn(RestoreEvent),
) -> Result<u64> {
    let mut archive = tar::Archive::new(reader);
    let mut files_restored = 0u64;

    for entry in archive.entries()? {
        let mut entry = entry?;
        let raw_path = entry.path()?.into_owned();
        let safe_rel = validate_safe_extract_path(&raw_path)?;
        let rel_str = safe_rel.to_string_lossy().replace('\\', "/");

        let entry_type = entry.header().entry_type();
        if entry_type.is_dir() {
            if filters.is_empty() {
                fs::create_dir_all(output_dir.join(&safe_rel))?;
            }
        } else if entry_type.is_file() {
            if matches_any_filter(&rel_str, filters) {
                let target_path = output_dir.join(&safe_rel);
                if let Some(parent) = target_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut out_file = File::create(&target_path)?;
                let bytes = io::copy(&mut entry, &mut out_file)?;
                files_restored += 1;
                on_event(RestoreEvent::FileRestored {
                    relative_path: rel_str,
                    bytes,
                });
            } else {
                io::copy(&mut entry, &mut io::sink())?;
            }
        } else if entry_type.is_symlink() || entry_type.is_hard_link() {
            return Err(VaultError::UnsafePath(format!(
                "refusing to extract link entry: {}",
                safe_rel.display()
            )));
        }
    }

    let mut reader = archive.into_inner();
    io::copy(&mut reader, &mut io::sink())?;

    Ok(files_restored)
}
