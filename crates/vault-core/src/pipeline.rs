use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use chrono::Utc;
use sha2::{Digest, Sha256};
use walkdir::WalkDir;
use zeroize::Zeroizing;

use crate::crypto::{
    random_16_bytes, seal_manifest_for_format, ChunkSink, ChunkUploadWriter, ChunkedEncryptor,
    EncryptorProgress, MasterKey, StreamCursor,
};
use crate::error::{Result, VaultError};
use crate::format::{
    BackupFormat, BackupMetadata, ChunkRecord, CompressionMode, FileIndexEntry, KdfParams,
    VaultManifest, DEFAULT_CHUNK_SIZE_BYTES, MANIFEST_FILENAME, MIN_CHUNK_SIZE_BYTES,
};

/// Where the encrypted `manifest.vdrv.json` (containing the Argon2id salt and file/chunk index) is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestDelivery {
    /// Upload/write the manifest only to the destination sink (e.g. Google Drive).
    SinkOnly,
    /// Save the manifest ONLY to the given local file path; never upload it to Google Drive.
    LocalOnly(PathBuf),
    /// Upload/write the manifest to the destination sink AND save a local copy at the given path.
    SinkAndLocal(PathBuf),
}

/// Configuration for a streaming encrypted folder backup.
#[derive(Clone)]
pub struct BackupConfig {
    pub source_dir: PathBuf,
    pub passphrase: Zeroizing<String>,
    pub backup_name: String,
    pub chunk_size_limit: u64,
    pub compression: CompressionMode,
    pub zstd_level: i32,
    pub format: BackupFormat,
    pub manifest_delivery: ManifestDelivery,
    /// Optional KDF overrides (mainly for fast unit tests; `None` uses strong production defaults).
    pub kdf_override: Option<(u32, u32, u32)>,
}

impl BackupConfig {
    pub fn new(source_dir: PathBuf, passphrase: String) -> Self {
        let folder_name = source_dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("backup")
            .to_string();
        let timestamp = Utc::now().format("%Y%m%d_%H%M%S");
        Self {
            source_dir,
            passphrase: Zeroizing::new(passphrase),
            backup_name: format!("{folder_name}_{timestamp}"),
            chunk_size_limit: DEFAULT_CHUNK_SIZE_BYTES,
            compression: CompressionMode::Zstd,
            zstd_level: 3,
            format: BackupFormat::V2RandomAccess,
            manifest_delivery: ManifestDelivery::SinkOnly,
            kdf_override: None,
        }
    }
}

/// Summary statistics from scanning a source folder.
#[derive(Debug, Clone, Copy, Default)]
pub struct FolderScan {
    pub total_files: u64,
    pub total_bytes: u64,
}

/// Progress events emitted during a streaming backup.
#[derive(Debug, Clone)]
pub enum PipelineEvent {
    DerivingKey,
    ScanningFolder,
    ScanComplete(FolderScan),
    ReadingFile {
        relative_path: String,
        files_done: u64,
        total_files: u64,
        source_bytes_read: u64,
        total_source_bytes: u64,
    },
    ChunkStarted {
        chunk_index: u32,
        filename: String,
    },
    ChunkProgress {
        chunk_index: u32,
        chunk_bytes_written: u64,
        chunk_size_limit: u64,
        total_encrypted_bytes: u64,
    },
    ChunkCompleted {
        record: ChunkRecord,
    },
    UploadingManifest,
    SavingLocalManifest {
        path: PathBuf,
    },
    Completed {
        manifest: VaultManifest,
        metadata: BackupMetadata,
        manifest_remote_id: Option<String>,
        local_manifest_path: Option<PathBuf>,
    },
}

/// Result returned when `run_backup` finishes cleanly.
pub struct BackupResult<S> {
    pub sink: S,
    pub manifest: VaultManifest,
    pub metadata: BackupMetadata,
    pub manifest_remote_id: Option<String>,
    pub local_manifest_path: Option<PathBuf>,
}

/// Scan a directory recursively (without following symlinks) to estimate file count & byte total.
pub fn scan_folder(source_dir: &Path, cancel: &AtomicBool) -> Result<FolderScan> {
    if !source_dir.is_dir() {
        return Err(VaultError::InvalidConfig(format!(
            "source path is not a directory: {}",
            source_dir.display()
        )));
    }
    let mut scan = FolderScan::default();
    for entry in WalkDir::new(source_dir).follow_links(false) {
        if cancel.load(Ordering::Relaxed) {
            return Err(VaultError::Cancelled);
        }
        let entry = entry.map_err(|e| VaultError::Io(io::Error::other(e.to_string())))?;
        if entry.file_type().is_file() {
            scan.total_files += 1;
            if let Ok(meta) = entry.metadata() {
                scan.total_bytes += meta.len();
            }
        }
    }
    Ok(scan)
}

/// Execute a full on-the-fly streaming backup:
/// - **v2 (default):** per-file independent payloads (+ optional per-file Zstd) -> `ChunkedEncryptor` (AES-256-GCM) -> `ChunkSink`, recording exact random-access chunk/frame offsets in the encrypted manifest.
/// - **v1 (legacy):** monolithic `tar` -> optional `zstd` -> `ChunkedEncryptor` -> `ChunkSink`.
///
/// Zero temporary archive or chunk files are written to disk.
pub fn run_backup<S, F>(
    config: &BackupConfig,
    sink: S,
    cancel: Arc<AtomicBool>,
    progress: F,
) -> Result<BackupResult<S>>
where
    S: ChunkSink,
    F: Fn(PipelineEvent) + Send + Sync + 'static,
{
    if !config.source_dir.is_dir() {
        return Err(VaultError::InvalidConfig(format!(
            "source path is not a directory: {}",
            config.source_dir.display()
        )));
    }
    if config.passphrase.is_empty() {
        return Err(VaultError::InvalidConfig(
            "passphrase must not be empty".to_string(),
        ));
    }
    if config.chunk_size_limit < MIN_CHUNK_SIZE_BYTES {
        return Err(VaultError::InvalidConfig(format!(
            "chunk size must be at least {MIN_CHUNK_SIZE_BYTES} bytes"
        )));
    }

    let progress = Arc::new(progress);

    // 1. Scan source folder for progress metrics.
    progress(PipelineEvent::ScanningFolder);
    let scan = scan_folder(&config.source_dir, &cancel)?;
    progress(PipelineEvent::ScanComplete(scan));

    // 2. Generate random salt & backup_id and derive Argon2id master key.
    progress(PipelineEvent::DerivingKey);
    if cancel.load(Ordering::Relaxed) {
        return Err(VaultError::Cancelled);
    }
    let salt = random_16_bytes();
    let backup_id = random_16_bytes();
    let kdf = match config.kdf_override {
        Some((m, t, p)) => KdfParams::new_custom(&salt, m, t, p),
        None => KdfParams::new_default(&salt),
    };
    let master_key = MasterKey::derive(&config.passphrase, &kdf)?;

    // 3. Construct streaming chunked encryptor wired directly to the sink.
    let progress_for_enc = Arc::clone(&progress);
    let enc_cb = Arc::new(move |ev: EncryptorProgress| match ev {
        EncryptorProgress::ChunkStarted {
            chunk_index,
            filename,
        } => progress_for_enc(PipelineEvent::ChunkStarted {
            chunk_index,
            filename,
        }),
        EncryptorProgress::ChunkProgress {
            chunk_index,
            chunk_bytes_written,
            chunk_size_limit,
            total_encrypted_bytes,
        } => progress_for_enc(PipelineEvent::ChunkProgress {
            chunk_index,
            chunk_bytes_written,
            chunk_size_limit,
            total_encrypted_bytes,
        }),
        EncryptorProgress::ChunkCompleted { record } => {
            progress_for_enc(PipelineEvent::ChunkCompleted { record })
        }
    });

    let mut encryptor = ChunkedEncryptor::new_with_version(
        config.format.chunk_version(),
        master_key.clone(),
        backup_id,
        config.compression,
        config.chunk_size_limit,
        sink,
        Arc::clone(&cancel),
        Some(enc_cb),
    )?;

    // 4. Stream source directory according to selected format (v2 indexed random-access vs legacy v1 tar).
    let (encryptor, files_written, source_bytes_written, directories, file_index) =
        match config.format {
            BackupFormat::V2RandomAccess => {
                let (files_written, source_bytes_written, directories, file_index) =
                    stream_directory_indexed_v2(
                        &config.source_dir,
                        &mut encryptor,
                        config.compression,
                        config.zstd_level,
                        scan,
                        &cancel,
                        &*progress,
                    )?;
                (
                    encryptor,
                    files_written,
                    source_bytes_written,
                    directories,
                    file_index,
                )
            }
            BackupFormat::V1TarStream => {
                let (encryptor, files_written, source_bytes_written) = match config.compression {
                    CompressionMode::None => {
                        let mut tar_builder = tar::Builder::new(encryptor);
                        tar_builder.follow_symlinks(false);
                        let (files_written, source_bytes_written) = stream_directory_into_tar(
                            &config.source_dir,
                            &mut tar_builder,
                            scan,
                            &cancel,
                            &*progress,
                        )?;
                        let encryptor =
                            tar_builder.into_inner().map_err(map_io_or_cancel(&cancel))?;
                        (encryptor, files_written, source_bytes_written)
                    }
                    CompressionMode::Zstd => {
                        let zstd_enc =
                            zstd::stream::write::Encoder::new(encryptor, config.zstd_level)
                                .map_err(VaultError::Io)?;
                        let mut tar_builder = tar::Builder::new(zstd_enc);
                        tar_builder.follow_symlinks(false);
                        let (files_written, source_bytes_written) = stream_directory_into_tar(
                            &config.source_dir,
                            &mut tar_builder,
                            scan,
                            &cancel,
                            &*progress,
                        )?;
                        let zstd_enc =
                            tar_builder.into_inner().map_err(map_io_or_cancel(&cancel))?;
                        let encryptor = zstd_enc.finish().map_err(map_io_or_cancel(&cancel))?;
                        (encryptor, files_written, source_bytes_written)
                    }
                };
                (
                    encryptor,
                    files_written,
                    source_bytes_written,
                    Vec::new(),
                    Vec::new(),
                )
            }
        };

    // 5. Finalize the final authenticated frame & chunk.
    let mut summary = encryptor.finish()?;

    // 6. Build and AEAD-encrypt the manifest, then deliver it according to `manifest_delivery`.
    let source_folder_name = config
        .source_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("folder")
        .to_string();

    let metadata = BackupMetadata {
        source_folder_name,
        backup_name: config.backup_name.clone(),
        created_at_utc: Utc::now(),
        total_source_files: files_written,
        total_source_bytes: source_bytes_written,
        total_archive_bytes: summary.total_archive_bytes,
        total_encrypted_bytes: summary.total_encrypted_bytes,
        chunks: summary.chunks,
        directories,
        files: file_index,
    };

    let manifest = seal_manifest_for_format(
        config.format,
        &master_key,
        backup_id,
        kdf,
        config.compression,
        config.chunk_size_limit,
        &metadata,
    )?;

    let manifest_json = serde_json::to_vec_pretty(&manifest)?;
    let mut manifest_remote_id = None;
    let mut local_manifest_path = None;

    match &config.manifest_delivery {
        ManifestDelivery::SinkOnly => {
            progress(PipelineEvent::UploadingManifest);
            manifest_remote_id = summary
                .sink
                .write_manifest(MANIFEST_FILENAME, &manifest_json)?;
        }
        ManifestDelivery::LocalOnly(path) => {
            progress(PipelineEvent::SavingLocalManifest { path: path.clone() });
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            fs::write(path, &manifest_json)?;
            local_manifest_path = Some(path.clone());
        }
        ManifestDelivery::SinkAndLocal(path) => {
            progress(PipelineEvent::UploadingManifest);
            manifest_remote_id = summary
                .sink
                .write_manifest(MANIFEST_FILENAME, &manifest_json)?;
            progress(PipelineEvent::SavingLocalManifest { path: path.clone() });
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            fs::write(path, &manifest_json)?;
            local_manifest_path = Some(path.clone());
        }
    }

    progress(PipelineEvent::Completed {
        manifest: manifest.clone(),
        metadata: metadata.clone(),
        manifest_remote_id: manifest_remote_id.clone(),
        local_manifest_path: local_manifest_path.clone(),
    });

    Ok(BackupResult {
        sink: summary.sink,
        manifest,
        metadata,
        manifest_remote_id,
        local_manifest_path,
    })
}

fn map_io_or_cancel(cancel: &AtomicBool) -> impl Fn(io::Error) -> VaultError + '_ {
    move |e| {
        if cancel.load(Ordering::Relaxed) || e.kind() == io::ErrorKind::Interrupted {
            VaultError::Cancelled
        } else {
            VaultError::Io(e)
        }
    }
}

/// Normalize a relative path into forward-slash safe relative components.
fn sanitize_relative_path(rel: &Path) -> Option<PathBuf> {
    let mut clean = PathBuf::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if clean.as_os_str().is_empty() {
        None
    } else {
        Some(clean)
    }
}

/// Reader wrapper that tracks bytes read and checks cancellation on every chunk read.
struct CancellableReader<'a, R> {
    inner: R,
    cancel: &'a AtomicBool,
    bytes_read: &'a mut u64,
}

impl<'a, R: Read> Read for CancellableReader<'a, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
        }
        let n = self.inner.read(buf)?;
        *self.bytes_read += n as u64;
        Ok(n)
    }
}

/// Reader wrapper for v2 that simultaneously hashes the original uncompressed file bytes with SHA-256,
/// tracks total source bytes read, and enforces immediate cancellation.
struct HashingCancellableReader<'a, R> {
    inner: R,
    cancel: &'a AtomicBool,
    bytes_read: &'a mut u64,
    file_bytes: u64,
    hasher: Sha256,
}

impl<'a, R: Read> Read for HashingCancellableReader<'a, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
        }
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.file_bytes += n as u64;
            *self.bytes_read += n as u64;
        }
        Ok(n)
    }
}

/// Writer wrapper for v2 that captures the exact `StreamCursor` of the very first byte written
/// for a file, tracks `end_chunk`, and counts exact stored payload bytes.
struct TrackedFileWriter<'a, S: ChunkSink> {
    encryptor: &'a mut ChunkedEncryptor<S>,
    start_cursor: Option<StreamCursor>,
    end_chunk: u32,
    stored_size: u64,
}

impl<'a, S: ChunkSink> Write for TrackedFileWriter<'a, S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.start_cursor.is_none() {
            let cursor = self
                .encryptor
                .prepare_next_write_cursor()
                .map_err(|e| match e {
                    VaultError::Cancelled => io::Error::new(io::ErrorKind::Interrupted, "cancelled"),
                    other => io::Error::other(other.to_string()),
                })?;
            self.start_cursor = Some(cursor);
        }
        self.encryptor.write_all(buf)?;
        self.end_chunk = self.encryptor.active_chunk_index();
        self.stored_size += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.encryptor.flush()
    }
}

const EMPTY_SHA256_HEX: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Minimum file size (bytes) worth running through Zstd; tiny files incur frame overhead for ~0 savings.
const MIN_ZSTD_COMPRESS_BYTES: u64 = 256;

/// Well-known already-compressed file extensions where Zstd spends CPU for ~0% size reduction.
const INCOMPRESSIBLE_EXTENSIONS: &[&str] = &[
    // Video
    "mp4", "m4v", "mkv", "webm", "mov", "avi", "flv", "wmv", "ts", "m2ts", "hevc", "h264", "h265",
    // Audio
    "mp3", "aac", "m4a", "ogg", "opus", "flac", "wma",
    // Compressed images
    "jpg", "jpeg", "png", "webp", "avif", "heic", "heif", "gif", "jxl",
    // Archives, installers & compressed containers
    "zip", "7z", "rar", "gz", "tgz", "bz2", "xz", "zst", "zstd", "lz4", "br", "cab", "iso", "dmg",
    "apk", "ipa", "jar", "whl", "deb", "rpm", "msi",
    // Compressed office/ebook ZIP containers
    "docx", "xlsx", "pptx", "odt", "ods", "odp", "epub",
];

/// Returns true if Zstd should be skipped for this file (stored uncompressed per-file in v2).
pub fn should_skip_zstd(path: &Path, file_len: u64) -> bool {
    if file_len < MIN_ZSTD_COMPRESS_BYTES {
        return true;
    }
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    INCOMPRESSIBLE_EXTENSIONS
        .iter()
        .any(|known| ext.eq_ignore_ascii_case(known))
}

fn compress_reader_reusable<R: Read, W: Write>(
    encoder: &mut zstd::stream::raw::Encoder<'static>,
    reader: &mut R,
    writer: &mut W,
    in_buf: &mut [u8],
    out_buf: &mut [u8],
) -> io::Result<()> {
    use zstd::stream::raw::{InBuffer, Operation, OutBuffer};

    // Reset session-only state: clears all prior file history while reusing allocated hash/window tables.
    encoder.reinit()?;

    loop {
        let n = reader.read(in_buf)?;
        if n == 0 {
            break;
        }
        let mut input = InBuffer::around(&in_buf[..n]);
        while input.pos() < n {
            let written = {
                let mut output = OutBuffer::around(out_buf);
                encoder.run(&mut input, &mut output)?;
                output.pos()
            };
            if written > 0 {
                writer.write_all(&out_buf[..written])?;
            }
        }
    }

    loop {
        let (remaining, written) = {
            let mut output = OutBuffer::around(out_buf);
            let rem = encoder.finish(&mut output, true)?;
            (rem, output.pos())
        };
        if written > 0 {
            writer.write_all(&out_buf[..written])?;
        }
        if remaining == 0 {
            break;
        }
    }

    Ok(())
}

fn copy_with_buf<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    buf: &mut [u8],
) -> io::Result<()> {
    loop {
        let n = reader.read(buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
    }
    Ok(())
}

fn stream_directory_indexed_v2<S: ChunkSink>(
    source_dir: &Path,
    encryptor: &mut ChunkedEncryptor<S>,
    compression: CompressionMode,
    zstd_level: i32,
    scan: FolderScan,
    cancel: &AtomicBool,
    progress: &(dyn Fn(PipelineEvent) + Send + Sync),
) -> Result<(u64, u64, Vec<String>, Vec<FileIndexEntry>)> {
    let mut files_done: u64 = 0;
    let mut source_bytes_read: u64 = 0;
    let mut directories: Vec<String> = Vec::new();
    let mut file_index: Vec<FileIndexEntry> = Vec::new();

    // Allocate reusable Zstd context and I/O scratch buffers once for the entire backup.
    let mut reusable_zstd = match compression {
        CompressionMode::Zstd => Some(
            zstd::stream::raw::Encoder::new(zstd_level).map_err(VaultError::Io)?,
        ),
        CompressionMode::None => None,
    };
    let mut in_buf = vec![0u8; 128 * 1024];
    let mut out_buf = vec![0u8; 128 * 1024];

    let walker = WalkDir::new(source_dir)
        .follow_links(false)
        .sort_by_file_name();

    for entry in walker {
        if cancel.load(Ordering::Relaxed) {
            return Err(VaultError::Cancelled);
        }
        let entry = entry.map_err(|e| VaultError::Io(io::Error::other(e.to_string())))?;
        let full_path = entry.path();
        let rel = match full_path.strip_prefix(source_dir) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let Some(clean_rel) = sanitize_relative_path(rel) else {
            continue;
        };
        let rel_display = clean_rel.to_string_lossy().replace('\\', "/");

        let file_type = entry.file_type();
        if file_type.is_dir() {
            directories.push(rel_display);
        } else if file_type.is_file() {
            let meta = fs::metadata(full_path)?;
            if meta.len() == 0 {
                file_index.push(FileIndexEntry {
                    relative_path: rel_display.clone(),
                    original_size: 0,
                    stored_size: 0,
                    sha256_hex: EMPTY_SHA256_HEX.to_string(),
                    compression: CompressionMode::None,
                    start_chunk: 0,
                    end_chunk: 0,
                    start_frame_index: 0,
                    start_frame_offset: 0,
                    offset_in_frame: 0,
                });
            } else {
                let effective_compression = match compression {
                    CompressionMode::None => CompressionMode::None,
                    CompressionMode::Zstd => {
                        if should_skip_zstd(full_path, meta.len()) {
                            CompressionMode::None
                        } else {
                            CompressionMode::Zstd
                        }
                    }
                };

                let file = File::open(full_path)?;
                let mut reader = HashingCancellableReader {
                    inner: file,
                    cancel,
                    bytes_read: &mut source_bytes_read,
                    file_bytes: 0,
                    hasher: Sha256::new(),
                };

                let mut tracked = TrackedFileWriter {
                    encryptor,
                    start_cursor: None,
                    end_chunk: 0,
                    stored_size: 0,
                };

                match effective_compression {
                    CompressionMode::None => {
                        copy_with_buf(&mut reader, &mut tracked, &mut in_buf)
                            .map_err(map_io_or_cancel(cancel))?;
                    }
                    CompressionMode::Zstd => {
                        let enc = reusable_zstd
                            .as_mut()
                            .expect("reusable Zstd encoder initialized when Zstd enabled");
                        compress_reader_reusable(
                            enc,
                            &mut reader,
                            &mut tracked,
                            &mut in_buf,
                            &mut out_buf,
                        )
                        .map_err(map_io_or_cancel(cancel))?;
                    }
                }

                let sha256_hex = hex::encode(reader.hasher.finalize());
                let original_size = reader.file_bytes;
                let stored_size = tracked.stored_size;
                let end_chunk = tracked.end_chunk;
                let cursor = tracked.start_cursor.unwrap_or(StreamCursor {
                    chunk_index: 0,
                    frame_index: 0,
                    frame_offset: 0,
                    offset_in_frame: 0,
                });

                file_index.push(FileIndexEntry {
                    relative_path: rel_display.clone(),
                    original_size,
                    stored_size,
                    sha256_hex,
                    compression: effective_compression,
                    start_chunk: cursor.chunk_index,
                    end_chunk,
                    start_frame_index: cursor.frame_index,
                    start_frame_offset: cursor.frame_offset,
                    offset_in_frame: cursor.offset_in_frame,
                });
            }

            files_done += 1;
            progress(PipelineEvent::ReadingFile {
                relative_path: rel_display,
                files_done,
                total_files: scan.total_files,
                source_bytes_read,
                total_source_bytes: scan.total_bytes,
            });
        }
    }

    Ok((files_done, source_bytes_read, directories, file_index))
}

fn stream_directory_into_tar<W: Write>(
    source_dir: &Path,
    tar_builder: &mut tar::Builder<W>,
    scan: FolderScan,
    cancel: &AtomicBool,
    progress: &(dyn Fn(PipelineEvent) + Send + Sync),
) -> Result<(u64, u64)> {
    let mut files_done: u64 = 0;
    let mut source_bytes_read: u64 = 0;

    let walker = WalkDir::new(source_dir)
        .follow_links(false)
        .sort_by_file_name();

    for entry in walker {
        if cancel.load(Ordering::Relaxed) {
            return Err(VaultError::Cancelled);
        }
        let entry = entry.map_err(|e| VaultError::Io(io::Error::other(e.to_string())))?;
        let full_path = entry.path();
        let rel = match full_path.strip_prefix(source_dir) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let Some(clean_rel) = sanitize_relative_path(rel) else {
            continue;
        };

        let file_type = entry.file_type();
        if file_type.is_dir() {
            tar_builder
                .append_dir(&clean_rel, full_path)
                .map_err(map_io_or_cancel(cancel))?;
        } else if file_type.is_file() {
            let meta = fs::metadata(full_path)?;
            let mut header = tar::Header::new_gnu();
            header.set_metadata(&meta);
            header.set_size(meta.len());
            header.set_cksum();

            let file = File::open(full_path)?;
            let mut reader = CancellableReader {
                inner: file,
                cancel,
                bytes_read: &mut source_bytes_read,
            };

            let rel_display = clean_rel.to_string_lossy().replace('\\', "/");
            tar_builder
                .append_data(&mut header, &clean_rel, &mut reader)
                .map_err(map_io_or_cancel(cancel))?;

            files_done += 1;
            progress(PipelineEvent::ReadingFile {
                relative_path: rel_display,
                files_done,
                total_files: scan.total_files,
                source_bytes_read,
                total_source_bytes: scan.total_bytes,
            });
        }
    }

    Ok((files_done, source_bytes_read))
}

/// Simple local-directory `ChunkSink` useful for offline backups and integration tests.
pub struct LocalDirSink {
    output_dir: PathBuf,
}

impl LocalDirSink {
    pub fn new(output_dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&output_dir)?;
        Ok(Self { output_dir })
    }

    pub fn output_dir(&self) -> &Path {
        &self.output_dir
    }
}

pub struct LocalChunkWriter {
    writer: BufWriter<File>,
}

impl ChunkUploadWriter for LocalChunkWriter {
    fn write_encrypted(&mut self, data: &[u8]) -> Result<()> {
        self.writer.write_all(data)?;
        Ok(())
    }

    fn finish(mut self) -> Result<Option<String>> {
        self.writer.flush()?;
        Ok(None)
    }
}

impl ChunkSink for LocalDirSink {
    type ChunkWriter = LocalChunkWriter;

    fn begin_chunk(&mut self, _chunk_index: u32, filename: &str) -> Result<Self::ChunkWriter> {
        let path = self.output_dir.join(filename);
        let file = File::create(path)?;
        Ok(LocalChunkWriter {
            writer: BufWriter::with_capacity(256 * 1024, file),
        })
    }

    fn write_manifest(&mut self, filename: &str, manifest_json: &[u8]) -> Result<Option<String>> {
        let path = self.output_dir.join(filename);
        fs::write(path, manifest_json)?;
        Ok(None)
    }
}
