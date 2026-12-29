pub mod crypto;
pub mod error;
pub mod format;
pub mod pipeline;
pub mod restore;

pub use crypto::{
    open_manifest, seal_manifest, seal_manifest_for_format, ChunkSink, ChunkSource,
    ChunkUploadWriter, ChunkedDecryptor, ChunkedEncryptor, EncryptorProgress, MasterKey,
    RandomAccessFileReader, StreamCursor,
};
pub use error::{Result, VaultError};
pub use format::{
    chunk_filename, BackupFormat, BackupMetadata, ChunkHeader, ChunkRecord, CompressionMode,
    FileIndexEntry, KdfParams, VaultManifest, DEFAULT_CHUNK_SIZE_BYTES, FORMAT_VERSION,
    FORMAT_VERSION_V2, MANIFEST_FILENAME, MANIFEST_FORMAT_ID, MANIFEST_FORMAT_ID_V2,
    MIN_CHUNK_SIZE_BYTES,
};
pub use pipeline::{
    run_backup, scan_folder, should_skip_zstd, AutoDeleteMode, BackupConfig, BackupResult,
    FolderScan, LocalDirSink, ManifestDelivery, PipelineEvent,
};
pub use restore::{
    inspect_backup, inspect_backup_with_manifest, list_backup_files, matches_any_filter,
    read_manifest, read_manifest_file, restore_backup, restore_backup_filtered,
    restore_backup_with_manifest, verify_backup, verify_backup_with_manifest, ListedFile,
    LocalDirSource, RestoreEvent,
};
