pub mod crypto;
pub mod error;
pub mod format;
pub mod pipeline;
pub mod restore;

pub use crypto::{
    open_manifest, seal_manifest, ChunkSink, ChunkSource, ChunkUploadWriter, ChunkedDecryptor,
    ChunkedEncryptor, EncryptorProgress, MasterKey,
};
pub use error::{Result, VaultError};
pub use format::{
    chunk_filename, BackupMetadata, ChunkHeader, ChunkRecord, CompressionMode, KdfParams,
    VaultManifest, DEFAULT_CHUNK_SIZE_BYTES, MANIFEST_FILENAME, MIN_CHUNK_SIZE_BYTES,
};
pub use pipeline::{
    run_backup, scan_folder, BackupConfig, BackupResult, FolderScan, LocalDirSink,
    ManifestDelivery, PipelineEvent,
};
pub use restore::{
    inspect_backup, inspect_backup_with_manifest, read_manifest, read_manifest_file,
    restore_backup, restore_backup_with_manifest, verify_backup, verify_backup_with_manifest,
    LocalDirSource, RestoreEvent,
};
