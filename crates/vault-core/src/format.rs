use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};

/// 8-byte magic header identifying a VaultDrive v1 encrypted chunk (tar stream).
pub const CHUNK_MAGIC: [u8; 8] = *b"VDRV0001";

/// 8-byte magic header identifying a VaultDrive v2 encrypted chunk (random-access indexed files).
pub const CHUNK_MAGIC_V2: [u8; 8] = *b"VDRV0002";

/// Legacy v1 binary wire format version.
pub const FORMAT_VERSION: u8 = 1;

/// Current v2 random-access binary wire format version.
pub const FORMAT_VERSION_V2: u8 = 2;

/// Legacy v1 manifest format identifier string.
pub const MANIFEST_FORMAT_ID: &str = "vaultdrive-v1";

/// Current v2 random-access manifest format identifier string.
pub const MANIFEST_FORMAT_ID_V2: &str = "vaultdrive-v2";

/// Manifest file name stored alongside encrypted chunks.
pub const MANIFEST_FILENAME: &str = "manifest.vdrv.json";

/// Default maximum ciphertext chunk size: 500 MiB (524,288,000 bytes).
pub const DEFAULT_CHUNK_SIZE_BYTES: u64 = 500 * 1024 * 1024;

/// Minimum allowed chunk size (1 MiB) so headers and frames always fit cleanly.
pub const MIN_CHUNK_SIZE_BYTES: u64 = 1024 * 1024;

/// Maximum plaintext payload per authenticated AES-256-GCM frame (1 MiB).
pub const FRAME_PLAINTEXT_SIZE: usize = 1024 * 1024;

/// AES-256-GCM authentication tag size in bytes.
pub const AES_GCM_TAG_LEN: usize = 16;

/// Per-frame header size: 4-byte BE plaintext length + 1-byte frame flags.
pub const FRAME_HEADER_LEN: usize = 5;

/// Total per-frame overhead (header + GCM tag).
pub const FRAME_OVERHEAD: usize = FRAME_HEADER_LEN + AES_GCM_TAG_LEN;

/// Fixed chunk header length in bytes.
pub const CHUNK_HEADER_LEN: usize = 32;

/// Chunk header flag: payload stream uses Zstd compression (monolithic in v1, per-file in v2).
pub const CHUNK_FLAG_ZSTD: u8 = 0x01;

/// Frame flag: normal interior frame.
pub const FRAME_FLAG_NORMAL: u8 = 0x00;

/// Frame flag: final authenticated frame of the current chunk (more chunks follow).
pub const FRAME_FLAG_END_OF_CHUNK: u8 = 0x01;

/// Frame flag: final authenticated frame of the entire backup stream.
pub const FRAME_FLAG_END_OF_STREAM: u8 = 0x02;

/// VaultDrive archive format version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupFormat {
    /// v1: monolithic tar stream (+ optional monolithic Zstd) sliced into encrypted chunks.
    V1TarStream,
    /// v2: per-file independent payloads with encrypted manifest byte/frame index for single-chunk random access.
    V2RandomAccess,
}

impl BackupFormat {
    pub fn chunk_version(self) -> u8 {
        match self {
            BackupFormat::V1TarStream => FORMAT_VERSION,
            BackupFormat::V2RandomAccess => FORMAT_VERSION_V2,
        }
    }

    pub fn manifest_format_id(self) -> &'static str {
        match self {
            BackupFormat::V1TarStream => MANIFEST_FORMAT_ID,
            BackupFormat::V2RandomAccess => MANIFEST_FORMAT_ID_V2,
        }
    }

    pub fn from_manifest_id(id: &str) -> Result<Self> {
        match id {
            MANIFEST_FORMAT_ID => Ok(BackupFormat::V1TarStream),
            MANIFEST_FORMAT_ID_V2 => Ok(BackupFormat::V2RandomAccess),
            other => Err(VaultError::InvalidFormat(format!(
                "unsupported manifest format: {other}"
            ))),
        }
    }
}

/// Supported compression modes for archived payloads prior to encryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CompressionMode {
    None,
    Zstd,
}

impl CompressionMode {
    pub fn chunk_flags(self) -> u8 {
        match self {
            CompressionMode::None => 0,
            CompressionMode::Zstd => CHUNK_FLAG_ZSTD,
        }
    }

    pub fn from_chunk_flags(flags: u8) -> Result<Self> {
        match flags {
            0 => Ok(CompressionMode::None),
            CHUNK_FLAG_ZSTD => Ok(CompressionMode::Zstd),
            other => Err(VaultError::InvalidFormat(format!(
                "unknown chunk flags: 0x{other:02x}"
            ))),
        }
    }
}

/// Argon2id key derivation parameters stored in the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub algorithm: String,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub salt_b64: String,
}

impl KdfParams {
    /// Production-grade Argon2id defaults: 64 MiB RAM, 3 iterations, 4 lanes.
    pub const DEFAULT_MEMORY_KIB: u32 = 65_536;
    pub const DEFAULT_ITERATIONS: u32 = 3;
    pub const DEFAULT_PARALLELISM: u32 = 4;

    pub fn new_default(salt: &[u8; 16]) -> Self {
        use base64::Engine as _;
        Self {
            algorithm: "Argon2id".to_string(),
            memory_kib: Self::DEFAULT_MEMORY_KIB,
            iterations: Self::DEFAULT_ITERATIONS,
            parallelism: Self::DEFAULT_PARALLELISM,
            salt_b64: base64::engine::general_purpose::STANDARD.encode(salt),
        }
    }

    pub fn new_custom(salt: &[u8; 16], memory_kib: u32, iterations: u32, parallelism: u32) -> Self {
        use base64::Engine as _;
        Self {
            algorithm: "Argon2id".to_string(),
            memory_kib,
            iterations,
            parallelism,
            salt_b64: base64::engine::general_purpose::STANDARD.encode(salt),
        }
    }

    pub fn decode_salt(&self) -> Result<[u8; 16]> {
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::STANDARD.decode(&self.salt_b64)?;
        bytes.try_into().map_err(|_| {
            VaultError::InvalidFormat("KDF salt must be exactly 16 bytes".to_string())
        })
    }
}

/// Fixed 32-byte header at the start of every encrypted chunk file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkHeader {
    pub version: u8,
    pub flags: u8,
    pub backup_id: [u8; 16],
    pub chunk_index: u32,
}

impl ChunkHeader {
    pub fn new(compression: CompressionMode, backup_id: [u8; 16], chunk_index: u32) -> Self {
        Self::new_with_version(FORMAT_VERSION, compression, backup_id, chunk_index)
    }

    pub fn new_with_version(
        version: u8,
        compression: CompressionMode,
        backup_id: [u8; 16],
        chunk_index: u32,
    ) -> Self {
        Self {
            version,
            flags: compression.chunk_flags(),
            backup_id,
            chunk_index,
        }
    }

    pub fn magic(&self) -> [u8; 8] {
        match self.version {
            FORMAT_VERSION => CHUNK_MAGIC,
            FORMAT_VERSION_V2 => CHUNK_MAGIC_V2,
            _ => CHUNK_MAGIC,
        }
    }

    pub fn to_bytes(&self) -> [u8; CHUNK_HEADER_LEN] {
        let mut buf = [0u8; CHUNK_HEADER_LEN];
        buf[0..8].copy_from_slice(&self.magic());
        buf[8] = self.version;
        buf[9] = self.flags;
        buf[10..12].copy_from_slice(&[0u8; 2]);
        buf[12..28].copy_from_slice(&self.backup_id);
        buf[28..32].copy_from_slice(&self.chunk_index.to_be_bytes());
        buf
    }

    pub fn from_bytes(buf: &[u8; CHUNK_HEADER_LEN]) -> Result<Self> {
        let version = buf[8];
        let expected_magic = match version {
            FORMAT_VERSION => CHUNK_MAGIC,
            FORMAT_VERSION_V2 => CHUNK_MAGIC_V2,
            other => {
                return Err(VaultError::InvalidFormat(format!(
                    "unsupported chunk format version: {other}"
                )));
            }
        };
        if buf[0..8] != expected_magic {
            return Err(VaultError::InvalidFormat(
                "chunk header magic mismatch (not a valid VaultDrive chunk)".to_string(),
            ));
        }
        let flags = buf[9];
        let _ = CompressionMode::from_chunk_flags(flags)?;
        if buf[10..12] != [0u8, 0u8] {
            return Err(VaultError::InvalidFormat(
                "non-zero reserved bytes in chunk header".to_string(),
            ));
        }
        let mut backup_id = [0u8; 16];
        backup_id.copy_from_slice(&buf[12..28]);
        let chunk_index = u32::from_be_bytes([buf[28], buf[29], buf[30], buf[31]]);
        Ok(Self {
            version,
            flags,
            backup_id,
            chunk_index,
        })
    }

    pub fn compression(&self) -> Result<CompressionMode> {
        CompressionMode::from_chunk_flags(self.flags)
    }
}

/// Format a deterministic chunk filename (1-based for human readability).
pub fn chunk_filename(chunk_index: u32) -> String {
    format!("chunk_{:06}.vdrv", chunk_index + 1)
}

/// Outer manifest stored as `manifest.vdrv.json`. Contains no sensitive file/folder names.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultManifest {
    pub format: String,
    pub backup_id: String,
    pub cipher: String,
    pub kdf: KdfParams,
    pub compression: CompressionMode,
    pub chunk_size_limit: u64,
    pub chunk_count: u32,
    pub encrypted_metadata_nonce_b64: String,
    pub encrypted_metadata_b64: String,
}

impl VaultManifest {
    pub fn backup_format(&self) -> Result<BackupFormat> {
        BackupFormat::from_manifest_id(&self.format)
    }

    pub fn decode_backup_id(&self) -> Result<[u8; 16]> {
        let bytes = hex::decode(&self.backup_id)?;
        bytes.try_into().map_err(|_| {
            VaultError::InvalidFormat("backup_id must be 16 bytes (32 hex chars)".to_string())
        })
    }

    /// Associated authenticated data binding outer manifest fields to the encrypted metadata.
    pub fn metadata_aad(
        backup_id: &[u8; 16],
        compression: CompressionMode,
        chunk_size_limit: u64,
        chunk_count: u32,
    ) -> Vec<u8> {
        Self::metadata_aad_for_format(
            BackupFormat::V1TarStream,
            backup_id,
            compression,
            chunk_size_limit,
            chunk_count,
        )
    }

    pub fn metadata_aad_for_format(
        format: BackupFormat,
        backup_id: &[u8; 16],
        compression: CompressionMode,
        chunk_size_limit: u64,
        chunk_count: u32,
    ) -> Vec<u8> {
        let prefix: &[u8] = match format {
            BackupFormat::V1TarStream => b"vaultdrive-v1-manifest|",
            BackupFormat::V2RandomAccess => b"vaultdrive-v2-manifest|",
        };
        let mut aad = Vec::with_capacity(64);
        aad.extend_from_slice(prefix);
        aad.extend_from_slice(backup_id);
        aad.push(compression.chunk_flags());
        aad.extend_from_slice(&chunk_size_limit.to_be_bytes());
        aad.extend_from_slice(&chunk_count.to_be_bytes());
        aad
    }
}

/// Metadata for a single uploaded encrypted chunk (stored encrypted inside the manifest).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkRecord {
    pub index: u32,
    pub filename: String,
    pub encrypted_bytes: u64,
    pub sha256_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drive_file_id: Option<String>,
}

/// Random-access file location entry stored encrypted inside v2 manifests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileIndexEntry {
    pub relative_path: String,
    pub original_size: u64,
    pub stored_size: u64,
    pub sha256_hex: String,
    pub compression: CompressionMode,
    pub start_chunk: u32,
    pub end_chunk: u32,
    pub start_frame_index: u64,
    pub start_frame_offset: u64,
    pub offset_in_frame: u32,
}

impl FileIndexEntry {
    /// Returns the minimal list of 0-based chunk indices needed to restore this single file.
    pub fn required_chunks(&self) -> Vec<u32> {
        if self.stored_size == 0 {
            Vec::new()
        } else {
            (self.start_chunk..=self.end_chunk).collect()
        }
    }

    /// Returns the human-readable chunk filenames needed to restore this single file.
    pub fn required_chunk_filenames(&self) -> Vec<String> {
        self.required_chunks()
            .into_iter()
            .map(chunk_filename)
            .collect()
    }
}

/// Sensitive backup metadata stored AEAD-encrypted inside `VaultManifest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupMetadata {
    pub source_folder_name: String,
    pub backup_name: String,
    pub created_at_utc: DateTime<Utc>,
    pub total_source_files: u64,
    pub total_source_bytes: u64,
    pub total_archive_bytes: u64,
    pub total_encrypted_bytes: u64,
    pub chunks: Vec<ChunkRecord>,
    /// Empty & populated directory paths (populated in `vaultdrive-v2`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub directories: Vec<String>,
    /// Per-file random-access offset & integrity index (populated in `vaultdrive-v2`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<FileIndexEntry>,
}
