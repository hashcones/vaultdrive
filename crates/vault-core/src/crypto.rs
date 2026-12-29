use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{Result, VaultError};
use crate::format::{
    chunk_filename, BackupFormat, BackupMetadata, ChunkHeader, ChunkRecord, CompressionMode,
    FileIndexEntry, KdfParams, VaultManifest, AES_GCM_TAG_LEN, CHUNK_HEADER_LEN, FORMAT_VERSION,
    FORMAT_VERSION_V2, FRAME_FLAG_END_OF_CHUNK, FRAME_FLAG_END_OF_STREAM, FRAME_FLAG_NORMAL,
    FRAME_HEADER_LEN, FRAME_OVERHEAD, FRAME_PLAINTEXT_SIZE, MIN_CHUNK_SIZE_BYTES,
};

/// 256-bit master key derived via Argon2id, automatically zeroized on drop.
#[derive(Clone)]
pub struct MasterKey(Zeroizing<[u8; 32]>);

impl MasterKey {
    /// Derive a 32-byte master key from a passphrase using Argon2id.
    pub fn derive(passphrase: &str, kdf: &KdfParams) -> Result<Self> {
        if kdf.algorithm != "Argon2id" {
            return Err(VaultError::InvalidFormat(format!(
                "unsupported KDF algorithm: {}",
                kdf.algorithm
            )));
        }
        let salt = kdf.decode_salt()?;
        let params = Params::new(kdf.memory_kib, kdf.iterations, kdf.parallelism, Some(32))
            .map_err(|e| VaultError::Kdf(e.to_string()))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

        let mut key = Zeroizing::new([0u8; 32]);
        argon2
            .hash_password_into(passphrase.as_bytes(), &salt, &mut *key)
            .map_err(|e| VaultError::Kdf(e.to_string()))?;
        Ok(Self(key))
    }

    /// Derive a domain-separated 256-bit key for encrypting/decrypting the manifest metadata.
    pub fn derive_manifest_key(&self, backup_id: &[u8; 16]) -> Zeroizing<[u8; 32]> {
        let hk = Hkdf::<Sha256>::new(Some(backup_id), &*self.0);
        let mut okm = Zeroizing::new([0u8; 32]);
        hk.expand(b"vaultdrive-v1-manifest", &mut *okm)
            .expect("32-byte HKDF output is always valid");
        okm
    }

    /// Derive a domain-separated 256-bit key uniquely bound to `(backup_id, chunk_index)`.
    pub fn derive_chunk_key(&self, backup_id: &[u8; 16], chunk_index: u32) -> Zeroizing<[u8; 32]> {
        let hk = Hkdf::<Sha256>::new(Some(backup_id), &*self.0);
        let mut info = [0u8; 24];
        info[..20].copy_from_slice(b"vaultdrive-v1-chunk|");
        info[20..24].copy_from_slice(&chunk_index.to_be_bytes());
        let mut okm = Zeroizing::new([0u8; 32]);
        hk.expand(&info, &mut *okm)
            .expect("32-byte HKDF output is always valid");
        okm
    }
}

/// Generate a cryptographically random 16-byte value (salt or backup_id).
pub fn random_16_bytes() -> [u8; 16] {
    let mut out = [0u8; 16];
    OsRng.fill_bytes(&mut out);
    out
}

/// Deterministic per-frame 96-bit nonce (safe because every chunk uses a unique HKDF key).
pub fn frame_nonce(chunk_index: u32, frame_index: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0..4].copy_from_slice(&chunk_index.to_be_bytes());
    nonce[4..12].copy_from_slice(&frame_index.to_be_bytes());
    nonce
}

/// Associated authenticated data binding every frame to its chunk header, sequence position, and flags.
pub fn frame_aad(
    header: &ChunkHeader,
    frame_index: u64,
    frame_flags: u8,
    plaintext_len: u32,
) -> [u8; 43] {
    let mut aad = [0u8; 43];
    aad[0..8].copy_from_slice(&header.magic());
    aad[8] = header.version;
    aad[9] = header.flags;
    aad[10..26].copy_from_slice(&header.backup_id);
    aad[26..30].copy_from_slice(&header.chunk_index.to_be_bytes());
    aad[30..38].copy_from_slice(&frame_index.to_be_bytes());
    aad[38] = frame_flags;
    aad[39..43].copy_from_slice(&plaintext_len.to_be_bytes());
    aad
}

/// Encrypt sensitive `BackupMetadata` into an authenticated `VaultManifest` (v1 format).
pub fn seal_manifest(
    master_key: &MasterKey,
    backup_id: [u8; 16],
    kdf: KdfParams,
    compression: CompressionMode,
    chunk_size_limit: u64,
    metadata: &BackupMetadata,
) -> Result<VaultManifest> {
    seal_manifest_for_format(
        BackupFormat::V1TarStream,
        master_key,
        backup_id,
        kdf,
        compression,
        chunk_size_limit,
        metadata,
    )
}

/// Encrypt sensitive `BackupMetadata` into an authenticated `VaultManifest` for v1 or v2.
/// In v2, the serialized metadata JSON (including the full file index) is Zstd-compressed before AEAD encryption.
pub fn seal_manifest_for_format(
    format: BackupFormat,
    master_key: &MasterKey,
    backup_id: [u8; 16],
    kdf: KdfParams,
    compression: CompressionMode,
    chunk_size_limit: u64,
    metadata: &BackupMetadata,
) -> Result<VaultManifest> {
    let chunk_count = metadata.chunks.len() as u32;
    let manifest_key = master_key.derive_manifest_key(&backup_id);
    let cipher = Aes256Gcm::new_from_slice(&*manifest_key)
        .map_err(|_| VaultError::InvalidConfig("invalid manifest key length".to_string()))?;

    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let aad = VaultManifest::metadata_aad_for_format(
        format,
        &backup_id,
        compression,
        chunk_size_limit,
        chunk_count,
    );
    let raw_json = serde_json::to_vec(metadata)?;
    let plaintext = match format {
        BackupFormat::V1TarStream => raw_json,
        BackupFormat::V2RandomAccess => {
            zstd::encode_all(raw_json.as_slice(), 3).map_err(VaultError::Io)?
        }
    };

    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| VaultError::AuthenticationFailed)?;

    Ok(VaultManifest {
        format: format.manifest_format_id().to_string(),
        backup_id: hex::encode(backup_id),
        cipher: "AES-256-GCM".to_string(),
        kdf,
        compression,
        chunk_size_limit,
        chunk_count,
        encrypted_metadata_nonce_b64: base64::engine::general_purpose::STANDARD.encode(nonce_bytes),
        encrypted_metadata_b64: base64::engine::general_purpose::STANDARD.encode(ciphertext),
    })
}

/// Decrypt and authenticate `BackupMetadata` from either a v1 or v2 `VaultManifest`.
pub fn open_manifest(manifest: &VaultManifest, master_key: &MasterKey) -> Result<BackupMetadata> {
    let format = manifest.backup_format()?;
    if manifest.cipher != "AES-256-GCM" {
        return Err(VaultError::InvalidFormat(format!(
            "unsupported cipher: {}",
            manifest.cipher
        )));
    }

    let backup_id = manifest.decode_backup_id()?;
    let manifest_key = master_key.derive_manifest_key(&backup_id);
    let cipher = Aes256Gcm::new_from_slice(&*manifest_key)
        .map_err(|_| VaultError::InvalidConfig("invalid manifest key length".to_string()))?;

    let nonce_vec = base64::engine::general_purpose::STANDARD
        .decode(&manifest.encrypted_metadata_nonce_b64)?;
    if nonce_vec.len() != 12 {
        return Err(VaultError::InvalidFormat(
            "manifest nonce must be 12 bytes".to_string(),
        ));
    }
    let ciphertext =
        base64::engine::general_purpose::STANDARD.decode(&manifest.encrypted_metadata_b64)?;
    let aad = VaultManifest::metadata_aad_for_format(
        format,
        &backup_id,
        manifest.compression,
        manifest.chunk_size_limit,
        manifest.chunk_count,
    );

    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce_vec),
            Payload {
                msg: &ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| VaultError::AuthenticationFailed)?;

    let json_bytes = match format {
        BackupFormat::V1TarStream => plaintext,
        BackupFormat::V2RandomAccess => {
            zstd::decode_all(plaintext.as_slice()).map_err(VaultError::Io)?
        }
    };

    let metadata: BackupMetadata = serde_json::from_slice(&json_bytes)?;
    if metadata.chunks.len() as u32 != manifest.chunk_count {
        return Err(VaultError::InvalidFormat(format!(
            "manifest chunk_count ({}) does not match encrypted metadata ({})",
            manifest.chunk_count,
            metadata.chunks.len()
        )));
    }
    Ok(metadata)
}

/// Sink abstraction for receiving encrypted chunks on the fly (Google Drive, local disk, memory, etc.).
pub trait ChunkSink {
    type ChunkWriter: ChunkUploadWriter;

    /// Open a new encrypted chunk upload stream.
    fn begin_chunk(&mut self, chunk_index: u32, filename: &str) -> Result<Self::ChunkWriter>;

    /// Persist the final encrypted manifest JSON once all chunks have completed.
    fn write_manifest(&mut self, filename: &str, manifest_json: &[u8]) -> Result<Option<String>>;
}

/// Active streaming writer for a single encrypted chunk.
pub trait ChunkUploadWriter {
    /// Stream ciphertext bytes into the sink without requiring local disk buffering.
    fn write_encrypted(&mut self, data: &[u8]) -> Result<()>;

    /// Finalize this chunk and return an optional remote identifier (e.g., Google Drive file ID).
    fn finish(self) -> Result<Option<String>>;
}

/// Progress notification emitted by the streaming encryptor.
#[derive(Debug, Clone)]
pub enum EncryptorProgress {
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
}

struct ActiveChunk<W: ChunkUploadWriter> {
    chunk_index: u32,
    filename: String,
    header: ChunkHeader,
    cipher: Aes256Gcm,
    frame_index: u64,
    bytes_emitted: u64,
    hasher: Sha256,
    writer: W,
}

/// Exact random-access position inside the encrypted chunk stream where the next written byte lands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamCursor {
    pub chunk_index: u32,
    pub frame_index: u64,
    pub frame_offset: u64,
    pub offset_in_frame: u32,
}

/// On-the-fly streaming encryptor implementing `std::io::Write`.
///
/// Splits an arbitrary incoming byte stream (e.g. v1 `tar` or v2 indexed file payloads) into
/// authenticated 1 MiB AES-256-GCM frames packed into chunks strictly bounded by `chunk_size_limit`
/// (default 500 MiB), streaming ciphertext straight into `ChunkSink` with ~1 MiB buffer RAM.
pub struct ChunkedEncryptor<S: ChunkSink> {
    format_version: u8,
    master_key: MasterKey,
    backup_id: [u8; 16],
    compression: CompressionMode,
    chunk_size_limit: u64,
    sink: S,
    cancel: Arc<AtomicBool>,
    progress: Option<Arc<dyn Fn(EncryptorProgress) + Send + Sync>>,
    active_chunk: Option<ActiveChunk<S::ChunkWriter>>,
    next_chunk_index: u32,
    pending_plaintext: Vec<u8>,
    completed_chunks: Vec<ChunkRecord>,
    total_archive_bytes: u64,
    total_encrypted_bytes: u64,
}

impl<S: ChunkSink> ChunkedEncryptor<S> {
    pub fn new(
        master_key: MasterKey,
        backup_id: [u8; 16],
        compression: CompressionMode,
        chunk_size_limit: u64,
        sink: S,
        cancel: Arc<AtomicBool>,
        progress: Option<Arc<dyn Fn(EncryptorProgress) + Send + Sync>>,
    ) -> Result<Self> {
        Self::new_with_version(
            FORMAT_VERSION,
            master_key,
            backup_id,
            compression,
            chunk_size_limit,
            sink,
            cancel,
            progress,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_version(
        format_version: u8,
        master_key: MasterKey,
        backup_id: [u8; 16],
        compression: CompressionMode,
        chunk_size_limit: u64,
        sink: S,
        cancel: Arc<AtomicBool>,
        progress: Option<Arc<dyn Fn(EncryptorProgress) + Send + Sync>>,
    ) -> Result<Self> {
        if chunk_size_limit < MIN_CHUNK_SIZE_BYTES {
            return Err(VaultError::InvalidConfig(format!(
                "chunk_size_limit must be at least {MIN_CHUNK_SIZE_BYTES} bytes"
            )));
        }
        Ok(Self {
            format_version,
            master_key,
            backup_id,
            compression,
            chunk_size_limit,
            sink,
            cancel,
            progress,
            active_chunk: None,
            next_chunk_index: 0,
            pending_plaintext: Vec::with_capacity(FRAME_PLAINTEXT_SIZE),
            completed_chunks: Vec::new(),
            total_archive_bytes: 0,
            total_encrypted_bytes: 0,
        })
    }

    /// Ensure space exists in the active frame for at least 1 incoming byte (flushing the current
    /// frame or rolling to the next chunk if full) and return the exact `StreamCursor` where that
    /// next byte will land.
    ///
    /// Call this ONLY immediately before writing at least 1 byte.
    pub fn prepare_next_write_cursor(&mut self) -> Result<StreamCursor> {
        self.check_cancelled()?;
        self.ensure_active_chunk()?;

        let max_pt = self.max_plaintext_for_current_frame();
        if self.pending_plaintext.len() == max_pt {
            let active_bytes = self.active_chunk.as_ref().unwrap().bytes_emitted;
            let after_this =
                active_bytes + (self.pending_plaintext.len() + FRAME_OVERHEAD) as u64;
            let can_fit_another =
                self.chunk_size_limit.saturating_sub(after_this) >= (FRAME_OVERHEAD + 1) as u64;

            if can_fit_another {
                self.flush_pending_frame(FRAME_FLAG_NORMAL)?;
            } else {
                self.flush_pending_frame(FRAME_FLAG_END_OF_CHUNK)?;
                self.finish_active_chunk()?;
                self.open_next_chunk()?;
            }
        }

        let active = self.active_chunk.as_ref().unwrap();
        Ok(StreamCursor {
            chunk_index: active.chunk_index,
            frame_index: active.frame_index,
            frame_offset: active.bytes_emitted,
            offset_in_frame: self.pending_plaintext.len() as u32,
        })
    }

    /// Returns the 0-based index of the currently active chunk (valid after any write).
    pub fn active_chunk_index(&self) -> u32 {
        self.active_chunk
            .as_ref()
            .map(|c| c.chunk_index)
            .unwrap_or(0)
    }

    /// Returns all chunks that have been completely encrypted and durably committed to the sink.
    pub fn completed_chunks(&self) -> &[ChunkRecord] {
        &self.completed_chunks
    }

    /// Returns total plaintext/compressed payload bytes fed into the encryptor so far.
    pub fn total_archive_bytes(&self) -> u64 {
        self.total_archive_bytes
    }

    /// Returns total ciphertext bytes emitted to the sink so far.
    pub fn total_encrypted_bytes(&self) -> u64 {
        self.total_encrypted_bytes
    }

    fn check_cancelled(&self) -> Result<()> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(VaultError::Cancelled);
        }
        Ok(())
    }

    fn open_next_chunk(&mut self) -> Result<()> {
        self.check_cancelled()?;
        let chunk_index = self.next_chunk_index;
        self.next_chunk_index = self
            .next_chunk_index
            .checked_add(1)
            .ok_or_else(|| VaultError::InvalidFormat("chunk index overflow".to_string()))?;

        let filename = chunk_filename(chunk_index);
        if let Some(cb) = &self.progress {
            cb(EncryptorProgress::ChunkStarted {
                chunk_index,
                filename: filename.clone(),
            });
        }

        let header = ChunkHeader::new_with_version(
            self.format_version,
            self.compression,
            self.backup_id,
            chunk_index,
        );
        let header_bytes = header.to_bytes();

        let chunk_key = self
            .master_key
            .derive_chunk_key(&self.backup_id, chunk_index);
        let cipher = Aes256Gcm::new_from_slice(&*chunk_key)
            .map_err(|_| VaultError::InvalidConfig("invalid chunk key length".to_string()))?;

        let mut writer = self.sink.begin_chunk(chunk_index, &filename)?;
        writer.write_encrypted(&header_bytes)?;

        let mut hasher = Sha256::new();
        hasher.update(header_bytes);

        self.total_encrypted_bytes += CHUNK_HEADER_LEN as u64;
        self.active_chunk = Some(ActiveChunk {
            chunk_index,
            filename,
            header,
            cipher,
            frame_index: 0,
            bytes_emitted: CHUNK_HEADER_LEN as u64,
            hasher,
            writer,
        });
        Ok(())
    }

    fn ensure_active_chunk(&mut self) -> Result<()> {
        if self.active_chunk.is_none() {
            self.open_next_chunk()?;
        }
        Ok(())
    }

    fn max_plaintext_for_current_frame(&self) -> usize {
        let active = self
            .active_chunk
            .as_ref()
            .expect("active chunk must exist");
        let remaining_chunk = self
            .chunk_size_limit
            .saturating_sub(active.bytes_emitted);
        let max_by_chunk = (remaining_chunk as usize).saturating_sub(FRAME_OVERHEAD);
        FRAME_PLAINTEXT_SIZE.min(max_by_chunk)
    }

    fn flush_pending_frame(&mut self, frame_flags: u8) -> Result<()> {
        self.check_cancelled()?;
        let active = self
            .active_chunk
            .as_mut()
            .expect("active chunk must exist");

        let pt_len = self.pending_plaintext.len() as u32;
        let nonce_bytes = frame_nonce(active.chunk_index, active.frame_index);
        let aad = frame_aad(&active.header, active.frame_index, frame_flags, pt_len);

        let ciphertext = active
            .cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &self.pending_plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| VaultError::AuthenticationFailed)?;

        let mut frame_header = [0u8; FRAME_HEADER_LEN];
        frame_header[0..4].copy_from_slice(&pt_len.to_be_bytes());
        frame_header[4] = frame_flags;

        active.writer.write_encrypted(&frame_header)?;
        active.writer.write_encrypted(&ciphertext)?;

        active.hasher.update(frame_header);
        active.hasher.update(&ciphertext);

        let frame_total_len = (FRAME_HEADER_LEN + ciphertext.len()) as u64;
        active.bytes_emitted += frame_total_len;
        active.frame_index += 1;
        self.total_encrypted_bytes += frame_total_len;
        self.pending_plaintext.clear();

        if let Some(cb) = &self.progress {
            cb(EncryptorProgress::ChunkProgress {
                chunk_index: active.chunk_index,
                chunk_bytes_written: active.bytes_emitted,
                chunk_size_limit: self.chunk_size_limit,
                total_encrypted_bytes: self.total_encrypted_bytes,
            });
        }
        Ok(())
    }

    fn finish_active_chunk(&mut self) -> Result<()> {
        let active = self
            .active_chunk
            .take()
            .expect("active chunk must exist to finish");
        let drive_file_id = active.writer.finish()?;
        let sha256_hex = hex::encode(active.hasher.finalize());
        let record = ChunkRecord {
            index: active.chunk_index,
            filename: active.filename,
            encrypted_bytes: active.bytes_emitted,
            sha256_hex,
            drive_file_id,
        };
        if let Some(cb) = &self.progress {
            cb(EncryptorProgress::ChunkCompleted {
                record: record.clone(),
            });
        }
        self.completed_chunks.push(record);
        Ok(())
    }

    /// Finalize the stream with an authenticated `END_OF_STREAM` frame and close the final chunk.
    pub fn finish(mut self) -> Result<EncryptorSummary<S>> {
        self.check_cancelled()?;
        self.ensure_active_chunk()?;
        self.flush_pending_frame(FRAME_FLAG_END_OF_STREAM)?;
        self.finish_active_chunk()?;
        Ok(EncryptorSummary {
            sink: self.sink,
            chunks: self.completed_chunks,
            total_archive_bytes: self.total_archive_bytes,
            total_encrypted_bytes: self.total_encrypted_bytes,
        })
    }
}

pub struct EncryptorSummary<S> {
    pub sink: S,
    pub chunks: Vec<ChunkRecord>,
    pub total_archive_bytes: u64,
    pub total_encrypted_bytes: u64,
}

impl<S: ChunkSink> Write for ChunkedEncryptor<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        self.ensure_active_chunk()
            .map_err(|e| io::Error::other(e.to_string()))?;

        let mut remaining = buf;
        while !remaining.is_empty() {
            let max_pt = self.max_plaintext_for_current_frame();
            if self.pending_plaintext.len() == max_pt {
                // More input bytes follow, so we know this is NOT the end of the overall stream.
                let active_bytes = self.active_chunk.as_ref().unwrap().bytes_emitted;
                let after_this =
                    active_bytes + (self.pending_plaintext.len() + FRAME_OVERHEAD) as u64;
                let can_fit_another =
                    self.chunk_size_limit.saturating_sub(after_this) >= (FRAME_OVERHEAD + 1) as u64;

                if can_fit_another {
                    self.flush_pending_frame(FRAME_FLAG_NORMAL)
                        .map_err(|e| io::Error::other(e.to_string()))?;
                } else {
                    self.flush_pending_frame(FRAME_FLAG_END_OF_CHUNK)
                        .map_err(|e| io::Error::other(e.to_string()))?;
                    self.finish_active_chunk()
                        .map_err(|e| io::Error::other(e.to_string()))?;
                    self.open_next_chunk()
                        .map_err(|e| io::Error::other(e.to_string()))?;
                }
            }

            let max_pt = self.max_plaintext_for_current_frame();
            let space = max_pt - self.pending_plaintext.len();
            let take = remaining.len().min(space);
            self.pending_plaintext.extend_from_slice(&remaining[..take]);
            self.total_archive_bytes += take as u64;
            remaining = &remaining[take..];
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Source of sequential chunk readers used during decryption/verification.
pub trait ChunkSource {
    type Reader: Read;

    fn open_chunk(&mut self, record: &ChunkRecord) -> Result<Self::Reader>;
}

/// Streaming authenticated decryptor implementing `std::io::Read`.
///
/// Reads chunks sequentially, verifies exact byte length, streaming SHA-256 digest,
/// chunk headers, frame AAD, and end-of-chunk/end-of-stream authentication flags.
pub struct ChunkedDecryptor<Src: ChunkSource> {
    master_key: MasterKey,
    expected_version: u8,
    expected_backup_id: [u8; 16],
    expected_compression: CompressionMode,
    chunks: Vec<ChunkRecord>,
    source: Src,
    next_chunk_pos: usize,
    active: Option<ActiveDecryptChunk<Src::Reader>>,
    plaintext_buf: Vec<u8>,
    plaintext_offset: usize,
    stream_finished: bool,
    on_chunk_verified: Option<Box<dyn Fn(u32, u64)>>,
}

struct ActiveDecryptChunk<R: Read> {
    record: ChunkRecord,
    header: ChunkHeader,
    cipher: Aes256Gcm,
    frame_index: u64,
    bytes_read: u64,
    hasher: Sha256,
    reader: R,
}

impl<Src: ChunkSource> ChunkedDecryptor<Src> {
    pub fn new(
        master_key: MasterKey,
        manifest: &VaultManifest,
        metadata: &BackupMetadata,
        source: Src,
        on_chunk_verified: Option<Box<dyn Fn(u32, u64)>>,
    ) -> Result<Self> {
        let expected_version = manifest.backup_format()?.chunk_version();
        let expected_backup_id = manifest.decode_backup_id()?;
        if metadata.chunks.is_empty() {
            return Err(VaultError::InvalidFormat(
                "manifest contains zero chunks".to_string(),
            ));
        }
        Ok(Self {
            master_key,
            expected_version,
            expected_backup_id,
            expected_compression: manifest.compression,
            chunks: metadata.chunks.clone(),
            source,
            next_chunk_pos: 0,
            active: None,
            plaintext_buf: Vec::new(),
            plaintext_offset: 0,
            stream_finished: false,
            on_chunk_verified,
        })
    }

    fn open_next_chunk(&mut self) -> Result<()> {
        let record = self
            .chunks
            .get(self.next_chunk_pos)
            .ok_or_else(|| {
                VaultError::InvalidFormat("unexpected end of chunk list before END_OF_STREAM".into())
            })?
            .clone();
        if record.index != self.next_chunk_pos as u32 {
            return Err(VaultError::InvalidFormat(format!(
                "non-contiguous chunk index {} at position {}",
                record.index, self.next_chunk_pos
            )));
        }
        self.next_chunk_pos += 1;

        let mut reader = self.source.open_chunk(&record)?;
        let mut header_bytes = [0u8; CHUNK_HEADER_LEN];
        reader.read_exact(&mut header_bytes).map_err(|_| {
            VaultError::IntegrityMismatch {
                chunk_index: record.index,
                details: "truncated chunk header".to_string(),
            }
        })?;

        let header = ChunkHeader::from_bytes(&header_bytes)?;
        if header.version != self.expected_version {
            return Err(VaultError::IntegrityMismatch {
                chunk_index: record.index,
                details: format!(
                    "chunk format version {} does not match manifest version {}",
                    header.version, self.expected_version
                ),
            });
        }
        if header.backup_id != self.expected_backup_id {
            return Err(VaultError::IntegrityMismatch {
                chunk_index: record.index,
                details: "chunk backup_id does not match manifest".to_string(),
            });
        }
        if header.chunk_index != record.index {
            return Err(VaultError::IntegrityMismatch {
                chunk_index: record.index,
                details: format!(
                    "chunk header index {} does not match expected {}",
                    header.chunk_index, record.index
                ),
            });
        }
        if header.compression()? != self.expected_compression {
            return Err(VaultError::IntegrityMismatch {
                chunk_index: record.index,
                details: "chunk compression flag does not match manifest".to_string(),
            });
        }

        let chunk_key = self
            .master_key
            .derive_chunk_key(&self.expected_backup_id, record.index);
        let cipher = Aes256Gcm::new_from_slice(&*chunk_key)
            .map_err(|_| VaultError::InvalidConfig("invalid chunk key length".to_string()))?;

        let mut hasher = Sha256::new();
        hasher.update(header_bytes);

        self.active = Some(ActiveDecryptChunk {
            record,
            header,
            cipher,
            frame_index: 0,
            bytes_read: CHUNK_HEADER_LEN as u64,
            hasher,
            reader,
        });
        Ok(())
    }

    fn verify_and_close_active_chunk(&mut self) -> Result<()> {
        let mut active = self.active.take().expect("active chunk must exist");

        // Ensure no trailing unauthenticated bytes exist after the closing frame.
        let mut extra = [0u8; 1];
        if active.reader.read(&mut extra)? != 0 {
            return Err(VaultError::IntegrityMismatch {
                chunk_index: active.record.index,
                details: "unexpected trailing bytes after final chunk frame".to_string(),
            });
        }

        if active.bytes_read != active.record.encrypted_bytes {
            return Err(VaultError::IntegrityMismatch {
                chunk_index: active.record.index,
                details: format!(
                    "chunk size mismatch: read {} bytes, manifest expects {}",
                    active.bytes_read, active.record.encrypted_bytes
                ),
            });
        }

        let actual_sha = hex::encode(active.hasher.finalize());
        if actual_sha != active.record.sha256_hex {
            return Err(VaultError::IntegrityMismatch {
                chunk_index: active.record.index,
                details: format!(
                    "SHA-256 mismatch: computed {}, manifest expects {}",
                    actual_sha, active.record.sha256_hex
                ),
            });
        }

        if let Some(cb) = &self.on_chunk_verified {
            cb(active.record.index, active.bytes_read);
        }
        Ok(())
    }

    fn read_next_frame(&mut self) -> Result<bool> {
        if self.stream_finished {
            return Ok(false);
        }
        if self.active.is_none() {
            self.open_next_chunk()?;
        }

        let active = self.active.as_mut().unwrap();
        let mut frame_hdr = [0u8; FRAME_HEADER_LEN];
        active.reader.read_exact(&mut frame_hdr).map_err(|_| {
            VaultError::IntegrityMismatch {
                chunk_index: active.record.index,
                details: "unexpected EOF while reading frame header".to_string(),
            }
        })?;
        active.hasher.update(frame_hdr);
        active.bytes_read += FRAME_HEADER_LEN as u64;

        let pt_len = u32::from_be_bytes([frame_hdr[0], frame_hdr[1], frame_hdr[2], frame_hdr[3]]);
        let frame_flags = frame_hdr[4];

        if pt_len as usize > FRAME_PLAINTEXT_SIZE {
            return Err(VaultError::InvalidFormat(format!(
                "frame plaintext length {pt_len} exceeds maximum {FRAME_PLAINTEXT_SIZE}"
            )));
        }
        if frame_flags != FRAME_FLAG_NORMAL
            && frame_flags != FRAME_FLAG_END_OF_CHUNK
            && frame_flags != FRAME_FLAG_END_OF_STREAM
        {
            return Err(VaultError::InvalidFormat(format!(
                "unknown frame flags: 0x{frame_flags:02x}"
            )));
        }

        let ct_len = pt_len as usize + AES_GCM_TAG_LEN;
        let mut ct = vec![0u8; ct_len];
        active.reader.read_exact(&mut ct).map_err(|_| {
            VaultError::IntegrityMismatch {
                chunk_index: active.record.index,
                details: "unexpected EOF while reading encrypted frame payload".to_string(),
            }
        })?;
        active.hasher.update(&ct);
        active.bytes_read += ct_len as u64;

        let nonce_bytes = frame_nonce(active.header.chunk_index, active.frame_index);
        let aad = frame_aad(&active.header, active.frame_index, frame_flags, pt_len);
        let plaintext = active
            .cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload { msg: &ct, aad: &aad },
            )
            .map_err(|_| VaultError::AuthenticationFailed)?;
        active.frame_index += 1;

        let is_last_chunk = self.next_chunk_pos == self.chunks.len();

        match frame_flags {
            FRAME_FLAG_NORMAL => {}
            FRAME_FLAG_END_OF_CHUNK => {
                if is_last_chunk {
                    return Err(VaultError::IntegrityMismatch {
                        chunk_index: active.record.index,
                        details: "final chunk ended with END_OF_CHUNK instead of END_OF_STREAM"
                            .to_string(),
                    });
                }
                self.verify_and_close_active_chunk()?;
            }
            FRAME_FLAG_END_OF_STREAM => {
                if !is_last_chunk {
                    return Err(VaultError::IntegrityMismatch {
                        chunk_index: active.record.index,
                        details: "END_OF_STREAM encountered before final chunk in manifest"
                            .to_string(),
                    });
                }
                self.verify_and_close_active_chunk()?;
                self.stream_finished = true;
            }
            _ => unreachable!(),
        }

        self.plaintext_buf = plaintext;
        self.plaintext_offset = 0;
        Ok(true)
    }
}

impl<Src: ChunkSource> Read for ChunkedDecryptor<Src> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.plaintext_offset < self.plaintext_buf.len() {
                let avail = self.plaintext_buf.len() - self.plaintext_offset;
                let take = avail.min(out.len());
                out[..take]
                    .copy_from_slice(&self.plaintext_buf[self.plaintext_offset..self.plaintext_offset + take]);
                self.plaintext_offset += take;
                return Ok(take);
            }
            if self.stream_finished {
                return Ok(0);
            }
            let got_frame = self
                .read_next_frame()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            if !got_frame {
                return Ok(0);
            }
        }
    }
}

/// Random-access authenticated reader for extracting a single `FileIndexEntry` from a v2 backup
/// by opening and seeking ONLY the chunk(s) `entry.start_chunk..=entry.end_chunk`.
pub struct RandomAccessFileReader {
    chunks_dir: PathBuf,
    master_key: MasterKey,
    expected_backup_id: [u8; 16],
    expected_compression: CompressionMode,
    end_chunk: u32,
    current_chunk: u32,
    active: Option<ActiveSeekChunk>,
    remaining_stored: u64,
    skip_in_next_frame: usize,
    plaintext_buf: Vec<u8>,
    plaintext_offset: usize,
}

struct ActiveSeekChunk {
    header: ChunkHeader,
    cipher: Aes256Gcm,
    frame_index: u64,
    reader: BufReader<File>,
}

impl RandomAccessFileReader {
    pub fn open(
        chunks_dir: &Path,
        master_key: MasterKey,
        manifest: &VaultManifest,
        entry: &FileIndexEntry,
    ) -> Result<Self> {
        let expected_backup_id = manifest.decode_backup_id()?;
        let mut reader = Self {
            chunks_dir: chunks_dir.to_path_buf(),
            master_key,
            expected_backup_id,
            expected_compression: manifest.compression,
            end_chunk: entry.end_chunk,
            current_chunk: entry.start_chunk,
            active: None,
            remaining_stored: entry.stored_size,
            skip_in_next_frame: entry.offset_in_frame as usize,
            plaintext_buf: Vec::new(),
            plaintext_offset: 0,
        };

        if entry.stored_size > 0 {
            reader.open_chunk_at(
                entry.start_chunk,
                entry.start_frame_index,
                entry.start_frame_offset,
            )?;
        }
        Ok(reader)
    }

    fn open_chunk_at(
        &mut self,
        chunk_index: u32,
        frame_index: u64,
        frame_offset: u64,
    ) -> Result<()> {
        let fname = chunk_filename(chunk_index);
        let path = self.chunks_dir.join(&fname);
        let mut file = File::open(&path).map_err(|e| VaultError::IntegrityMismatch {
            chunk_index,
            details: format!(
                "required chunk '{fname}' not found in {} ({e}) — download '{fname}' from Google Drive",
                self.chunks_dir.display()
            ),
        })?;

        let mut header_bytes = [0u8; CHUNK_HEADER_LEN];
        file.read_exact(&mut header_bytes).map_err(|_| {
            VaultError::IntegrityMismatch {
                chunk_index,
                details: format!("truncated header in chunk '{fname}'"),
            }
        })?;

        let header = ChunkHeader::from_bytes(&header_bytes)?;
        if header.version != FORMAT_VERSION_V2 {
            return Err(VaultError::IntegrityMismatch {
                chunk_index,
                details: format!("expected v2 chunk header, found v{}", header.version),
            });
        }
        if header.backup_id != self.expected_backup_id {
            return Err(VaultError::IntegrityMismatch {
                chunk_index,
                details: format!("chunk '{fname}' backup_id does not match manifest"),
            });
        }
        if header.chunk_index != chunk_index {
            return Err(VaultError::IntegrityMismatch {
                chunk_index,
                details: format!(
                    "chunk '{fname}' header index {} does not match expected {chunk_index}",
                    header.chunk_index
                ),
            });
        }
        if header.compression()? != self.expected_compression {
            return Err(VaultError::IntegrityMismatch {
                chunk_index,
                details: format!("chunk '{fname}' compression flag does not match manifest"),
            });
        }

        if frame_offset < CHUNK_HEADER_LEN as u64 {
            return Err(VaultError::InvalidFormat(format!(
                "invalid start_frame_offset {frame_offset} in chunk '{fname}'"
            )));
        }
        file.seek(SeekFrom::Start(frame_offset))?;

        let chunk_key = self
            .master_key
            .derive_chunk_key(&self.expected_backup_id, chunk_index);
        let cipher = Aes256Gcm::new_from_slice(&*chunk_key)
            .map_err(|_| VaultError::InvalidConfig("invalid chunk key length".to_string()))?;

        self.current_chunk = chunk_index;
        self.active = Some(ActiveSeekChunk {
            header,
            cipher,
            frame_index,
            reader: BufReader::with_capacity(256 * 1024, file),
        });
        Ok(())
    }

    fn read_next_frame(&mut self) -> Result<bool> {
        if self.remaining_stored == 0 {
            return Ok(false);
        }
        if self.active.is_none() {
            let next_idx = self.current_chunk + 1;
            if next_idx > self.end_chunk {
                return Err(VaultError::IntegrityMismatch {
                    chunk_index: self.current_chunk,
                    details: "file payload exceeded indexed end_chunk boundary".into(),
                });
            }
            self.open_chunk_at(next_idx, 0, CHUNK_HEADER_LEN as u64)?;
        }

        let active = self.active.as_mut().unwrap();
        let mut frame_hdr = [0u8; FRAME_HEADER_LEN];
        active.reader.read_exact(&mut frame_hdr).map_err(|_| {
            VaultError::IntegrityMismatch {
                chunk_index: active.header.chunk_index,
                details: "unexpected EOF while reading frame header during random-access restore"
                    .into(),
            }
        })?;

        let pt_len = u32::from_be_bytes([frame_hdr[0], frame_hdr[1], frame_hdr[2], frame_hdr[3]]);
        let frame_flags = frame_hdr[4];
        if pt_len as usize > FRAME_PLAINTEXT_SIZE {
            return Err(VaultError::InvalidFormat(format!(
                "frame plaintext length {pt_len} exceeds maximum {FRAME_PLAINTEXT_SIZE}"
            )));
        }

        let ct_len = pt_len as usize + AES_GCM_TAG_LEN;
        let mut ct = vec![0u8; ct_len];
        active.reader.read_exact(&mut ct).map_err(|_| {
            VaultError::IntegrityMismatch {
                chunk_index: active.header.chunk_index,
                details: "unexpected EOF while reading frame payload during random-access restore"
                    .into(),
            }
        })?;

        let nonce_bytes = frame_nonce(active.header.chunk_index, active.frame_index);
        let aad = frame_aad(&active.header, active.frame_index, frame_flags, pt_len);
        let plaintext = active
            .cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload { msg: &ct, aad: &aad },
            )
            .map_err(|_| VaultError::AuthenticationFailed)?;
        active.frame_index += 1;

        if self.skip_in_next_frame > plaintext.len() {
            return Err(VaultError::IntegrityMismatch {
                chunk_index: active.header.chunk_index,
                details: "file offset_in_frame exceeds decrypted frame size".into(),
            });
        }
        let start = self.skip_in_next_frame;
        self.skip_in_next_frame = 0;
        let avail = plaintext.len() - start;
        let take = (avail as u64).min(self.remaining_stored) as usize;
        self.remaining_stored -= take as u64;

        match frame_flags {
            FRAME_FLAG_NORMAL => {}
            FRAME_FLAG_END_OF_CHUNK => {
                // Close current chunk; if remaining_stored > 0, next iteration opens current_chunk + 1 at frame 0.
                self.active = None;
            }
            FRAME_FLAG_END_OF_STREAM => {
                self.active = None;
                if self.remaining_stored > 0 {
                    return Err(VaultError::IntegrityMismatch {
                        chunk_index: self.current_chunk,
                        details: "reached END_OF_STREAM before indexed file payload finished".into(),
                    });
                }
            }
            other => {
                return Err(VaultError::InvalidFormat(format!(
                    "unknown frame flags: 0x{other:02x}"
                )));
            }
        }

        self.plaintext_buf = plaintext[start..start + take].to_vec();
        self.plaintext_offset = 0;
        Ok(true)
    }
}

impl Read for RandomAccessFileReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.plaintext_offset < self.plaintext_buf.len() {
                let avail = self.plaintext_buf.len() - self.plaintext_offset;
                let take = avail.min(out.len());
                out[..take].copy_from_slice(
                    &self.plaintext_buf[self.plaintext_offset..self.plaintext_offset + take],
                );
                self.plaintext_offset += take;
                return Ok(take);
            }
            if self.remaining_stored == 0 {
                return Ok(0);
            }
            let got = self
                .read_next_frame()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            if !got {
                return Ok(0);
            }
        }
    }
}
