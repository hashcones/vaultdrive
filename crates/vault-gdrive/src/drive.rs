use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, LOCATION};
use serde::Deserialize;
use serde_json::json;
use vault_core::{ChunkSink, ChunkUploadWriter, VaultError};

use crate::error::{DriveError, Result};
use crate::oauth::{refresh_access_token, OAuthClientConfig, OAuthTokenSet};
use crate::token_store::TokenStore;

const DRIVE_API_BASE: &str = "https://www.googleapis.com/drive/v3";
const DRIVE_UPLOAD_BASE: &str = "https://www.googleapis.com/upload/drive/v3";

/// Google Drive resumable upload slice size: 8 MiB (exact multiple of required 256 KiB granularity).
/// Only one slice is buffered in RAM at a time—zero temp files on disk.
pub const UPLOAD_SLICE_SIZE: usize = 8 * 1024 * 1024;

const MAX_UPLOAD_RETRIES: u32 = 6;

/// Summary of the authenticated Google Drive account.
#[derive(Debug, Clone)]
pub struct DriveAccountInfo {
    pub display_name: String,
    pub email: String,
    pub storage_used_bytes: u64,
    pub storage_limit_bytes: Option<u64>,
}

/// Authenticated Google Drive v3 client with automatic token refresh & resumable streaming uploads.
#[derive(Clone)]
pub struct GoogleDriveClient {
    http: reqwest::blocking::Client,
    client_cfg: OAuthClientConfig,
    tokens: Arc<Mutex<OAuthTokenSet>>,
    token_store: TokenStore,
}

impl GoogleDriveClient {
    pub fn new(
        client_cfg: OAuthClientConfig,
        tokens: OAuthTokenSet,
        token_store: TokenStore,
    ) -> Result<Self> {
        let http = build_http_client()?;
        Ok(Self {
            http,
            client_cfg,
            tokens: Arc::new(Mutex::new(tokens)),
            token_store,
        })
    }

    /// Return a valid Bearer access token, transparently refreshing and re-saving via DPAPI if needed.
    pub fn valid_access_token(&self) -> Result<String> {
        let mut guard = self.tokens.lock().unwrap();
        if !guard.needs_refresh() {
            return Ok(guard.access_token.clone());
        }
        let refresh_tok = guard.refresh_token.clone().ok_or_else(|| {
            DriveError::OAuth(
                "access token expired and no refresh token is stored; please sign in again".into(),
            )
        })?;
        let refreshed = refresh_access_token(&self.http, &self.client_cfg, &refresh_tok)?;
        self.token_store.save_session(&refreshed)?;
        let token = refreshed.access_token.clone();
        *guard = refreshed;
        Ok(token)
    }

    /// Force an OAuth access token refresh (used if Google responds with HTTP 401 mid-upload).
    pub fn force_refresh_token(&self) -> Result<String> {
        let mut guard = self.tokens.lock().unwrap();
        let refresh_tok = guard.refresh_token.clone().ok_or_else(|| {
            DriveError::OAuth("session unauthorized and no refresh token available".into())
        })?;
        let refreshed = refresh_access_token(&self.http, &self.client_cfg, &refresh_tok)?;
        self.token_store.save_session(&refreshed)?;
        let token = refreshed.access_token.clone();
        *guard = refreshed;
        Ok(token)
    }

    /// Fetch display name, email, and storage quota for the authenticated Google Drive session.
    pub fn get_account_info(&self) -> Result<DriveAccountInfo> {
        #[derive(Deserialize)]
        struct AboutResp {
            user: AboutUser,
            #[serde(rename = "storageQuota")]
            storage_quota: Option<AboutQuota>,
        }
        #[derive(Deserialize)]
        struct AboutUser {
            #[serde(rename = "displayName")]
            display_name: Option<String>,
            #[serde(rename = "emailAddress")]
            email_address: Option<String>,
        }
        #[derive(Deserialize)]
        struct AboutQuota {
            usage: Option<String>,
            limit: Option<String>,
        }

        let token = self.valid_access_token()?;
        let resp = self
            .http
            .get(format!(
                "{DRIVE_API_BASE}/about?fields=user(displayName,emailAddress),storageQuota(usage,limit)"
            ))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .send()?;

        let status = resp.status();
        let body = resp.text()?;
        if !status.is_success() {
            return Err(DriveError::Api {
                status: status.as_u16(),
                message: body,
            });
        }
        let parsed: AboutResp = serde_json::from_str(&body)?;
        let used = parsed
            .storage_quota
            .as_ref()
            .and_then(|q| q.usage.as_deref())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let limit = parsed
            .storage_quota
            .as_ref()
            .and_then(|q| q.limit.as_deref())
            .and_then(|s| s.parse::<u64>().ok());

        Ok(DriveAccountInfo {
            display_name: parsed
                .user
                .display_name
                .unwrap_or_else(|| "Google User".to_string()),
            email: parsed.user.email_address.unwrap_or_default(),
            storage_used_bytes: used,
            storage_limit_bytes: limit,
        })
    }

    /// Find an existing non-trashed Drive folder by name under `parent_id` (or Drive root),
    /// or create it if it does not yet exist.
    pub fn find_or_create_folder(&self, name: &str, parent_id: Option<&str>) -> Result<String> {
        #[derive(Deserialize)]
        struct FilesListResp {
            files: Vec<FileIdOnly>,
        }
        #[derive(Deserialize)]
        struct FileIdOnly {
            id: String,
        }

        let escaped = name.replace('\\', "\\\\").replace('\'', "\\'");
        let parent_clause = match parent_id {
            Some(pid) => format!(" and '{pid}' in parents"),
            None => " and 'root' in parents".to_string(),
        };
        let query = format!(
            "mimeType='application/vnd.google-apps.folder' and name='{escaped}' and trashed=false{parent_clause}"
        );

        let token = self.valid_access_token()?;
        let resp = self
            .http
            .get(format!("{DRIVE_API_BASE}/files"))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .query(&[
                ("q", query.as_str()),
                ("fields", "files(id,name)"),
                ("spaces", "drive"),
                ("pageSize", "1"),
            ])
            .send()?;

        let status = resp.status();
        let body = resp.text()?;
        if !status.is_success() {
            return Err(DriveError::Api {
                status: status.as_u16(),
                message: body,
            });
        }

        let list: FilesListResp = serde_json::from_str(&body)?;
        if let Some(existing) = list.files.into_iter().next() {
            return Ok(existing.id);
        }

        self.create_folder(name, parent_id)
    }

    /// Always create a new folder in Google Drive under `parent_id` (or root).
    pub fn create_folder(&self, name: &str, parent_id: Option<&str>) -> Result<String> {
        #[derive(Deserialize)]
        struct CreatedFile {
            id: String,
        }

        let mut meta = json!({
            "name": name,
            "mimeType": "application/vnd.google-apps.folder",
        });
        if let Some(pid) = parent_id {
            meta["parents"] = json!([pid]);
        }

        let token = self.valid_access_token()?;
        let resp = self
            .http
            .post(format!("{DRIVE_API_BASE}/files?fields=id"))
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .json(&meta)
            .send()?;

        let status = resp.status();
        let body = resp.text()?;
        if !status.is_success() {
            return Err(DriveError::Api {
                status: status.as_u16(),
                message: body,
            });
        }
        let created: CreatedFile = serde_json::from_str(&body)?;
        Ok(created.id)
    }

    /// Initiate a Google Drive resumable upload session and return the upload `session_uri`.
    fn start_resumable_session(
        &self,
        filename: &str,
        parent_folder_id: &str,
        content_type: &str,
    ) -> Result<String> {
        let meta = json!({
            "name": filename,
            "parents": [parent_folder_id],
        });

        let mut attempt = 0u32;
        loop {
            let token = if attempt == 0 {
                self.valid_access_token()?
            } else {
                self.force_refresh_token()?
            };

            let resp = self
                .http
                .post(format!(
                    "{DRIVE_UPLOAD_BASE}/files?uploadType=resumable&fields=id,name,size"
                ))
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .header("X-Upload-Content-Type", content_type)
                .json(&meta)
                .send();

            match resp {
                Ok(r) => {
                    let status = r.status().as_u16();
                    if status == 200 || status == 201 {
                        let loc = r
                            .headers()
                            .get(LOCATION)
                            .and_then(|v| v.to_str().ok())
                            .ok_or_else(|| DriveError::Api {
                                status,
                                message: "resumable upload init response missing Location header"
                                    .into(),
                            })?;
                        return Ok(loc.to_string());
                    }
                    if status == 401 && attempt == 0 {
                        attempt += 1;
                        continue;
                    }
                    let msg = r.text().unwrap_or_default();
                    if (status == 429 || status >= 500) && attempt < MAX_UPLOAD_RETRIES {
                        attempt += 1;
                        backoff_sleep(attempt);
                        continue;
                    }
                    return Err(DriveError::Api {
                        status,
                        message: msg,
                    });
                }
                Err(e) if attempt < MAX_UPLOAD_RETRIES => {
                    attempt += 1;
                    backoff_sleep(attempt);
                    let _ = e;
                }
                Err(e) => return Err(DriveError::Http(e)),
            }
        }
    }

    /// Create a streaming `ChunkSink` targeting `backup_folder_id` on Google Drive.
    pub fn resumable_sink(
        &self,
        backup_folder_id: String,
        cancel: Arc<AtomicBool>,
    ) -> DriveResumableSink {
        DriveResumableSink {
            client: self.clone(),
            backup_folder_id,
            cancel,
            slice_size: UPLOAD_SLICE_SIZE,
        }
    }
}

pub fn build_http_client() -> Result<reqwest::blocking::Client> {
    let client = reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(25))
        .timeout(Duration::from_secs(180))
        .user_agent("VaultDrive/0.1.0")
        .build()?;
    Ok(client)
}

/// Streaming `vault_core::ChunkSink` uploading encrypted 500 MB chunks directly to Google Drive
/// in 8 MiB resumable HTTP slices with automatic retry/resume and zero local temp files.
pub struct DriveResumableSink {
    client: GoogleDriveClient,
    backup_folder_id: String,
    cancel: Arc<AtomicBool>,
    slice_size: usize,
}

pub struct DriveResumableChunkWriter {
    client: GoogleDriveClient,
    session_uri: String,
    cancel: Arc<AtomicBool>,
    slice_size: usize,
    slice_buf: Vec<u8>,
    uploaded_offset: u64,
}

impl DriveResumableChunkWriter {
    fn check_cancelled(&self) -> std::result::Result<(), VaultError> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(VaultError::Cancelled);
        }
        Ok(())
    }

    /// Upload a byte slice `[offset .. offset + data.len())` to the Drive resumable session.
    /// When `is_final` is true, sends the final total length and returns the created Drive file ID.
    fn upload_slice(
        &mut self,
        data: &[u8],
        is_final: bool,
    ) -> std::result::Result<Option<String>, VaultError> {
        self.check_cancelled()?;
        let slice_start = self.uploaded_offset;
        let slice_len = data.len() as u64;
        let final_total = slice_start + slice_len;

        let mut local_skip: usize = 0;
        let mut attempt: u32 = 0;

        loop {
            self.check_cancelled()?;
            let send_slice = &data[local_skip..];
            let range_start = slice_start + local_skip as u64;
            let range_end = final_total - 1;
            let content_range = if is_final {
                format!("bytes {range_start}-{range_end}/{final_total}")
            } else {
                format!("bytes {range_start}-{range_end}/*")
            };

            let token = self
                .client
                .valid_access_token()
                .map_err(|e| VaultError::Sink(e.to_string()))?;

            let resp = self
                .client
                .http
                .put(&self.session_uri)
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .header(CONTENT_TYPE, "application/octet-stream")
                .header(CONTENT_LENGTH, send_slice.len().to_string())
                .header(CONTENT_RANGE, &content_range)
                .body(send_slice.to_vec())
                .send();

            match resp {
                Ok(r) => {
                    let status = r.status().as_u16();
                    if !is_final && status == 308 {
                        self.uploaded_offset = final_total;
                        return Ok(None);
                    }
                    if is_final && (status == 200 || status == 201) {
                        #[derive(Deserialize)]
                        struct UploadedFile {
                            id: String,
                        }
                        let body = r
                            .text()
                            .map_err(|e| VaultError::Sink(format!("read final response: {e}")))?;
                        let parsed: UploadedFile = serde_json::from_str(&body).map_err(|e| {
                            VaultError::Sink(format!("parse Drive upload response: {e} ({body})"))
                        })?;
                        self.uploaded_offset = final_total;
                        return Ok(Some(parsed.id));
                    }
                    if status == 401 && attempt < MAX_UPLOAD_RETRIES {
                        attempt += 1;
                        self.client
                            .force_refresh_token()
                            .map_err(|e| VaultError::Sink(e.to_string()))?;
                        continue;
                    }
                    if (status == 429 || status >= 500) && attempt < MAX_UPLOAD_RETRIES {
                        attempt += 1;
                        backoff_sleep(attempt);
                        if let Some(committed) = self.query_committed_bytes() {
                            if committed >= final_total && !is_final {
                                self.uploaded_offset = final_total;
                                return Ok(None);
                            }
                            if committed > slice_start && committed < final_total {
                                local_skip = (committed - slice_start) as usize;
                            }
                        }
                        continue;
                    }
                    let body = r.text().unwrap_or_default();
                    return Err(VaultError::Sink(format!(
                        "Google Drive slice upload failed (HTTP {status}): {body}"
                    )));
                }
                Err(e) if attempt < MAX_UPLOAD_RETRIES => {
                    attempt += 1;
                    backoff_sleep(attempt);
                    if let Some(committed) = self.query_committed_bytes() {
                        if committed >= final_total && !is_final {
                            self.uploaded_offset = final_total;
                            return Ok(None);
                        }
                        if committed > slice_start && committed < final_total {
                            local_skip = (committed - slice_start) as usize;
                        }
                    }
                    let _ = e;
                }
                Err(e) => {
                    return Err(VaultError::Sink(format!(
                        "network error uploading slice to Google Drive: {e}"
                    )));
                }
            }
        }
    }

    /// Ask Google Drive how many bytes of the current resumable session have been durably committed.
    fn query_committed_bytes(&self) -> Option<u64> {
        let token = self.client.valid_access_token().ok()?;
        let resp = self
            .client
            .http
            .put(&self.session_uri)
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .header(CONTENT_LENGTH, "0")
            .header(CONTENT_RANGE, "bytes */*")
            .send()
            .ok()?;
        if resp.status().as_u16() == 308 {
            if let Some(range_hdr) = resp.headers().get("Range").and_then(|v| v.to_str().ok()) {
                // Format: "bytes=0-8388607"
                if let Some((_, end_str)) = range_hdr.rsplit_once('-') {
                    if let Ok(end_inclusive) = end_str.trim().parse::<u64>() {
                        return Some(end_inclusive + 1);
                    }
                }
            }
            return Some(0);
        }
        None
    }
}

impl ChunkUploadWriter for DriveResumableChunkWriter {
    fn write_encrypted(&mut self, mut data: &[u8]) -> vault_core::Result<()> {
        self.check_cancelled()?;
        while !data.is_empty() {
            // 1-slice lookahead: only flush a non-final `/*` slice when the buffer is full
            // AND at least one additional byte has arrived, guaranteeing `finish()` always
            // has a non-empty final slice with exact `/total`.
            if self.slice_buf.len() == self.slice_size {
                let to_send = std::mem::replace(
                    &mut self.slice_buf,
                    Vec::with_capacity(self.slice_size),
                );
                self.upload_slice(&to_send, false)?;
            }
            let space = self.slice_size - self.slice_buf.len();
            let take = data.len().min(space);
            self.slice_buf.extend_from_slice(&data[..take]);
            data = &data[take..];
        }
        Ok(())
    }

    fn finish(mut self) -> vault_core::Result<Option<String>> {
        self.check_cancelled()?;
        if self.slice_buf.is_empty() {
            return Err(VaultError::Sink(
                "cannot finalize empty Drive resumable chunk".into(),
            ));
        }
        let final_buf = std::mem::take(&mut self.slice_buf);
        self.upload_slice(&final_buf, true)
    }
}

impl ChunkSink for DriveResumableSink {
    type ChunkWriter = DriveResumableChunkWriter;

    fn begin_chunk(&mut self, _chunk_index: u32, filename: &str) -> vault_core::Result<Self::ChunkWriter> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(VaultError::Cancelled);
        }
        let session_uri = self
            .client
            .start_resumable_session(filename, &self.backup_folder_id, "application/octet-stream")
            .map_err(|e| VaultError::Sink(e.to_string()))?;

        Ok(DriveResumableChunkWriter {
            client: self.client.clone(),
            session_uri,
            cancel: Arc::clone(&self.cancel),
            slice_size: self.slice_size,
            slice_buf: Vec::with_capacity(self.slice_size),
            uploaded_offset: 0,
        })
    }

    fn write_manifest(
        &mut self,
        filename: &str,
        manifest_json: &[u8],
    ) -> vault_core::Result<Option<String>> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(VaultError::Cancelled);
        }
        let session_uri = self
            .client
            .start_resumable_session(filename, &self.backup_folder_id, "application/json")
            .map_err(|e| VaultError::Sink(e.to_string()))?;

        let mut writer = DriveResumableChunkWriter {
            client: self.client.clone(),
            session_uri,
            cancel: Arc::clone(&self.cancel),
            slice_size: self.slice_size,
            slice_buf: Vec::with_capacity(manifest_json.len()),
            uploaded_offset: 0,
        };
        writer.write_encrypted(manifest_json)?;
        writer.finish()
    }
}

fn backoff_sleep(attempt: u32) {
    let secs = (1u64 << attempt.min(5)).min(30);
    std::thread::sleep(Duration::from_secs(secs));
}
