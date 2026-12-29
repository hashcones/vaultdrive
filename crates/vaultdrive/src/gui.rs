use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use chrono::Local;
use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke, Vec2};
use vault_core::{
    list_backup_files, matches_any_filter, restore_backup_filtered, run_backup, scan_folder,
    verify_backup_with_manifest, AutoDeleteMode, BackupConfig, BackupMetadata, CompressionMode,
    FolderScan, ListedFile, LocalDirSink, ManifestDelivery, PipelineEvent, RestoreEvent,
    VaultManifest, DEFAULT_CHUNK_SIZE_BYTES, MANIFEST_FILENAME,
};
use vault_gdrive::{
    authenticate_interactive, build_http_client, DriveAccountInfo, GoogleDriveClient,
    OAuthClientConfig, TokenStore,
};

fn auto_delete_label(mode: AutoDeleteMode) -> &'static str {
    match mode {
        AutoDeleteMode::Off => "Off (Keep local files)",
        AutoDeleteMode::PerChunk => {
            "Per Chunk (Wipe uploaded files after each chunk; keeps mid-chunk file)"
        }
        AutoDeleteMode::AfterAllChunks => {
            "After All Chunks (Wipe local files once entire backup finishes)"
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Encrypt,
    Decrypt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UploadTarget {
    GoogleDrive,
    LocalFolder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ManifestStorageMode {
    LocalOnly,
    DriveAndLocal,
    DriveOnly,
}

impl ManifestStorageMode {
    fn label(self) -> &'static str {
        match self {
            ManifestStorageMode::LocalOnly => "Local Only (Never upload manifest to Drive)",
            ManifestStorageMode::DriveAndLocal => "Google Drive + Local Copy",
            ManifestStorageMode::DriveOnly => "Google Drive Only",
        }
    }

    fn uses_local_dir(self) -> bool {
        matches!(
            self,
            ManifestStorageMode::LocalOnly | ManifestStorageMode::DriveAndLocal
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompressionChoice {
    ZstdFast,
    ZstdBalanced,
    None,
}

impl CompressionChoice {
    fn label(self) -> &'static str {
        match self {
            CompressionChoice::ZstdFast => "Zstd Fast (Level 3 · Auto-skips media/archives)",
            CompressionChoice::ZstdBalanced => "Zstd Balanced (Level 6 · Auto-skips media/archives)",
            CompressionChoice::None => "None (Uncompressed)",
        }
    }

    fn into_core(self) -> (CompressionMode, i32) {
        match self {
            CompressionChoice::ZstdFast => (CompressionMode::Zstd, 3),
            CompressionChoice::ZstdBalanced => (CompressionMode::Zstd, 6),
            CompressionChoice::None => (CompressionMode::None, 0),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunkSizePreset {
    Mb100,
    Mb250,
    Mb500,
    Gb1,
}

impl ChunkSizePreset {
    fn label(self) -> &'static str {
        match self {
            ChunkSizePreset::Mb100 => "100 MiB",
            ChunkSizePreset::Mb250 => "250 MiB",
            ChunkSizePreset::Mb500 => "500 MiB (Recommended)",
            ChunkSizePreset::Gb1 => "1 GiB",
        }
    }

    fn bytes(self) -> u64 {
        match self {
            ChunkSizePreset::Mb100 => 100 * 1024 * 1024,
            ChunkSizePreset::Mb250 => 250 * 1024 * 1024,
            ChunkSizePreset::Mb500 => DEFAULT_CHUNK_SIZE_BYTES,
            ChunkSizePreset::Gb1 => 1024 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogLevel {
    Info,
    Success,
    Warn,
    Error,
}

struct LogEntry {
    timestamp: String,
    level: LogLevel,
    message: String,
}

enum WorkerMessage {
    Log(LogLevel, String),
    AuthConnected {
        client: GoogleDriveClient,
        account: DriveAccountInfo,
    },
    AuthFailed(String),
    ScanFinished {
        path: PathBuf,
        scan: FolderScan,
    },
    ScanFailed(String),
    BackupEvent(PipelineEvent),
    BackupFinished {
        chunks: usize,
        total_encrypted: u64,
        destination_desc: String,
        local_manifest_path: Option<PathBuf>,
        local_files_deleted: u64,
        local_bytes_freed: u64,
    },
    BackupFailed(String),
    BackupCancelled,
    // Decrypt / Restore tab messages
    DecryptListed {
        manifest: VaultManifest,
        metadata: BackupMetadata,
        files: Vec<ListedFile>,
    },
    DecryptEvent(RestoreEvent),
    DecryptDone(String),
    DecryptFailed(String),
}

struct VaultDriveApp {
    tx: Sender<WorkerMessage>,
    rx: Receiver<WorkerMessage>,
    active_tab: ActiveTab,

    token_store: Option<TokenStore>,
    drive_client: Option<GoogleDriveClient>,
    account_info: Option<DriveAccountInfo>,

    // OAuth configuration inputs
    oauth_client_id: String,
    oauth_client_secret: String,
    show_oauth_secret: bool,
    oauth_panel_open: bool,
    auth_in_progress: bool,
    auth_cancel: Arc<AtomicBool>,

    // Encrypt & Upload settings
    target: UploadTarget,
    source_folder: Option<PathBuf>,
    source_scan: Option<FolderScan>,
    scanning_folder: bool,
    local_output_folder: Option<PathBuf>,

    drive_root_folder: String,
    backup_label: String,
    anonymous_drive_folder: bool,

    manifest_mode: ManifestStorageMode,
    local_manifest_folder: Option<PathBuf>,
    auto_delete: AutoDeleteMode,
    auto_delete_confirmed: bool,

    passphrase: String,
    confirm_passphrase: String,
    show_passphrase: bool,
    chunk_preset: ChunkSizePreset,
    compression_choice: CompressionChoice,

    // Active backup progress state
    backup_running: bool,
    backup_cancel: Arc<AtomicBool>,
    backup_started_at: Option<Instant>,
    status_line: String,
    current_file: String,
    files_done: u64,
    total_files: u64,
    source_bytes_read: u64,
    total_source_bytes: u64,
    current_chunk_index: u32,
    current_chunk_filename: String,
    current_chunk_bytes: u64,
    current_chunk_limit: u64,
    total_encrypted_bytes: u64,
    chunks_completed: u32,
    local_files_deleted: u64,
    local_bytes_freed: u64,

    // Decrypt & Restore tab state
    decrypt_manifest_path: Option<PathBuf>,
    decrypt_chunks_dir: Option<PathBuf>,
    decrypt_output_dir: Option<PathBuf>,
    decrypt_passphrase: String,
    decrypt_show_passphrase: bool,
    decrypt_filter_query: String,
    decrypt_running: bool,
    decrypt_status: String,
    decrypt_progress_frac: f32,
    decrypt_progress_label: String,
    decrypt_manifest_info: Option<VaultManifest>,
    decrypt_metadata_info: Option<BackupMetadata>,
    decrypt_listed_files: Vec<ListedFile>,

    activity_log_open: bool,
    logs: Vec<LogEntry>,
}

fn default_manifest_folder() -> Option<PathBuf> {
    directories::UserDirs::new().map(|u| {
        u.document_dir()
            .unwrap_or_else(|| u.home_dir())
            .join("VaultDrive-Manifests")
    })
}

fn sanitize_filename_stem(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(['.', '_', ' ']);
    if trimmed.is_empty() {
        "backup".to_string()
    } else {
        trimmed.to_string()
    }
}

impl VaultDriveApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        configure_visuals(&cc.egui_ctx);
        let (tx, rx) = mpsc::channel();

        let mut app = Self {
            tx,
            rx,
            active_tab: ActiveTab::Encrypt,
            token_store: None,
            drive_client: None,
            account_info: None,
            oauth_client_id: String::new(),
            oauth_client_secret: String::new(),
            show_oauth_secret: false,
            oauth_panel_open: true,
            auth_in_progress: false,
            auth_cancel: Arc::new(AtomicBool::new(false)),
            target: UploadTarget::GoogleDrive,
            source_folder: None,
            source_scan: None,
            scanning_folder: false,
            local_output_folder: None,
            drive_root_folder: "VaultDrive Backups".to_string(),
            backup_label: String::new(),
            anonymous_drive_folder: false,
            manifest_mode: ManifestStorageMode::LocalOnly,
            local_manifest_folder: default_manifest_folder(),
            auto_delete: AutoDeleteMode::Off,
            auto_delete_confirmed: false,
            passphrase: String::new(),
            confirm_passphrase: String::new(),
            show_passphrase: false,
            chunk_preset: ChunkSizePreset::Mb500,
            compression_choice: CompressionChoice::ZstdFast,
            backup_running: false,
            backup_cancel: Arc::new(AtomicBool::new(false)),
            backup_started_at: None,
            status_line: "Ready. Select or drop a folder to begin.".to_string(),
            current_file: String::new(),
            files_done: 0,
            total_files: 0,
            source_bytes_read: 0,
            total_source_bytes: 0,
            current_chunk_index: 0,
            current_chunk_filename: String::new(),
            current_chunk_bytes: 0,
            current_chunk_limit: DEFAULT_CHUNK_SIZE_BYTES,
            total_encrypted_bytes: 0,
            chunks_completed: 0,
            local_files_deleted: 0,
            local_bytes_freed: 0,
            decrypt_manifest_path: None,
            decrypt_chunks_dir: None,
            decrypt_output_dir: None,
            decrypt_passphrase: String::new(),
            decrypt_show_passphrase: false,
            decrypt_filter_query: String::new(),
            decrypt_running: false,
            decrypt_status: "Select a manifest file (or chunks folder) and enter your passphrase."
                .to_string(),
            decrypt_progress_frac: 0.0,
            decrypt_progress_label: "Idle".to_string(),
            decrypt_manifest_info: None,
            decrypt_metadata_info: None,
            decrypt_listed_files: Vec::new(),
            activity_log_open: false,
            logs: Vec::new(),
        };

        app.push_log(
            LogLevel::Info,
            "VaultDrive v1.1.1 initialized (AES-256-GCM + Argon2id + HKDF-SHA256 · v2 Random-Access).",
        );

        match TokenStore::default_store() {
            Ok(store) => {
                if let Ok(Some(cfg)) = store.load_client_config() {
                    app.oauth_client_id = cfg.client_id.clone();
                    app.oauth_client_secret = cfg.client_secret.clone().unwrap_or_default();

                    if let Ok(Some(tokens)) = store.load_session() {
                        app.push_log(
                            LogLevel::Info,
                            "Found saved DPAPI Google Drive session. Verifying credentials...",
                        );
                        app.oauth_panel_open = false;
                        let tx = app.tx.clone();
                        let ctx = cc.egui_ctx.clone();
                        let store_clone = store.clone();
                        thread::spawn(move || {
                            match GoogleDriveClient::new(cfg, tokens, store_clone)
                                .and_then(|c| c.get_account_info().map(|info| (c, info)))
                            {
                                Ok((client, account)) => {
                                    let _ = tx.send(WorkerMessage::AuthConnected {
                                        client,
                                        account,
                                    });
                                }
                                Err(err) => {
                                    let _ = tx.send(WorkerMessage::AuthFailed(format!(
                                        "Saved session could not be refreshed: {err}"
                                    )));
                                }
                            }
                            ctx.request_repaint();
                        });
                    }
                }
                app.token_store = Some(store);
            }
            Err(err) => {
                app.push_log(
                    LogLevel::Warn,
                    format!("Credential storage unavailable: {err}"),
                );
            }
        }

        app
    }

    fn push_log(&mut self, level: LogLevel, msg: impl Into<String>) {
        let timestamp = Local::now().format("%H:%M:%S").to_string();
        self.logs.push(LogEntry {
            timestamp,
            level,
            message: msg.into(),
        });
        if self.logs.len() > 400 {
            let drain = self.logs.len() - 400;
            self.logs.drain(0..drain);
        }
    }

    fn set_source_folder(&mut self, path: PathBuf, ctx: &egui::Context) {
        if !path.is_dir() {
            self.push_log(
                LogLevel::Warn,
                format!("Skipped non-folder path: {}", path.display()),
            );
            return;
        }
        let folder_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("backup");
        let ts = Local::now().format("%Y%m%d_%H%M%S");
        self.backup_label = format!("{folder_name}_{ts}");
        self.source_folder = Some(path.clone());
        self.source_scan = None;
        self.scanning_folder = true;
        self.push_log(
            LogLevel::Info,
            format!("Selected folder: {} (scanning size...)", path.display()),
        );

        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        thread::spawn(move || {
            let cancel = AtomicBool::new(false);
            match scan_folder(&path, &cancel) {
                Ok(scan) => {
                    let _ = tx.send(WorkerMessage::ScanFinished { path, scan });
                }
                Err(e) => {
                    let _ = tx.send(WorkerMessage::ScanFailed(e.to_string()));
                }
            }
            ctx_clone.request_repaint();
        });
    }

    fn import_oauth_json(&mut self) {
        if let Some(path) = rfd::FileDialog::new()
            .set_title("Select Google OAuth Desktop Client JSON")
            .add_filter("JSON", &["json"])
            .pick_file()
        {
            match std::fs::read_to_string(&path)
                .map_err(|e| e.to_string())
                .and_then(|raw| OAuthClientConfig::from_google_json(&raw).map_err(|e| e.to_string()))
            {
                Ok(cfg) => {
                    self.oauth_client_id = cfg.client_id.clone();
                    self.oauth_client_secret = cfg.client_secret.clone().unwrap_or_default();
                    if let Some(store) = &self.token_store {
                        if let Err(e) = store.save_client_config(&cfg) {
                            self.push_log(
                                LogLevel::Warn,
                                format!("Loaded OAuth JSON, but failed to persist: {e}"),
                            );
                        }
                    }
                    self.push_log(
                        LogLevel::Success,
                        format!("Imported OAuth client configuration from {}", path.display()),
                    );
                }
                Err(err) => {
                    self.push_log(
                        LogLevel::Error,
                        format!("Failed to parse Google OAuth JSON: {err}"),
                    );
                }
            }
        }
    }

    fn start_google_signin(&mut self, ctx: &egui::Context) {
        let cfg = match OAuthClientConfig::manual(
            self.oauth_client_id.clone(),
            Some(self.oauth_client_secret.clone()),
        ) {
            Ok(c) => c,
            Err(e) => {
                self.push_log(LogLevel::Error, format!("OAuth setup error: {e}"));
                return;
            }
        };

        let Some(store) = self.token_store.clone() else {
            self.push_log(LogLevel::Error, "TokenStore unavailable.");
            return;
        };

        if let Err(e) = store.save_client_config(&cfg) {
            self.push_log(
                LogLevel::Warn,
                format!("Could not save OAuth client config: {e}"),
            );
        }

        self.auth_in_progress = true;
        self.auth_cancel = Arc::new(AtomicBool::new(false));
        let cancel = Arc::clone(&self.auth_cancel);
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();

        self.push_log(
            LogLevel::Info,
            "Opening your default browser for Google OAuth 2.0 (PKCE) sign-in...",
        );

        thread::spawn(move || {
            let outcome = build_http_client()
                .and_then(|http| authenticate_interactive(&http, &cfg, cancel))
                .and_then(|tokens| {
                    store.save_session(&tokens)?;
                    let client = GoogleDriveClient::new(cfg, tokens, store)?;
                    let account = client.get_account_info()?;
                    Ok((client, account))
                });

            match outcome {
                Ok((client, account)) => {
                    let _ = tx.send(WorkerMessage::AuthConnected { client, account });
                }
                Err(err) => {
                    let _ = tx.send(WorkerMessage::AuthFailed(err.to_string()));
                }
            }
            ctx_clone.request_repaint();
        });
    }

    fn sign_out(&mut self) {
        if let Some(store) = &self.token_store {
            let _ = store.clear_session();
        }
        self.drive_client = None;
        self.account_info = None;
        self.oauth_panel_open = true;
        self.push_log(
            LogLevel::Info,
            "Signed out and removed local DPAPI Google Drive session.",
        );
    }

    fn can_start_backup(&self) -> Result<(), &'static str> {
        if self.backup_running {
            return Err("A backup is already running.");
        }
        if self.source_folder.is_none() {
            return Err("Select a source folder first.");
        }
        if self.passphrase.len() < 8 {
            return Err("Passphrase must be at least 8 characters.");
        }
        if self.passphrase != self.confirm_passphrase {
            return Err("Passphrases do not match.");
        }
        if self.auto_delete != AutoDeleteMode::Off && !self.auto_delete_confirmed {
            return Err("Check the Auto-Delete confirmation box before starting.");
        }
        match self.target {
            UploadTarget::GoogleDrive => {
                if self.drive_client.is_none() {
                    return Err("Sign in to Google Drive first (or switch to Local Folder test mode).");
                }
                if self.drive_root_folder.trim().is_empty() {
                    return Err("Enter a destination folder name in Google Drive.");
                }
                if self.manifest_mode.uses_local_dir() && self.local_manifest_folder.is_none() {
                    return Err("Select a local folder to save your manifest file.");
                }
            }
            UploadTarget::LocalFolder => {
                if self.local_output_folder.is_none() {
                    return Err("Select a local output folder.");
                }
            }
        }
        Ok(())
    }

    fn start_backup(&mut self, ctx: &egui::Context) {
        if let Err(reason) = self.can_start_backup() {
            self.push_log(LogLevel::Warn, reason);
            return;
        }

        let source_dir = self.source_folder.clone().unwrap();
        let (compression, zstd_level) = self.compression_choice.into_core();
        let chunk_size_limit = self.chunk_preset.bytes();

        let backup_name = if self.backup_label.trim().is_empty() {
            format!("vault_{}", Local::now().format("%Y%m%d_%H%M%S"))
        } else {
            self.backup_label.trim().to_string()
        };

        let drive_subfolder_name = if self.anonymous_drive_folder {
            format!("vault_{}", Local::now().format("%Y%m%d_%H%M%S"))
        } else {
            backup_name.clone()
        };

        let mut cfg = BackupConfig::new(source_dir.clone(), self.passphrase.clone());
        cfg.backup_name = backup_name.clone();
        cfg.chunk_size_limit = chunk_size_limit;
        cfg.compression = compression;
        cfg.zstd_level = zstd_level;
        cfg.auto_delete = self.auto_delete;

        if self.target == UploadTarget::GoogleDrive {
            let manifest_file_name = format!("{}.vdrv.json", sanitize_filename_stem(&backup_name));
            cfg.manifest_delivery = match self.manifest_mode {
                ManifestStorageMode::DriveOnly => ManifestDelivery::SinkOnly,
                ManifestStorageMode::LocalOnly => {
                    let dir = self.local_manifest_folder.clone().unwrap();
                    ManifestDelivery::LocalOnly(dir.join(manifest_file_name))
                }
                ManifestStorageMode::DriveAndLocal => {
                    let dir = self.local_manifest_folder.clone().unwrap();
                    ManifestDelivery::SinkAndLocal(dir.join(manifest_file_name))
                }
            };
        } else {
            cfg.manifest_delivery = ManifestDelivery::SinkOnly;
        }

        self.backup_running = true;
        self.backup_cancel = Arc::new(AtomicBool::new(false));
        self.backup_started_at = Some(Instant::now());
        self.status_line = "Starting streaming backup...".to_string();
        self.current_file.clear();
        self.files_done = 0;
        self.total_files = self.source_scan.map(|s| s.total_files).unwrap_or(0);
        self.source_bytes_read = 0;
        self.total_source_bytes = self.source_scan.map(|s| s.total_bytes).unwrap_or(0);
        self.current_chunk_index = 0;
        self.current_chunk_filename.clear();
        self.current_chunk_bytes = 0;
        self.current_chunk_limit = chunk_size_limit;
        self.total_encrypted_bytes = 0;
        self.chunks_completed = 0;
        self.local_files_deleted = 0;
        self.local_bytes_freed = 0;

        let cancel = Arc::clone(&self.backup_cancel);
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();

        match self.target {
            UploadTarget::GoogleDrive => {
                let client = self.drive_client.clone().unwrap();
                let root_folder = self.drive_root_folder.trim().to_string();
                self.push_log(
                    LogLevel::Info,
                    format!(
                        "Starting live encrypted stream -> Google Drive '{root_folder}/{drive_subfolder_name}' (chunk limit: {}, manifest: {}, auto-delete: {})",
                        human_bytes(chunk_size_limit),
                        self.manifest_mode.label(),
                        auto_delete_label(self.auto_delete)
                    ),
                );

                thread::spawn(move || {
                    let prep = client
                        .find_or_create_folder(&root_folder, None)
                        .and_then(|root_id| {
                            client.create_folder(&drive_subfolder_name, Some(&root_id))
                        });

                    let backup_folder_id = match prep {
                        Ok(id) => id,
                        Err(e) => {
                            let _ = tx.send(WorkerMessage::BackupFailed(format!(
                                "Failed to prepare Google Drive folder: {e}"
                            )));
                            ctx_clone.request_repaint();
                            return;
                        }
                    };

                    let _ = tx.send(WorkerMessage::Log(
                        LogLevel::Info,
                        format!(
                            "Created Google Drive backup folder '{drive_subfolder_name}' (id: {backup_folder_id})."
                        ),
                    ));
                    ctx_clone.request_repaint();

                    let sink = client.resumable_sink(backup_folder_id, Arc::clone(&cancel));
                    let tx_ev = tx.clone();
                    let ctx_ev = ctx_clone.clone();
                    let res = run_backup(&cfg, sink, cancel, move |ev| {
                        let _ = tx_ev.send(WorkerMessage::BackupEvent(ev));
                        ctx_ev.request_repaint();
                    });

                    match res {
                        Ok(done) => {
                            let _ = tx.send(WorkerMessage::BackupFinished {
                                chunks: done.metadata.chunks.len(),
                                total_encrypted: done.metadata.total_encrypted_bytes,
                                destination_desc: format!(
                                    "Google Drive: {root_folder}/{drive_subfolder_name}"
                                ),
                                local_manifest_path: done.local_manifest_path,
                                local_files_deleted: done.local_files_deleted,
                                local_bytes_freed: done.local_bytes_freed,
                            });
                        }
                        Err(vault_core::VaultError::Cancelled) => {
                            let _ = tx.send(WorkerMessage::BackupCancelled);
                        }
                        Err(err) => {
                            let _ = tx.send(WorkerMessage::BackupFailed(err.to_string()));
                        }
                    }
                    ctx_clone.request_repaint();
                });
            }
            UploadTarget::LocalFolder => {
                let out_base = self.local_output_folder.clone().unwrap();
                let out_dir = out_base.join(&drive_subfolder_name);
                self.push_log(
                    LogLevel::Info,
                    format!(
                        "Starting local encrypted stream -> {} (chunk limit: {}, auto-delete: {})",
                        out_dir.display(),
                        human_bytes(chunk_size_limit),
                        auto_delete_label(self.auto_delete)
                    ),
                );

                thread::spawn(move || {
                    let sink = match LocalDirSink::new(out_dir.clone()) {
                        Ok(s) => s,
                        Err(e) => {
                            let _ = tx.send(WorkerMessage::BackupFailed(e.to_string()));
                            ctx_clone.request_repaint();
                            return;
                        }
                    };

                    let tx_ev = tx.clone();
                    let ctx_ev = ctx_clone.clone();
                    let res = run_backup(&cfg, sink, cancel, move |ev| {
                        let _ = tx_ev.send(WorkerMessage::BackupEvent(ev));
                        ctx_ev.request_repaint();
                    });

                    match res {
                        Ok(done) => {
                            let _ = tx.send(WorkerMessage::BackupFinished {
                                chunks: done.metadata.chunks.len(),
                                total_encrypted: done.metadata.total_encrypted_bytes,
                                destination_desc: out_dir.display().to_string(),
                                local_manifest_path: done.local_manifest_path,
                                local_files_deleted: done.local_files_deleted,
                                local_bytes_freed: done.local_bytes_freed,
                            });
                        }
                        Err(vault_core::VaultError::Cancelled) => {
                            let _ = tx.send(WorkerMessage::BackupCancelled);
                        }
                        Err(err) => {
                            let _ = tx.send(WorkerMessage::BackupFailed(err.to_string()));
                        }
                    }
                    ctx_clone.request_repaint();
                });
            }
        }
    }

    fn resolved_decrypt_manifest(&self) -> Option<PathBuf> {
        if let Some(m) = &self.decrypt_manifest_path {
            Some(m.clone())
        } else {
            self.decrypt_chunks_dir
                .as_ref()
                .map(|d| d.join(MANIFEST_FILENAME))
        }
    }

    fn start_decrypt_inspect(&mut self, ctx: &egui::Context) {
        let Some(manifest_path) = self.resolved_decrypt_manifest() else {
            self.push_log(
                LogLevel::Warn,
                "Select a manifest (.vdrv.json) file or a chunks folder first.",
            );
            return;
        };
        if self.decrypt_passphrase.is_empty() {
            self.push_log(LogLevel::Warn, "Enter your backup passphrase first.");
            return;
        }
        self.decrypt_running = true;
        self.decrypt_status = "Deriving key via Argon2id and decrypting manifest...".to_string();
        self.decrypt_progress_frac = 0.0;
        self.decrypt_progress_label = "Unlocking manifest...".to_string();

        let chunks_dir = self.decrypt_chunks_dir.clone();
        let pass = self.decrypt_passphrase.clone();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();

        thread::spawn(move || {
            match list_backup_files(chunks_dir.as_deref(), &manifest_path, &pass, &[]) {
                Ok((manifest, metadata, files)) => {
                    let _ = tx.send(WorkerMessage::DecryptListed {
                        manifest,
                        metadata,
                        files,
                    });
                }
                Err(err) => {
                    let _ = tx.send(WorkerMessage::DecryptFailed(err.to_string()));
                }
            }
            ctx_clone.request_repaint();
        });
    }

    fn start_decrypt_verify(&mut self, ctx: &egui::Context) {
        let Some(manifest_path) = self.resolved_decrypt_manifest() else {
            self.push_log(LogLevel::Warn, "Select a manifest file or chunks folder first.");
            return;
        };
        let Some(chunks_dir) = self.decrypt_chunks_dir.clone() else {
            self.push_log(LogLevel::Warn, "Select the folder containing the encrypted chunk_*.vdrv files.");
            return;
        };
        if self.decrypt_passphrase.is_empty() {
            self.push_log(LogLevel::Warn, "Enter your backup passphrase first.");
            return;
        }

        self.decrypt_running = true;
        self.decrypt_status = "Verifying all chunks, AES-256-GCM frames, and SHA-256 digests...".to_string();
        self.decrypt_progress_frac = 0.0;
        self.decrypt_progress_label = "Starting verification...".to_string();

        let pass = self.decrypt_passphrase.clone();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();

        thread::spawn(move || {
            let tx_ev = tx.clone();
            let ctx_ev = ctx_clone.clone();
            match verify_backup_with_manifest(&chunks_dir, &manifest_path, &pass, move |ev| {
                let _ = tx_ev.send(WorkerMessage::DecryptEvent(ev));
                ctx_ev.request_repaint();
            }) {
                Ok((_, meta, files)) => {
                    let _ = tx.send(WorkerMessage::DecryptDone(format!(
                        "VERIFIED OK: '{}' ({files} files, {} chunks, {} authenticated).",
                        meta.backup_name,
                        meta.chunks.len(),
                        human_bytes(meta.total_encrypted_bytes)
                    )));
                }
                Err(err) => {
                    let _ = tx.send(WorkerMessage::DecryptFailed(err.to_string()));
                }
            }
            ctx_clone.request_repaint();
        });
    }

    fn start_decrypt_restore(&mut self, filtered_only: bool, ctx: &egui::Context) {
        let Some(manifest_path) = self.resolved_decrypt_manifest() else {
            self.push_log(LogLevel::Warn, "Select a manifest file or chunks folder first.");
            return;
        };
        let Some(chunks_dir) = self.decrypt_chunks_dir.clone() else {
            self.push_log(LogLevel::Warn, "Select the folder containing the needed chunk_*.vdrv file(s).");
            return;
        };
        let Some(output_dir) = self.decrypt_output_dir.clone() else {
            self.push_log(LogLevel::Warn, "Select a destination output folder to restore into.");
            return;
        };
        if self.decrypt_passphrase.is_empty() {
            self.push_log(LogLevel::Warn, "Enter your backup passphrase first.");
            return;
        }

        let filters: Vec<String> = if filtered_only {
            let q = self.decrypt_filter_query.trim();
            if q.is_empty() {
                self.push_log(
                    LogLevel::Warn,
                    "Enter a filter pattern (e.g. *.pdf or folder/*) for filtered single-chunk restore, or click Restore Full Folder.",
                );
                return;
            }
            q.split([',', ';'])
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        } else {
            Vec::new()
        };

        self.decrypt_running = true;
        self.decrypt_status = if filters.is_empty() {
            "Decrypting and restoring full folder...".to_string()
        } else {
            format!("Single-chunk random-access restore for {:?}...", filters)
        };
        self.decrypt_progress_frac = 0.0;
        self.decrypt_progress_label = "Deriving Argon2id key...".to_string();

        let pass = self.decrypt_passphrase.clone();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();

        thread::spawn(move || {
            let tx_ev = tx.clone();
            let ctx_ev = ctx_clone.clone();
            match restore_backup_filtered(
                &chunks_dir,
                &manifest_path,
                &output_dir,
                &pass,
                &filters,
                move |ev| {
                    let _ = tx_ev.send(WorkerMessage::DecryptEvent(ev));
                    ctx_ev.request_repaint();
                },
            ) {
                Ok((_, meta, files_restored)) => {
                    let _ = tx.send(WorkerMessage::DecryptDone(format!(
                        "RESTORED OK: {files_restored} file(s) from '{}' into {}.",
                        meta.backup_name,
                        output_dir.display()
                    )));
                }
                Err(err) => {
                    let _ = tx.send(WorkerMessage::DecryptFailed(err.to_string()));
                }
            }
            ctx_clone.request_repaint();
        });
    }

    fn poll_worker_messages(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                WorkerMessage::Log(level, text) => self.push_log(level, text),
                WorkerMessage::AuthConnected { client, account } => {
                    self.auth_in_progress = false;
                    self.oauth_panel_open = false;
                    self.push_log(
                        LogLevel::Success,
                        format!(
                            "Connected to Google Drive as {} ({}).",
                            account.display_name, account.email
                        ),
                    );
                    self.drive_client = Some(client);
                    self.account_info = Some(account);
                }
                WorkerMessage::AuthFailed(err) => {
                    self.auth_in_progress = false;
                    self.push_log(LogLevel::Error, format!("Google sign-in failed: {err}"));
                }
                WorkerMessage::ScanFinished { path, scan } => {
                    if self.source_folder.as_ref() == Some(&path) {
                        self.scanning_folder = false;
                        self.source_scan = Some(scan);
                        self.push_log(
                            LogLevel::Info,
                            format!(
                                "Scanned {} files ({}).",
                                scan.total_files,
                                human_bytes(scan.total_bytes)
                            ),
                        );
                    }
                }
                WorkerMessage::ScanFailed(err) => {
                    self.scanning_folder = false;
                    self.push_log(LogLevel::Error, format!("Folder scan failed: {err}"));
                }
                WorkerMessage::BackupEvent(ev) => match ev {
                    PipelineEvent::ScanningFolder => {
                        self.status_line = "Scanning source folder...".to_string();
                    }
                    PipelineEvent::ScanComplete(scan) => {
                        self.total_files = scan.total_files;
                        self.total_source_bytes = scan.total_bytes;
                    }
                    PipelineEvent::DerivingKey => {
                        self.status_line = "Deriving 256-bit key via Argon2id...".to_string();
                        self.push_log(
                            LogLevel::Info,
                            "Deriving master key via Argon2id (64 MiB, 3 iterations)...",
                        );
                    }
                    PipelineEvent::ReadingFile {
                        relative_path,
                        files_done,
                        total_files,
                        source_bytes_read,
                        total_source_bytes,
                    } => {
                        self.current_file = relative_path;
                        self.files_done = files_done;
                        self.total_files = total_files;
                        self.source_bytes_read = source_bytes_read;
                        self.total_source_bytes = total_source_bytes;
                        self.status_line = format!(
                            "Encrypting & streaming ({files_done}/{total_files} files)..."
                        );
                    }
                    PipelineEvent::ChunkStarted {
                        chunk_index,
                        filename,
                    } => {
                        self.current_chunk_index = chunk_index;
                        self.current_chunk_filename = filename.clone();
                        self.current_chunk_bytes = 0;
                        self.push_log(
                            LogLevel::Info,
                            format!("Streaming chunk #{} ({filename})...", chunk_index + 1),
                        );
                    }
                    PipelineEvent::ChunkProgress {
                        chunk_index,
                        chunk_bytes_written,
                        chunk_size_limit,
                        total_encrypted_bytes,
                    } => {
                        self.current_chunk_index = chunk_index;
                        self.current_chunk_bytes = chunk_bytes_written;
                        self.current_chunk_limit = chunk_size_limit;
                        self.total_encrypted_bytes = total_encrypted_bytes;
                    }
                    PipelineEvent::ChunkCompleted { record } => {
                        self.chunks_completed += 1;
                        self.push_log(
                            LogLevel::Success,
                            format!(
                                "Uploaded {} ({}) · SHA-256: {}...",
                                record.filename,
                                human_bytes(record.encrypted_bytes),
                                &record.sha256_hex[..12.min(record.sha256_hex.len())]
                            ),
                        );
                    }
                    PipelineEvent::LocalFilesDeleted {
                        files_deleted,
                        bytes_freed,
                        after_chunk,
                    } => {
                        self.local_files_deleted += files_deleted;
                        self.local_bytes_freed += bytes_freed;
                        let when = match after_chunk {
                            Some(idx) => format!(
                                "after chunk #{} committed (mid-chunk file preserved)",
                                idx + 1
                            ),
                            None => "after final manifest verification".to_string(),
                        };
                        self.push_log(
                            LogLevel::Warn,
                            format!(
                                "Auto-deleted {files_deleted} local file(s) ({} freed) {when}.",
                                human_bytes(bytes_freed)
                            ),
                        );
                    }
                    PipelineEvent::UploadingManifest => {
                        self.status_line = "Uploading encrypted manifest.vdrv.json...".to_string();
                    }
                    PipelineEvent::SavingLocalManifest { path } => {
                        self.status_line = format!(
                            "Saving encrypted manifest locally to {}...",
                            path.display()
                        );
                    }
                    PipelineEvent::Completed { .. } => {}
                },
                WorkerMessage::BackupFinished {
                    chunks,
                    total_encrypted,
                    destination_desc,
                    local_manifest_path,
                    local_files_deleted,
                    local_bytes_freed,
                } => {
                    self.backup_running = false;
                    self.auto_delete_confirmed = false;
                    self.local_files_deleted = local_files_deleted;
                    self.local_bytes_freed = local_bytes_freed;
                    self.status_line = if local_files_deleted > 0 {
                        format!(
                            "Backup complete! {chunks} chunk(s), {} encrypted · wiped {local_files_deleted} local file(s) ({} freed).",
                            human_bytes(total_encrypted),
                            human_bytes(local_bytes_freed)
                        )
                    } else {
                        format!(
                            "Backup complete! {chunks} chunk(s), {} encrypted.",
                            human_bytes(total_encrypted)
                        )
                    };
                    self.push_log(
                        LogLevel::Success,
                        format!(
                            "Backup finished -> {destination_desc} ({chunks} chunks, {}).",
                            human_bytes(total_encrypted)
                        ),
                    );
                    if let Some(mpath) = local_manifest_path {
                        self.push_log(
                            LogLevel::Info,
                            format!(
                                "Local manifest saved: {} (keep safe! Open it in the Decrypt & Restore tab anytime).",
                                mpath.display()
                            ),
                        );
                    }
                }
                WorkerMessage::BackupFailed(err) => {
                    self.backup_running = false;
                    self.status_line = format!("Backup failed: {err}");
                    self.push_log(LogLevel::Error, format!("Backup error: {err}"));
                }
                WorkerMessage::BackupCancelled => {
                    self.backup_running = false;
                    self.status_line = "Backup cancelled by user.".to_string();
                    self.push_log(LogLevel::Warn, "Backup cancelled.");
                }
                WorkerMessage::DecryptListed {
                    manifest,
                    metadata,
                    files,
                } => {
                    self.decrypt_running = false;
                    self.decrypt_progress_frac = 1.0;
                    self.decrypt_progress_label = format!("Loaded {} file(s)", files.len());
                    self.decrypt_status = format!(
                        "Unlocked '{}' ({}, {} files across {} chunks).",
                        metadata.backup_name,
                        manifest.format,
                        files.len(),
                        manifest.chunk_count
                    );
                    self.push_log(LogLevel::Success, self.decrypt_status.clone());
                    self.decrypt_manifest_info = Some(manifest);
                    self.decrypt_metadata_info = Some(metadata);
                    self.decrypt_listed_files = files;
                }
                WorkerMessage::DecryptEvent(ev) => match ev {
                    RestoreEvent::ManifestDecrypted { metadata } => {
                        self.decrypt_status = format!("Processing '{}'...", metadata.backup_name);
                    }
                    RestoreEvent::ChunkVerified {
                        chunk_index,
                        total_chunks,
                        encrypted_bytes,
                    } => {
                        let done = chunk_index + 1;
                        self.decrypt_progress_frac =
                            (done as f32 / total_chunks.max(1) as f32).clamp(0.0, 1.0);
                        self.decrypt_progress_label = format!(
                            "Verified chunk {done}/{total_chunks} ({})",
                            human_bytes(encrypted_bytes)
                        );
                    }
                    RestoreEvent::FileRestored {
                        relative_path,
                        bytes,
                    } => {
                        self.decrypt_progress_label =
                            format!("Restored {} ({})", relative_path, human_bytes(bytes));
                    }
                },
                WorkerMessage::DecryptDone(summary) => {
                    self.decrypt_running = false;
                    self.decrypt_progress_frac = 1.0;
                    self.decrypt_progress_label = "Completed".to_string();
                    self.decrypt_status = summary.clone();
                    self.push_log(LogLevel::Success, summary);
                }
                WorkerMessage::DecryptFailed(err) => {
                    self.decrypt_running = false;
                    self.decrypt_status = format!("Error: {err}");
                    self.decrypt_progress_label = "Failed".to_string();
                    self.push_log(LogLevel::Error, format!("Decrypt/Restore error: {err}"));
                }
            }
        }
    }

    fn render_encrypt_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        // Section 1: Google Drive OAuth Session
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("1. Google Drive Session (OAuth 2.0 + Windows DPAPI)")
                        .strong()
                        .size(14.5)
                        .color(Color32::from_rgb(226, 232, 240)),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let toggle_text = if self.oauth_panel_open {
                        "Hide Setup"
                    } else {
                        "Configure OAuth"
                    };
                    if ui.small_button(toggle_text).clicked() {
                        self.oauth_panel_open = !self.oauth_panel_open;
                    }
                });
            });

            if self.oauth_panel_open {
                ui.add_space(6.0);
                ui.label(
                    RichText::new(
                        "Load your Google Cloud OAuth Desktop App JSON (client_secret_*.json) once. Your refresh token is encrypted to your Windows account with DPAPI.",
                    )
                    .size(12.0)
                    .color(Color32::from_rgb(148, 163, 184)),
                );
                ui.add_space(8.0);

                egui::Grid::new("oauth_grid")
                    .num_columns(2)
                    .spacing([10.0, 8.0])
                    .show(ui, |ui| {
                        ui.label("Client ID:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.oauth_client_id)
                                .desired_width(480.0)
                                .hint_text("xxxx.apps.googleusercontent.com"),
                        );
                        ui.end_row();

                        ui.label("Client Secret:");
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.oauth_client_secret)
                                    .password(!self.show_oauth_secret)
                                    .desired_width(410.0)
                                    .hint_text("GOCSPX-... (from Google Cloud Desktop OAuth)"),
                            );
                            ui.checkbox(&mut self.show_oauth_secret, "Show");
                        });
                        ui.end_row();
                    });

                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(
                            !self.auth_in_progress && !self.backup_running,
                            egui::Button::new("Import OAuth JSON..."),
                        )
                        .clicked()
                    {
                        self.import_oauth_json();
                    }

                    if self.auth_in_progress {
                        if ui.button("Cancel Sign-In").clicked() {
                            self.auth_cancel.store(true, Ordering::Relaxed);
                        }
                        ui.spinner();
                        ui.label("Complete sign-in in your browser...");
                    } else {
                        let sign_in_btn = egui::Button::new(
                            RichText::new("Sign in with Google")
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .fill(Color32::from_rgb(37, 99, 235));
                        if ui
                            .add_enabled(!self.backup_running, sign_in_btn)
                            .clicked()
                        {
                            self.start_google_signin(ctx);
                        }
                    }
                });
            }
        });

        ui.add_space(10.0);

        // Section 2: Folder & Encryption Configuration
        card(ui, |ui| {
            ui.label(
                RichText::new("2. Source Folder & Encryption Settings")
                    .strong()
                    .size(14.5)
                    .color(Color32::from_rgb(226, 232, 240)),
            );
            ui.add_space(8.0);

            egui::Grid::new("backup_cfg_grid")
                .num_columns(2)
                .spacing([12.0, 8.0])
                .show(ui, |ui| {
                    ui.label("Source Folder:");
                    ui.horizontal(|ui| {
                        let path_text = self
                            .source_folder
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| {
                                "Drop a folder anywhere or click Browse...".to_string()
                            });
                        ui.label(RichText::new(path_text).color(
                            if self.source_folder.is_some() {
                                Color32::from_rgb(241, 245, 249)
                            } else {
                                Color32::from_rgb(148, 163, 184)
                            },
                        ));
                        if ui
                            .add_enabled(!self.backup_running, egui::Button::new("Browse Folder..."))
                            .clicked()
                        {
                            if let Some(dir) = rfd::FileDialog::new()
                                .set_title("Select Folder to Encrypt & Upload")
                                .pick_folder()
                            {
                                self.set_source_folder(dir, ctx);
                            }
                        }
                    });
                    ui.end_row();

                    if self.scanning_folder || self.source_scan.is_some() {
                        ui.label("Folder Summary:");
                        if self.scanning_folder {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label("Scanning folder size...");
                            });
                        } else if let Some(scan) = self.source_scan {
                            ui.label(
                                RichText::new(format!(
                                    "{} files · {} total",
                                    scan.total_files,
                                    human_bytes(scan.total_bytes)
                                ))
                                .color(Color32::from_rgb(56, 189, 248)),
                            );
                        }
                        ui.end_row();
                    }

                    ui.label("Destination:");
                    ui.horizontal(|ui| {
                        ui.add_enabled_ui(!self.backup_running, |ui| {
                            ui.selectable_value(
                                &mut self.target,
                                UploadTarget::GoogleDrive,
                                "Google Drive (Direct Stream)",
                            );
                            ui.selectable_value(
                                &mut self.target,
                                UploadTarget::LocalFolder,
                                "Local Folder (Offline Test)",
                            );
                        });
                    });
                    ui.end_row();

                    match self.target {
                        UploadTarget::GoogleDrive => {
                            ui.label("Drive Root Folder:");
                            ui.add_enabled(
                                !self.backup_running,
                                egui::TextEdit::singleline(&mut self.drive_root_folder)
                                    .desired_width(300.0),
                            );
                            ui.end_row();
                        }
                        UploadTarget::LocalFolder => {
                            ui.label("Local Output Dir:");
                            ui.horizontal(|ui| {
                                let out_txt = self
                                    .local_output_folder
                                    .as_ref()
                                    .map(|p| p.display().to_string())
                                    .unwrap_or_else(|| "Not selected".into());
                                ui.label(out_txt);
                                if ui
                                    .add_enabled(!self.backup_running, egui::Button::new("Choose..."))
                                    .clicked()
                                {
                                    if let Some(dir) = rfd::FileDialog::new()
                                        .set_title("Select Local Output Folder")
                                        .pick_folder()
                                    {
                                        self.local_output_folder = Some(dir);
                                    }
                                }
                            });
                            ui.end_row();
                        }
                    }

                    ui.label("Backup Name:");
                    ui.horizontal(|ui| {
                        ui.add_enabled(
                            !self.backup_running,
                            egui::TextEdit::singleline(&mut self.backup_label)
                                .desired_width(300.0)
                                .hint_text("auto_YYYYMMDD_HHMMSS"),
                        );
                        ui.add_enabled(
                            !self.backup_running,
                            egui::Checkbox::new(
                                &mut self.anonymous_drive_folder,
                                "Hide folder name on Drive",
                            ),
                        );
                    });
                    ui.end_row();

                    ui.label("Passphrase:");
                    ui.horizontal(|ui| {
                        ui.add_enabled(
                            !self.backup_running,
                            egui::TextEdit::singleline(&mut self.passphrase)
                                .password(!self.show_passphrase)
                                .desired_width(300.0)
                                .hint_text("Strong passphrase (min 8 chars)"),
                        );
                        ui.checkbox(&mut self.show_passphrase, "Show");
                        let (label, color) = passphrase_strength(&self.passphrase);
                        if !self.passphrase.is_empty() {
                            ui.label(RichText::new(label).color(color).strong());
                        }
                    });
                    ui.end_row();

                    ui.label("Confirm Passphrase:");
                    ui.horizontal(|ui| {
                        ui.add_enabled(
                            !self.backup_running,
                            egui::TextEdit::singleline(&mut self.confirm_passphrase)
                                .password(!self.show_passphrase)
                                .desired_width(300.0)
                                .hint_text("Re-enter passphrase"),
                        );
                        if !self.confirm_passphrase.is_empty()
                            && self.passphrase != self.confirm_passphrase
                        {
                            ui.label(
                                RichText::new("Does not match")
                                    .color(Color32::from_rgb(248, 113, 113)),
                            );
                        }
                    });
                    ui.end_row();

                    ui.label("Chunk Size:");
                    ui.horizontal(|ui| {
                        ui.add_enabled_ui(!self.backup_running, |ui| {
                            egui::ComboBox::from_id_salt("chunk_size_combo")
                                .selected_text(self.chunk_preset.label())
                                .show_ui(ui, |ui| {
                                    for preset in [
                                        ChunkSizePreset::Mb500,
                                        ChunkSizePreset::Mb250,
                                        ChunkSizePreset::Mb100,
                                        ChunkSizePreset::Gb1,
                                    ] {
                                        ui.selectable_value(
                                            &mut self.chunk_preset,
                                            preset,
                                            preset.label(),
                                        );
                                    }
                                });
                        });
                        ui.add_space(12.0);
                        ui.label("Compression:");
                        ui.add_enabled_ui(!self.backup_running, |ui| {
                            egui::ComboBox::from_id_salt("compression_combo")
                                .selected_text(self.compression_choice.label())
                                .show_ui(ui, |ui| {
                                    for choice in [
                                        CompressionChoice::ZstdFast,
                                        CompressionChoice::ZstdBalanced,
                                        CompressionChoice::None,
                                    ] {
                                        ui.selectable_value(
                                            &mut self.compression_choice,
                                            choice,
                                            choice.label(),
                                        );
                                    }
                                });
                        });
                    });
                    ui.end_row();

                    if self.target == UploadTarget::GoogleDrive {
                        ui.label("Manifest Storage:");
                        ui.vertical(|ui| {
                            ui.add_enabled_ui(!self.backup_running, |ui| {
                                egui::ComboBox::from_id_salt("manifest_mode_combo")
                                    .width(340.0)
                                    .selected_text(self.manifest_mode.label())
                                    .show_ui(ui, |ui| {
                                        for mode in [
                                            ManifestStorageMode::LocalOnly,
                                            ManifestStorageMode::DriveAndLocal,
                                            ManifestStorageMode::DriveOnly,
                                        ] {
                                            ui.selectable_value(
                                                &mut self.manifest_mode,
                                                mode,
                                                mode.label(),
                                            );
                                        }
                                    });
                            });
                            if self.manifest_mode == ManifestStorageMode::LocalOnly {
                                ui.label(
                                    RichText::new(
                                        "Drive receives encrypted chunks only (no salt/manifest). Keep your local manifest backed up—chunks cannot be decrypted without it.",
                                    )
                                    .size(11.0)
                                    .color(Color32::from_rgb(251, 191, 36)),
                                );
                            }
                        });
                        ui.end_row();

                        if self.manifest_mode.uses_local_dir() {
                            ui.label("Local Manifest Dir:");
                            ui.horizontal(|ui| {
                                let mdir_txt = self
                                    .local_manifest_folder
                                    .as_ref()
                                    .map(|p| p.display().to_string())
                                    .unwrap_or_else(|| "Not selected".into());
                                ui.label(
                                    RichText::new(mdir_txt)
                                        .color(Color32::from_rgb(203, 213, 225)),
                                );
                                if ui
                                    .add_enabled(!self.backup_running, egui::Button::new("Choose..."))
                                    .clicked()
                                {
                                    if let Some(dir) = rfd::FileDialog::new()
                                        .set_title("Select Local Manifest Folder")
                                        .pick_folder()
                                    {
                                        self.local_manifest_folder = Some(dir);
                                    }
                                }
                            });
                            ui.end_row();
                        }
                    }

                    ui.label("Auto-Delete Local:");
                    ui.vertical(|ui| {
                        let prev_mode = self.auto_delete;
                        ui.add_enabled_ui(!self.backup_running, |ui| {
                            egui::ComboBox::from_id_salt("auto_delete_combo")
                                .width(430.0)
                                .selected_text(auto_delete_label(self.auto_delete))
                                .show_ui(ui, |ui| {
                                    for mode in [
                                        AutoDeleteMode::Off,
                                        AutoDeleteMode::PerChunk,
                                        AutoDeleteMode::AfterAllChunks,
                                    ] {
                                        ui.selectable_value(
                                            &mut self.auto_delete,
                                            mode,
                                            auto_delete_label(mode),
                                        );
                                    }
                                });
                        });
                        if self.auto_delete != prev_mode {
                            self.auto_delete_confirmed = false;
                        }
                        if self.auto_delete != AutoDeleteMode::Off {
                            let desc = match self.auto_delete {
                                AutoDeleteMode::PerChunk => {
                                    "After each uploaded chunk commits, VaultDrive atomically updates a checkpoint manifest and permanently deletes every file finished in completed chunks (strictly keeping any mid-chunk file in progress)."
                                }
                                AutoDeleteMode::AfterAllChunks => {
                                    "Local source files stay untouched until EVERY chunk and the final manifest succeed, then all backed-up source files are permanently deleted."
                                }
                                AutoDeleteMode::Off => "",
                            };
                            ui.label(
                                RichText::new(desc)
                                    .size(11.0)
                                    .color(Color32::from_rgb(248, 113, 113)),
                            );
                            ui.add_enabled(
                                !self.backup_running,
                                egui::Checkbox::new(
                                    &mut self.auto_delete_confirmed,
                                    RichText::new(
                                        "Confirm: permanently delete local source files after verified upload",
                                    )
                                    .color(Color32::from_rgb(251, 191, 36)),
                                ),
                            );
                        }
                    });
                    ui.end_row();
                });
        });

        ui.add_space(10.0);

        // Section 3: Live Streaming Progress & Controls
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("3. Streaming Progress")
                        .strong()
                        .size(14.5)
                        .color(Color32::from_rgb(226, 232, 240)),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if self.backup_running {
                        let cancel_btn = egui::Button::new(
                            RichText::new("Cancel Backup")
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .fill(Color32::from_rgb(220, 38, 38));
                        if ui.add(cancel_btn).clicked() {
                            self.backup_cancel.store(true, Ordering::Relaxed);
                            self.status_line = "Cancelling backup...".to_string();
                        }
                    } else {
                        let ready = self.can_start_backup();
                        let cta_label = match self.target {
                            UploadTarget::GoogleDrive => "Encrypt & Stream to Google Drive",
                            UploadTarget::LocalFolder => "Encrypt to Local Folder",
                        };
                        let start_btn = egui::Button::new(
                            RichText::new(cta_label).strong().color(Color32::WHITE),
                        )
                        .fill(Color32::from_rgb(16, 185, 129))
                        .min_size(Vec2::new(220.0, 32.0));
                        let resp = ui.add_enabled(ready.is_ok(), start_btn);
                        if let Err(why) = ready {
                            resp.on_disabled_hover_text(why);
                        } else if resp.clicked() {
                            self.start_backup(ctx);
                        }
                    }
                });
            });

            ui.add_space(6.0);
            ui.label(RichText::new(&self.status_line).color(Color32::from_rgb(203, 213, 225)));

            if !self.current_file.is_empty() && self.backup_running {
                ui.label(
                    RichText::new(format!("Reading: {}", self.current_file))
                        .size(11.5)
                        .color(Color32::from_rgb(148, 163, 184)),
                );
            }

            ui.add_space(6.0);

            let overall_frac = if self.total_source_bytes > 0 {
                (self.source_bytes_read as f32 / self.total_source_bytes as f32).clamp(0.0, 1.0)
            } else if !self.backup_running && self.chunks_completed > 0 {
                1.0
            } else {
                0.0
            };
            ui.add(
                egui::ProgressBar::new(overall_frac)
                    .text(format!(
                        "Overall Source: {} / {} ({:.1}%)",
                        human_bytes(self.source_bytes_read),
                        human_bytes(self.total_source_bytes),
                        overall_frac * 100.0
                    ))
                    .animate(self.backup_running),
            );

            ui.add_space(6.0);

            let chunk_frac = if self.current_chunk_limit > 0 {
                (self.current_chunk_bytes as f32 / self.current_chunk_limit as f32).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let chunk_label = if self.current_chunk_filename.is_empty() {
                "Active Chunk: idle".to_string()
            } else {
                format!(
                    "Active Chunk ({}): {} / {}",
                    self.current_chunk_filename,
                    human_bytes(self.current_chunk_bytes),
                    human_bytes(self.current_chunk_limit)
                )
            };
            ui.add(egui::ProgressBar::new(chunk_frac).text(chunk_label));

            ui.add_space(8.0);

            let elapsed = self
                .backup_started_at
                .map(|t| t.elapsed().as_secs_f64())
                .unwrap_or(0.0);
            let mb_per_sec = if elapsed > 0.2 {
                (self.total_encrypted_bytes as f64 / (1024.0 * 1024.0)) / elapsed
            } else {
                0.0
            };
            ui.horizontal_wrapped(|ui| {
                stat_pill(
                    ui,
                    "Encrypted Streamed",
                    &human_bytes(self.total_encrypted_bytes),
                );
                stat_pill(ui, "Chunks Completed", &self.chunks_completed.to_string());
                stat_pill(ui, "Throughput", &format!("{mb_per_sec:.1} MiB/s"));
                stat_pill(ui, "Elapsed", &format_duration(elapsed as u64));
                if self.local_files_deleted > 0 {
                    stat_pill(
                        ui,
                        "Local Freed",
                        &format!(
                            "{} ({} files)",
                            human_bytes(self.local_bytes_freed),
                            self.local_files_deleted
                        ),
                    );
                }
            });
        });
    }

    fn render_decrypt_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        card(ui, |ui| {
            ui.label(
                RichText::new("1. Backup Manifest, Chunks & Passphrase (Supports v2 & v1)")
                    .strong()
                    .size(14.5)
                    .color(Color32::from_rgb(226, 232, 240)),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "For v2 backups, unlock your local manifest first to browse files and see the exact single 500 MiB chunk to download from Google Drive.",
                )
                .size(12.0)
                .color(Color32::from_rgb(148, 163, 184)),
            );
            ui.add_space(8.0);

            egui::Grid::new("decrypt_cfg_grid")
                .num_columns(2)
                .spacing([12.0, 8.0])
                .show(ui, |ui| {
                    ui.label("Manifest File:");
                    ui.horizontal(|ui| {
                        let txt = self
                            .decrypt_manifest_path
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| {
                                "Optional if manifest.vdrv.json is inside Chunks Folder".into()
                            });
                        ui.label(RichText::new(txt).color(
                            if self.decrypt_manifest_path.is_some() {
                                Color32::from_rgb(241, 245, 249)
                            } else {
                                Color32::from_rgb(148, 163, 184)
                            },
                        ));
                        if ui
                            .add_enabled(!self.decrypt_running, egui::Button::new("Select .vdrv.json..."))
                            .clicked()
                        {
                            let mut dialog = rfd::FileDialog::new()
                                .set_title("Select VaultDrive Manifest")
                                .add_filter("VaultDrive Manifest", &["json"]);
                            if let Some(dir) = &self.local_manifest_folder {
                                if dir.is_dir() {
                                    dialog = dialog.set_directory(dir);
                                }
                            }
                            if let Some(file) = dialog.pick_file() {
                                self.decrypt_manifest_path = Some(file);
                            }
                        }
                        if self.decrypt_manifest_path.is_some()
                            && ui
                                .add_enabled(!self.decrypt_running, egui::Button::new("Clear").small())
                                .clicked()
                        {
                            self.decrypt_manifest_path = None;
                        }
                    });
                    ui.end_row();

                    ui.label("Chunks Folder:");
                    ui.horizontal(|ui| {
                        let txt = self
                            .decrypt_chunks_dir
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| {
                                "Folder with downloaded chunk_*.vdrv file(s)".into()
                            });
                        ui.label(RichText::new(txt).color(
                            if self.decrypt_chunks_dir.is_some() {
                                Color32::from_rgb(241, 245, 249)
                            } else {
                                Color32::from_rgb(148, 163, 184)
                            },
                        ));
                        if ui
                            .add_enabled(!self.decrypt_running, egui::Button::new("Browse Chunks..."))
                            .clicked()
                        {
                            if let Some(dir) = rfd::FileDialog::new()
                                .set_title("Select Folder Containing Encrypted Chunks")
                                .pick_folder()
                            {
                                self.decrypt_chunks_dir = Some(dir);
                            }
                        }
                    });
                    ui.end_row();

                    ui.label("Restore Output Dir:");
                    ui.horizontal(|ui| {
                        let txt = self
                            .decrypt_output_dir
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| "Destination folder for decrypted files".into());
                        ui.label(RichText::new(txt).color(
                            if self.decrypt_output_dir.is_some() {
                                Color32::from_rgb(241, 245, 249)
                            } else {
                                Color32::from_rgb(148, 163, 184)
                            },
                        ));
                        if ui
                            .add_enabled(!self.decrypt_running, egui::Button::new("Choose Output..."))
                            .clicked()
                        {
                            if let Some(dir) = rfd::FileDialog::new()
                                .set_title("Select Restore Destination Folder")
                                .pick_folder()
                            {
                                self.decrypt_output_dir = Some(dir);
                            }
                        }
                    });
                    ui.end_row();

                    ui.label("Passphrase:");
                    ui.horizontal(|ui| {
                        ui.add_enabled(
                            !self.decrypt_running,
                            egui::TextEdit::singleline(&mut self.decrypt_passphrase)
                                .password(!self.decrypt_show_passphrase)
                                .desired_width(300.0)
                                .hint_text("Enter backup passphrase"),
                        );
                        ui.checkbox(&mut self.decrypt_show_passphrase, "Show");
                    });
                    ui.end_row();
                });

            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                let inspect_btn = egui::Button::new(
                    RichText::new("Unlock & List Files")
                        .strong()
                        .color(Color32::WHITE),
                )
                .fill(Color32::from_rgb(37, 99, 235));
                if ui
                    .add_enabled(!self.decrypt_running, inspect_btn)
                    .clicked()
                {
                    self.start_decrypt_inspect(ctx);
                }

                if ui
                    .add_enabled(!self.decrypt_running, egui::Button::new("Verify All Chunks"))
                    .clicked()
                {
                    self.start_decrypt_verify(ctx);
                }

                let filter_restore_btn = egui::Button::new(
                    RichText::new("Restore Filtered (Single-Chunk)")
                        .strong()
                        .color(Color32::WHITE),
                )
                .fill(Color32::from_rgb(16, 185, 129));
                if ui
                    .add_enabled(!self.decrypt_running, filter_restore_btn)
                    .clicked()
                {
                    self.start_decrypt_restore(true, ctx);
                }

                if ui
                    .add_enabled(!self.decrypt_running, egui::Button::new("Restore Full Folder"))
                    .clicked()
                {
                    self.start_decrypt_restore(false, ctx);
                }

                if self.decrypt_running {
                    ui.spinner();
                }
            });

            ui.add_space(8.0);
            ui.label(RichText::new(&self.decrypt_status).color(Color32::from_rgb(203, 213, 225)));
            ui.add_space(4.0);
            ui.add(
                egui::ProgressBar::new(self.decrypt_progress_frac)
                    .text(&self.decrypt_progress_label)
                    .animate(self.decrypt_running),
            );
        });

        ui.add_space(10.0);

        // Section 2: File Index Browser & Single-Chunk Lookup
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("2. File Index & Required Chunk Lookup")
                        .strong()
                        .size(14.5)
                        .color(Color32::from_rgb(226, 232, 240)),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.decrypt_filter_query)
                            .desired_width(280.0)
                            .hint_text("Filter: e.g. *.pdf, photos/2026/*"),
                    );
                    ui.label("Filter:");
                });
            });

            if let (Some(manifest), Some(meta)) =
                (&self.decrypt_manifest_info, &self.decrypt_metadata_info)
            {
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    stat_pill(ui, "Format", &manifest.format);
                    stat_pill(ui, "Source", &meta.source_folder_name);
                    stat_pill(ui, "Total Files", &meta.total_source_files.to_string());
                    stat_pill(ui, "Chunks", &manifest.chunk_count.to_string());
                });

                let filters: Vec<String> = self
                    .decrypt_filter_query
                    .split([',', ';'])
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();

                let mut matched_files = Vec::new();
                let mut required_chunks = BTreeSet::new();
                let mut matched_bytes = 0u64;
                for f in &self.decrypt_listed_files {
                    if matches_any_filter(&f.relative_path, &filters) {
                        matched_bytes += f.original_size;
                        for c in &f.chunks {
                            required_chunks.insert(c.clone());
                        }
                        matched_files.push(f);
                    }
                }

                ui.add_space(6.0);
                let chunk_summary = if required_chunks.is_empty() {
                    "None".to_string()
                } else {
                    required_chunks
                        .iter()
                        .take(8)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                        + if required_chunks.len() > 8 {
                            " ..."
                        } else {
                            ""
                        }
                };
                ui.label(
                    RichText::new(format!(
                        "Matched {} file(s) ({}) · Download {} of {} chunk(s): {}",
                        matched_files.len(),
                        human_bytes(matched_bytes),
                        required_chunks.len(),
                        manifest.chunk_count,
                        chunk_summary
                    ))
                    .size(12.0)
                    .color(Color32::from_rgb(56, 189, 248)),
                );

                ui.add_space(6.0);
                let row_height = 20.0;
                let reserved = if self.activity_log_open { 670.0 } else { 525.0 };
                let list_height = (ui.ctx().screen_rect().height() - reserved).clamp(210.0, 480.0);

                egui::Frame::new()
                    .fill(Color32::from_rgb(13, 20, 36))
                    .corner_radius(CornerRadius::same(8))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(38, 52, 74)))
                    .inner_margin(Margin::symmetric(8, 6))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        egui::ScrollArea::vertical()
                            .id_salt("manifest_files_scroll")
                            .auto_shrink([false, false])
                            .scroll_bar_visibility(
                                egui::scroll_area::ScrollBarVisibility::AlwaysVisible,
                            )
                            .min_scrolled_height(list_height)
                            .max_height(list_height)
                            .show_rows(ui, row_height, matched_files.len(), |ui, row_range| {
                                for idx in row_range {
                                    let f = matched_files[idx];
                                    let chunks_str = if f.chunks.is_empty() {
                                        "0-byte".to_string()
                                    } else if f.chunks.len() > 2 {
                                        format!(
                                            "{}..{} ({} chunks)",
                                            f.chunks.first().unwrap(),
                                            f.chunks.last().unwrap(),
                                            f.chunks.len()
                                        )
                                    } else {
                                        f.chunks.join(", ")
                                    };
                                    ui.horizontal(|ui| {
                                        ui.set_height(row_height);
                                        ui.label(
                                            RichText::new(format!(
                                                "{:>10}",
                                                human_bytes(f.original_size)
                                            ))
                                            .monospace()
                                            .size(11.5)
                                            .color(Color32::from_rgb(148, 163, 184)),
                                        );
                                        let chunk_lbl = ui.label(
                                            RichText::new(format!("[{chunks_str}]"))
                                                .monospace()
                                                .size(11.5)
                                                .color(Color32::from_rgb(52, 211, 153)),
                                        );
                                        if f.chunks.len() > 2 {
                                            chunk_lbl.on_hover_text(f.chunks.join(", "));
                                        }
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&f.relative_path)
                                                    .size(12.0)
                                                    .color(Color32::from_rgb(241, 245, 249)),
                                            )
                                            .truncate(),
                                        )
                                        .on_hover_text(&f.relative_path);
                                    });
                                }
                            });
                    });
            } else {
                ui.add_space(6.0);
                ui.label(
                    RichText::new(
                        "Click 'Unlock & List Files' above to inspect your backup and look up which chunk(s) to download.",
                    )
                    .size(12.0)
                    .color(Color32::from_rgb(148, 163, 184)),
                );
            }
        });
    }
}

impl eframe::App for VaultDriveApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_worker_messages();

        // Handle OS drag-and-drop folders/manifests onto the window.
        let dropped_paths: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        if !self.backup_running && !self.decrypt_running && !dropped_paths.is_empty() {
            match self.active_tab {
                ActiveTab::Encrypt => {
                    if let Some(first_dir) = dropped_paths.into_iter().find(|p| p.is_dir()) {
                        self.set_source_folder(first_dir, ctx);
                    }
                }
                ActiveTab::Decrypt => {
                    for p in dropped_paths {
                        if p.is_dir() {
                            self.decrypt_chunks_dir = Some(p);
                        } else if p.extension().and_then(|e| e.to_str()) == Some("json") {
                            self.decrypt_manifest_path = Some(p);
                        }
                    }
                }
            }
        }

        let hovering_file = ctx.input(|i| !i.raw.hovered_files.is_empty());

        // Top Header Bar with Mode Switcher Tabs
        egui::TopBottomPanel::top("header_bar")
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(15, 23, 42))
                    .inner_margin(Margin::symmetric(18, 12))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(30, 41, 59))),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("VaultDrive")
                                    .size(21.0)
                                    .strong()
                                    .color(Color32::from_rgb(241, 245, 249)),
                            );
                            badge(ui, "AES-256-GCM", Color32::from_rgb(16, 185, 129));
                            badge(ui, "Argon2id", Color32::from_rgb(56, 189, 248));
                            badge(ui, "v2 Random-Access · 500 MiB", Color32::from_rgb(168, 85, 247));
                        });
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            ui.selectable_value(
                                &mut self.active_tab,
                                ActiveTab::Encrypt,
                                RichText::new("  Encrypt & Upload  ").strong(),
                            );
                            ui.selectable_value(
                                &mut self.active_tab,
                                ActiveTab::Decrypt,
                                RichText::new("  Decrypt & Restore  ").strong(),
                            );
                        });
                    });

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if let Some(acc) = &self.account_info.clone() {
                            if ui.button("Sign Out").clicked() && !self.backup_running {
                                self.sign_out();
                            }
                            ui.add_space(6.0);
                            ui.vertical(|ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new("●")
                                            .color(Color32::from_rgb(52, 211, 153))
                                            .size(12.0),
                                    );
                                    ui.label(
                                        RichText::new(&acc.email)
                                            .strong()
                                            .color(Color32::from_rgb(226, 232, 240)),
                                    );
                                });
                                let quota_str = match acc.storage_limit_bytes {
                                    Some(limit) => format!(
                                        "Drive: {} / {}",
                                        human_bytes(acc.storage_used_bytes),
                                        human_bytes(limit)
                                    ),
                                    None => format!(
                                        "Drive Used: {}",
                                        human_bytes(acc.storage_used_bytes)
                                    ),
                                };
                                ui.label(
                                    RichText::new(quota_str)
                                        .size(11.0)
                                        .color(Color32::from_rgb(148, 163, 184)),
                                );
                            });
                        } else {
                            let label = if self.auth_in_progress {
                                "Waiting for browser..."
                            } else {
                                "Not connected"
                            };
                            badge(ui, label, Color32::from_rgb(245, 158, 11));
                        }
                    });
                });
            });

        // Collapsible Activity Log pill docked cleanly at the bottom (hidden by default;
        // clicking the title bar expands/collapses it and keeps it isolated from main content scroll).
        egui::TopBottomPanel::bottom("activity_log_panel")
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(11, 17, 32))
                    .inner_margin(Margin {
                        left: 16,
                        right: 16,
                        top: 4,
                        bottom: 12,
                    }),
            )
            .show(ctx, |ui| {
                egui::Frame::new()
                    .fill(Color32::from_rgb(19, 28, 46))
                    .corner_radius(CornerRadius::same(10))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(38, 52, 74)))
                    .inner_margin(Margin::symmetric(12, 8))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());

                        ui.horizontal(|ui| {
                            let clear_reserve = if self.activity_log_open { 58.0 } else { 0.0 };
                            let title_width = (ui.available_width() - clear_reserve).max(140.0);

                            let title_resp = ui
                                .allocate_ui_with_layout(
                                    Vec2::new(title_width, 24.0),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        let rect = ui.max_rect();
                                        let resp = ui.interact(
                                            rect,
                                            egui::Id::new("activity_log_title_bar"),
                                            egui::Sense::click(),
                                        );
                                        if resp.hovered() {
                                            ui.painter().rect_filled(
                                                rect.expand2(Vec2::new(4.0, 2.0)),
                                                CornerRadius::same(6),
                                                Color32::from_rgba_unmultiplied(51, 65, 85, 95),
                                            );
                                            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                                        }

                                        let chevron = if self.activity_log_open { "▾" } else { "▸" };
                                        ui.label(
                                            RichText::new(format!("{chevron}  Activity Log"))
                                                .strong()
                                                .size(13.5)
                                                .color(Color32::from_rgb(226, 232, 240)),
                                        );

                                        let (badge_color, last_preview) = match self.logs.last() {
                                            Some(last) => {
                                                let c = match last.level {
                                                    LogLevel::Info => {
                                                        Color32::from_rgb(148, 163, 184)
                                                    }
                                                    LogLevel::Success => {
                                                        Color32::from_rgb(52, 211, 153)
                                                    }
                                                    LogLevel::Warn => {
                                                        Color32::from_rgb(251, 191, 36)
                                                    }
                                                    LogLevel::Error => {
                                                        Color32::from_rgb(248, 113, 113)
                                                    }
                                                };
                                                (c, Some(last.message.as_str()))
                                            }
                                            None => (Color32::from_rgb(100, 116, 139), None),
                                        };
                                        badge(ui, &self.logs.len().to_string(), badge_color);

                                        let hint_width = 105.0;
                                        if !self.activity_log_open {
                                            if let Some(preview) = last_preview {
                                                let preview_w =
                                                    (ui.available_width() - hint_width).max(0.0);
                                                if preview_w > 40.0 {
                                                    ui.allocate_ui_with_layout(
                                                        Vec2::new(preview_w, 20.0),
                                                        egui::Layout::left_to_right(
                                                            egui::Align::Center,
                                                        ),
                                                        |ui| {
                                                            ui.add(
                                                                egui::Label::new(
                                                                    RichText::new(preview)
                                                                        .size(11.5)
                                                                        .color(Color32::from_rgb(
                                                                            148, 163, 184,
                                                                        )),
                                                                )
                                                                .truncate(),
                                                            );
                                                        },
                                                    );
                                                }
                                            }
                                        }

                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                let hint = if self.activity_log_open {
                                                    "Click title to hide"
                                                } else {
                                                    "Click to show"
                                                };
                                                ui.label(
                                                    RichText::new(hint)
                                                        .size(11.0)
                                                        .color(Color32::from_rgb(100, 116, 139)),
                                                );
                                            },
                                        );

                                        resp
                                    },
                                )
                                .inner;

                            if title_resp.clicked() {
                                self.activity_log_open = !self.activity_log_open;
                            }

                            if self.activity_log_open {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button("Clear").clicked() {
                                            self.logs.clear();
                                        }
                                    },
                                );
                            }
                        });

                        if self.activity_log_open {
                            ui.add_space(6.0);
                            egui::ScrollArea::vertical()
                                .id_salt("activity_log_scroll")
                                .auto_shrink([false, false])
                                .scroll_bar_visibility(
                                    egui::scroll_area::ScrollBarVisibility::AlwaysVisible,
                                )
                                .max_height(145.0)
                                .stick_to_bottom(true)
                                .show(ui, |ui| {
                                    for entry in &self.logs {
                                        let color = match entry.level {
                                            LogLevel::Info => Color32::from_rgb(203, 213, 225),
                                            LogLevel::Success => Color32::from_rgb(52, 211, 153),
                                            LogLevel::Warn => Color32::from_rgb(251, 191, 36),
                                            LogLevel::Error => Color32::from_rgb(248, 113, 113),
                                        };
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(
                                                RichText::new(format!("[{}]", entry.timestamp))
                                                    .monospace()
                                                    .size(11.5)
                                                    .color(Color32::from_rgb(100, 116, 139)),
                                            );
                                            ui.label(
                                                RichText::new(&entry.message)
                                                    .size(12.0)
                                                    .color(color),
                                            );
                                        });
                                    }
                                });
                        }
                    });
            });

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(11, 17, 32))
                    .inner_margin(Margin {
                        left: 16,
                        right: 16,
                        top: 14,
                        bottom: 8,
                    }),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("main_panel_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| match self.active_tab {
                        ActiveTab::Encrypt => self.render_encrypt_tab(ui, ctx),
                        ActiveTab::Decrypt => self.render_decrypt_tab(ui, ctx),
                    });
            });

        if hovering_file && !self.backup_running && !self.decrypt_running {
            let screen = ctx.screen_rect();
            let painter = ctx.layer_painter(egui::LayerId::new(
                egui::Order::Foreground,
                egui::Id::new("drop_overlay"),
            ));
            painter.rect_filled(
                screen,
                CornerRadius::ZERO,
                Color32::from_rgba_unmultiplied(15, 23, 42, 215),
            );
            let prompt = match self.active_tab {
                ActiveTab::Encrypt => "Drop folder here to encrypt & stream to Google Drive",
                ActiveTab::Decrypt => "Drop manifest (.vdrv.json) or chunks folder here",
            };
            painter.text(
                screen.center(),
                egui::Align2::CENTER_CENTER,
                prompt,
                egui::FontId::proportional(23.0),
                Color32::from_rgb(52, 211, 153),
            );
        }

        if self.backup_running
            || self.decrypt_running
            || self.auth_in_progress
            || self.scanning_folder
        {
            ctx.request_repaint_after(std::time::Duration::from_millis(120));
        }
    }
}

fn configure_visuals(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    let mut scroll = egui::style::ScrollStyle::solid();
    scroll.bar_width = 10.0;
    scroll.handle_min_length = 26.0;
    scroll.bar_inner_margin = 4.0;
    scroll.bar_outer_margin = 2.0;
    style.spacing.scroll = scroll;

    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = Color32::from_rgb(15, 23, 42);
    visuals.panel_fill = Color32::from_rgb(11, 17, 32);
    visuals.extreme_bg_color = Color32::from_rgb(15, 23, 42);
    visuals.widgets.noninteractive.bg_fill = Color32::from_rgb(30, 41, 59);
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(51, 65, 85);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(71, 85, 105);
    visuals.widgets.active.bg_fill = Color32::from_rgb(100, 116, 139);
    visuals.selection.bg_fill = Color32::from_rgb(37, 99, 235);
    style.visuals = visuals;
    ctx.set_style(style);
}

fn card(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(Color32::from_rgb(19, 28, 46))
        .corner_radius(CornerRadius::same(10))
        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(38, 52, 74)))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui);
        });
}

fn badge(ui: &mut egui::Ui, text: &str, accent: Color32) {
    let bg = Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 36);
    egui::Frame::new()
        .fill(bg)
        .corner_radius(CornerRadius::same(6))
        .stroke(Stroke::new(1.0_f32, accent))
        .inner_margin(Margin::symmetric(7, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(11.0).strong().color(accent));
        });
}

fn stat_pill(ui: &mut egui::Ui, label: &str, value: &str) {
    egui::Frame::new()
        .fill(Color32::from_rgb(15, 23, 42))
        .corner_radius(CornerRadius::same(6))
        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(38, 52, 74)))
        .inner_margin(Margin::symmetric(10, 5))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("{label}:"))
                        .size(11.5)
                        .color(Color32::from_rgb(148, 163, 184)),
                );
                ui.label(
                    RichText::new(value)
                        .size(12.0)
                        .strong()
                        .color(Color32::from_rgb(241, 245, 249)),
                );
            });
        });
}

fn passphrase_strength(pass: &str) -> (&'static str, Color32) {
    let len = pass.len();
    let has_upper = pass.chars().any(|c| c.is_uppercase());
    let has_lower = pass.chars().any(|c| c.is_lowercase());
    let has_digit = pass.chars().any(|c| c.is_ascii_digit());
    let has_sym = pass.chars().any(|c| !c.is_alphanumeric());
    let variety = has_upper as u8 + has_lower as u8 + has_digit as u8 + has_sym as u8;

    if len < 8 {
        ("Too short", Color32::from_rgb(248, 113, 113))
    } else if len >= 16 && variety >= 3 {
        ("Very Strong", Color32::from_rgb(52, 211, 153))
    } else if len >= 12 && variety >= 3 {
        ("Strong", Color32::from_rgb(56, 189, 248))
    } else {
        ("Fair (longer recommended)", Color32::from_rgb(251, 191, 36))
    }
}

fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{size:.2} {}", UNITS[unit])
    }
}

fn format_duration(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{h:02}:{m:02}:{s:02}")
    } else {
        format!("{m:02}:{s:02}")
    }
}

pub fn run_gui() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("VaultDrive — Encrypted Google Drive Backup & Recovery")
            .with_inner_size([900.0, 800.0])
            .with_min_inner_size([740.0, 620.0])
            .with_drag_and_drop(true),
        ..Default::default()
    };

    eframe::run_native(
        "VaultDrive",
        options,
        Box::new(|cc| Ok(Box::new(VaultDriveApp::new(cc)))),
    )
}
