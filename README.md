# VaultDrive

A fast, standalone Windows desktop application written in **Rust** that **encrypts folders on the fly into 500 MiB authenticated chunks** and streams them directly into your authenticated **Google Drive** session—with **zero temporary files** written to local disk.

## Workspace Layout

```text
vaultdrive/
├── crates/
│   ├── vault-core/      # Streaming tar -> optional Zstd -> AES-256-GCM 500 MiB chunker & verified restorer
│   ├── vault-gdrive/    # Google OAuth 2.0 (PKCE), Windows DPAPI token store, 8 MiB resumable Drive uploader
│   ├── vault-gui/       # `vault-uploader.exe` — native Windows desktop GUI (eframe/egui + native folder picker)
│   └── vault-decrypt/   # `vault-decrypt.exe` — tiny standalone offline recovery & verification CLI
└── .cargo/config.toml   # MinGW-w64 cross-compilation config for Windows x86_64
```

## Security Architecture

- **Key Derivation:** **Argon2id** (`64 MiB` memory, `3` iterations, `4` lanes) with a random 128-bit salt per backup.
- **Per-Chunk Domain Separation:** **HKDF-SHA256** derives an independent 256-bit key for the manifest and for every single chunk `(backup_id, chunk_index)`.
- **Authenticated Streaming Encryption:** **AES-256-GCM** in 1 MiB authenticated frames, packed strictly within the configured chunk ceiling (default **500 MiB** = `524,288,000` bytes).
- **Tamper / Reorder / Truncation Protection:**
  - Every frame authenticates its chunk header (`magic`, `version`, `compression`, `backup_id`, `chunk_index`), `frame_index`, `frame_flags` (`NORMAL`, `END_OF_CHUNK`, `END_OF_STREAM`), and `plaintext_len` as AAD.
  - Sensitive metadata (original folder name, file count, chunk list, and per-chunk **SHA-256** digests) is stored **AEAD-encrypted** inside `manifest.vdrv.json`.
  - All key material is wiped from memory on drop using `zeroize`.
- **Zero Temp Files & Low RAM:**
  - Folder bytes stream directly through `tar` → optional `Zstd` → `ChunkedEncryptor` → `DriveResumableSink` (uploading in **8 MiB** resumable HTTP slices with automatic retry, backoff, and `Content-Range: bytes */*` resume recovery).
- **Windows DPAPI Session Protection:**
  - Google OAuth refresh tokens and client credentials are encrypted to your local Windows user account via Win32 `CryptProtectData` (`CRYPTPROTECT_UI_FORBIDDEN`) under `%APPDATA%\VaultDrive\VaultDrive\config\`.
  - Uses the least-privilege `https://www.googleapis.com/auth/drive.file` scope (VaultDrive only touches folders/files it creates and cannot read your unrelated Drive files).

## One-Time Google Drive OAuth Setup

Because VaultDrive runs locally on your PC without any third-party backend server, you connect it directly to Google using your own free Google Cloud OAuth Desktop Client:

1. Go to [Google Cloud Console](https://console.cloud.google.com/) and create a project (e.g., `VaultDrive`).
2. Navigate to **APIs & Services → Library**, search for **Google Drive API**, and click **Enable**.
3. Navigate to **APIs & Services → OAuth consent screen**:
   - Choose **External**, fill in an app name (e.g., `VaultDrive`) and your email.
   - Under **Test users**, add your own Google account email address.
4. Navigate to **APIs & Services → Credentials → + Create Credentials → OAuth client ID**:
   - Application type: **Desktop app**.
   - Click **Create**, then click **Download JSON** (`client_secret_....json`).
5. Open **`vault-uploader.exe`**, click **Import OAuth JSON...**, select that JSON file, and click **Sign in with Google**.
   - Your default browser will open, ask you to approve access, and redirect back to `127.0.0.1` automatically.
   - Your session is saved with Windows DPAPI—you won't need to sign in again on future runs.

## Using `vault-uploader.exe` (Windows GUI)

1. Double-click `vault-uploader.exe` (no runtime or installer needed).
2. Drag and drop any folder onto the window (or click **Browse Folder...**).
3. Enter a strong passphrase (and confirm it).
4. Keep **500 MiB (Recommended)** chunk size and **Zstd Fast** (automatically reuses a single Zstd context across files and skips already-compressed media/archives & tiny `<256 B` files).
5. Choose **Manifest Storage**:
   - **Local Only (Never upload manifest to Drive)** *(default)* — uploads only opaque `.vdrv` ciphertext chunks to Google Drive and saves `<backup_name>.vdrv.json` locally (default `Documents\VaultDrive-Manifests`). Keep this local manifest backed up: without its salt, Drive chunks cannot be decrypted.
   - **Google Drive + Local Copy** — uploads `manifest.vdrv.json` alongside chunks and also keeps a local copy.
   - **Google Drive Only** — uploads `manifest.vdrv.json` alongside chunks for pure cloud disaster recovery.
6. Click **Encrypt & Stream to Google Drive**.
   - *Tip:* You can switch Destination to **Local Folder (Offline Test)** to test the streaming chunk encryption and `vault-decrypt.exe` recovery immediately before setting up Google OAuth.

## Offline Recovery with `vault-decrypt.exe` (v2 Single-Chunk & Full Restore + v1 Compatible)

### Single-File / Single-Chunk Restore (`v2` backups — download ONLY the chunk you need!)

1. **Inspect your local manifest** (no chunks downloaded yet!) to find the exact chunk file(s) holding the file you want:
   ```powershell
   .\vault-decrypt.exe -m C:\Users\You\Documents\VaultDrive-Manifests\MyBackup.vdrv.json list --filter "*.pdf"
   ```
   VaultDrive prints the matching file(s) and the exact chunk filename(s) to download from Google Drive (for example, `chunk_000117.vdrv` out of 185 chunks).
2. Download **only that chunk file** from Google Drive into a folder (e.g. `C:\TempChunks`) and run:
   ```powershell
   .\vault-decrypt.exe -m C:\Users\You\Documents\VaultDrive-Manifests\MyBackup.vdrv.json restore --input C:\TempChunks --output C:\Restored --filter "docs/tax_2026.pdf"
   ```
   `vault-decrypt.exe` seeks directly to the file's encrypted AES-256-GCM frames inside that single chunk, authenticates every frame, verifies the file's SHA-256, and writes only the requested file.

### Full Folder Restore & Verification (`v1` & `v2` backups)

Download the backup folder from Google Drive (containing `chunk_000001.vdrv`, `chunk_000002.vdrv`, ...) onto any machine, then run:

```powershell
# If the manifest was kept locally (pass --manifest / -m):
.\vault-decrypt.exe -m C:\Users\You\Documents\VaultDrive-Manifests\MyBackup.vdrv.json info
.\vault-decrypt.exe -m C:\Users\You\Documents\VaultDrive-Manifests\MyBackup.vdrv.json verify --input C:\Backups\MyBackup
.\vault-decrypt.exe -m C:\Users\You\Documents\VaultDrive-Manifests\MyBackup.vdrv.json restore --input C:\Backups\MyBackup --output C:\Restored\MyFolder

# Or if manifest.vdrv.json is already inside the backup folder:
.\vault-decrypt.exe info --input C:\Backups\MyBackup
.\vault-decrypt.exe verify --input C:\Backups\MyBackup
.\vault-decrypt.exe restore --input C:\Backups\MyBackup --output C:\Restored\MyFolder
```

*(Note: `vault-decrypt.exe` automatically detects `vaultdrive-v1` vs `vaultdrive-v2` manifests, so all `v0.1.0` backups remain 100% compatible—and `--filter` also works on `v1` backups to extract only matching files without unpacking the rest to disk.)*

## Building & Running Tests Yourself

On Windows (with [rustup](https://rustup.rs/)):

```powershell
# Run all unit & streaming encryption/tamper tests
cargo test -p vault-core -p vault-gdrive -p vault-decrypt

# Build optimized release binaries
cargo build --release --workspace
# Outputs:
#   target\release\vault-uploader.exe
#   target\release\vault-decrypt.exe
```

Cross-compiling for Windows from Ubuntu/Debian Linux:

```bash
sudo apt-get install -y mingw-w64
rustup target add x86_64-pc-windows-gnu
cargo build --release --target x86_64-pc-windows-gnu -p vault-gui -p vault-decrypt
```
