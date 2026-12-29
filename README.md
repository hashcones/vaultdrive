# VaultDrive

**Zero-knowledge, streaming 500 MiB encrypted folder backups directly to Google Drive — in one standalone Windows executable.**

Written in Rust. Encrypts every byte in RAM with **AES-256-GCM** + **Argon2id** before it ever touches the network, writes **zero temporary files** to your disk, and lets you recover either a **single file from a single 500 MiB chunk** or an entire folder from the same `vaultdrive.exe`.

![VaultDrive — Encrypt & Upload Tab](docs/screenshot.png)
*Main **Encrypt & Upload** tab — streaming 500 MiB encrypted chunks straight to Google Drive with optional per-chunk Auto-Delete and a collapsible Activity Log.*

---

## Why VaultDrive?

* **One portable `.exe` (~7.4 MiB):** Double-click `vaultdrive.exe` for the native GUI (**Encrypt & Upload** + **Decrypt & Restore** tabs), or pass arguments in PowerShell/CMD to script recovery. No runtime or installer required.
* **100% client-side encryption, zero temp files:** Streams `folder → smart Zstd → AES-256-GCM (500 MiB chunks) → Google Drive resumable upload (8 MiB slices)` directly in RAM (~30–40 MiB peak during streaming).
* **Single-chunk random-access recovery (`v2`):** Need one file out of a 90 GB backup? Unlock your manifest to see which exact 500 MiB chunk holds it, download *only that chunk* from Google Drive, and restore just that file.
* **Split-knowledge local manifests:** By default, `manifest.vdrv.json` (containing your Argon2id salt and encrypted file index) stays **on your PC** and is never uploaded to Google Drive—Drive only ever stores opaque `.vdrv` ciphertext blobs.
* **Windows DPAPI session protection:** Your Google OAuth refresh token is encrypted to your Windows user account via Win32 `CryptProtectData` and uses the least-privilege `drive.file` scope (VaultDrive cannot read your unrelated Drive files).

---

## Quick Start (Windows)

### 1. Download
Grab **`vaultdrive.exe`** from the [**Latest Release**](https://github.com/hashcones/vaultdrive/releases/latest) and double-click it.
*(Optional: verify the download against `SHA256SUMS.txt` using `Get-FileHash .\vaultdrive.exe` in PowerShell.)*

### 2. Connect Google Drive (One-Time Setup)
VaultDrive talks directly from your PC to Google's API with no third-party server, so you use your own free Google Cloud Desktop OAuth client (~2 minutes):

1. Open [Google Cloud Console](https://console.cloud.google.com/) and create a project (e.g., `VaultDrive`).
2. Go to **APIs & Services → Library**, search **Google Drive API**, and click **Enable**.
3. Go to **APIs & Services → OAuth consent screen**, choose **External**, set an app name, and add your Gmail under **Test users**.
4. Go to **APIs & Services → Credentials → + Create Credentials → OAuth client ID**:
   * Application type: **Desktop app** → **Create** → **Download JSON**.
5. In **`vaultdrive.exe`**, click **Import OAuth JSON...**, choose the downloaded file, and click **Sign in with Google**.
   * Your browser opens for consent and saves your session securely with Windows DPAPI—you won't need to sign in again.

> **Want to test offline first?** Switch **Destination** to **Local Folder (Offline Test)** to try streaming encryption and recovery locally before setting up Google OAuth.

---

## How to Encrypt & Upload a Folder

1. Open the **Encrypt & Upload** tab and **drag & drop a folder** onto the window (or click **Browse Folder...**).
2. Enter a strong **Passphrase** and confirm it.
3. Choose your options (defaults work great for almost everyone):
   * **Chunk Size:** `500 MiB (Recommended)` (also supports `100 MiB`, `250 MiB`, `1 GiB`).
   * **Compression:** `Zstd Fast (Level 3)` — reuses a single Zstd context for speed and automatically skips already-compressed media/archives (`.mp4`, `.mkv`, `.jpg`, `.zip`, `.7z`, etc.) and tiny `< 256 B` files.
   * **Manifest Storage:**
     * **Local Only *(default, highest privacy)*:** Saves `<backup_name>.vdrv.json` to `Documents\VaultDrive-Manifests` and **never uploads it to Drive**. ⚠️ *Back up your local manifests (e.g., USB drive or password manager) — Drive chunks cannot be decrypted without the manifest's salt.*
     * **Google Drive + Local Copy:** Uploads the manifest alongside your chunks and keeps a local copy.
     * **Google Drive Only:** Uploads the manifest with your chunks so you can restore on any new PC with just your Google account + passphrase.
   * **Auto-Delete Local *(optional, requires confirmation)*:**
     * **Off *(default)*:** Keeps all local source files untouched.
     * **Per Chunk:** After each 500 MiB chunk commits to Google Drive, atomically writes a crash-safe checkpoint manifest and deletes every file 100% finished in completed chunks (strictly preserving any file currently being processed mid-chunk).
     * **After All Chunks:** Keeps all local files untouched until every chunk and the final manifest succeed, then deletes all backed-up source files and prunes empty subdirectories.
   * **Hide folder name on Drive:** Names the remote Drive folder generically (`vault_YYYYMMDD_HHMMSS`) instead of your local folder's name.
4. Click **Encrypt & Stream to Google Drive**.

---

## How to Decrypt & Restore

![VaultDrive — Decrypt & Restore Tab](docs/screenshot-decrypt.png)
***Decrypt & Restore** tab — unlock any local `v1`/`v2` manifest to browse files, filter by pattern, see the exact chunk(s) required, and run single-chunk or full restores.*

### Option A: Inside the GUI (Easiest)
1. Switch to the **Decrypt & Restore** tab in `vaultdrive.exe`.
2. Select your **Manifest File** (`.vdrv.json`), enter your **Passphrase**, and click **Unlock & List Files**.
   * For `v2` backups, you don't need any chunks downloaded yet!
3. **To restore a single file or folder:** Type a filter (e.g. `*.pdf` or `photos/2026/*`). VaultDrive tells you the exact chunk filename(s) to download from Google Drive (for example, `chunk_000117.vdrv`). Download *only those chunk(s)* into a local folder, select **Chunks Folder** + **Restore Output Dir**, and click **Restore Filtered (Single-Chunk)**.
4. **To restore everything:** Download all chunks for the backup into a folder and click **Restore Full Folder** (or **Verify All Chunks** to cryptographically audit integrity without writing files).

### Option B: Command-Line Mode (Same `vaultdrive.exe`)

```powershell
# 1. List files & find which chunk(s) to download (zero chunks required on v2)
.\vaultdrive.exe -m "C:\Users\You\Documents\VaultDrive-Manifests\MyBackup.vdrv.json" list --filter "*.pdf"

# 2. Single-chunk restore (only the required chunk(s) need to be in C:\TempChunks)
.\vaultdrive.exe -m "C:\Users\You\Documents\VaultDrive-Manifests\MyBackup.vdrv.json" restore --input "C:\TempChunks" --output "C:\Restored" --filter "docs/tax_2026.pdf"

# 3. Verify all chunks & per-file SHA-256 checksums (no disk writes)
.\vaultdrive.exe -m "C:\Users\You\Documents\VaultDrive-Manifests\MyBackup.vdrv.json" verify --input "C:\Downloads\MyBackup"

# 4. Full folder restore (omit -m if manifest.vdrv.json is inside the chunks folder)
.\vaultdrive.exe restore --input "C:\Downloads\MyBackup" --output "C:\Restored"
```

> **Backward compatibility:** `vaultdrive.exe` automatically detects both `vaultdrive-v2` (random-access) and legacy `vaultdrive-v1` backups.

---

## Security Summary

| Layer | Implementation |
| :--- | :--- |
| **Key Derivation** | **Argon2id** (`64 MiB` RAM, `3` iterations, `4` lanes) + random 128-bit salt per backup |
| **Subkey Isolation** | **HKDF-SHA256** derives independent 256-bit keys per chunk `(backup_id, chunk_index)` and for the manifest |
| **Authenticated Cipher** | **AES-256-GCM** in 1 MiB frames with AAD binding `magic`, `version`, `backup_id`, `chunk_index`, `frame_index`, `frame_flags`, and `plaintext_len` |
| **Tamper & Truncation** | Rejects modified bits, swapped chunks, truncated streams, trailing bytes, or altered manifests; verifies per-file + per-chunk **SHA-256** |
| **Memory Hygiene** | Master & derived keys wiped on drop via `zeroize` |
| **Drive Metadata** | File contents, filenames, directory trees, file counts, and sizes are hidden from Google Drive |
| **OAuth Storage** | PKCE (`S256`) loopback login; tokens encrypted locally via **Windows DPAPI** (`drive.file` scope) |

---

## Build from Source

Requires [Rust (rustup)](https://rustup.rs/):

```powershell
git clone https://github.com/hashcones/vaultdrive.git
cd vaultdrive

# Run unit, crypto tamper, single-chunk restore, and CLI tests
cargo test --workspace

# Build single optimized Windows executable
cargo build --release -p vaultdrive
# Output: target\release\vaultdrive.exe
```

### Repository Layout

```text
vaultdrive/
├── crates/
│   ├── vault-core/    # Streaming v2/v1 encryption, Argon2id/HKDF/AES-256-GCM, random-access restore
│   ├── vault-gdrive/  # Google OAuth 2.0 PKCE, Windows DPAPI token store, 8 MiB resumable Drive sink
│   └── vaultdrive/    # Unified single-binary Windows GUI + CLI (`vaultdrive.exe`)
├── docs/              # App screenshot
└── .github/workflows/ # Automated Windows x64 test & release workflow
```

## License

MIT
