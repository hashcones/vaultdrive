use std::fs;
use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use serde::de::DeserializeOwned;
use serde::Serialize;
use zeroize::Zeroizing;

use crate::error::{DriveError, Result};
use crate::oauth::{OAuthClientConfig, OAuthTokenSet};

const CLIENT_FILE: &str = "oauth_client.dpapi";
const SESSION_FILE: &str = "oauth_session.dpapi";

/// Persistent credential store protecting Google OAuth secrets with Windows DPAPI on Windows
/// (user-scoped `CryptProtectData`), and strict `0600` files on Unix for local dev/testing.
#[derive(Debug, Clone)]
pub struct TokenStore {
    base_dir: PathBuf,
}

impl TokenStore {
    pub fn default_store() -> Result<Self> {
        let proj = ProjectDirs::from("com", "VaultDrive", "VaultDrive").ok_or_else(|| {
            DriveError::TokenStore("unable to resolve OS application data directory".into())
        })?;
        let base_dir = proj.config_dir().to_path_buf();
        fs::create_dir_all(&base_dir)?;
        Ok(Self { base_dir })
    }

    pub fn with_dir(base_dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&base_dir)?;
        Ok(Self { base_dir })
    }

    pub fn storage_dir(&self) -> &Path {
        &self.base_dir
    }

    pub fn save_client_config(&self, cfg: &OAuthClientConfig) -> Result<()> {
        self.save_protected(CLIENT_FILE, cfg)
    }

    pub fn load_client_config(&self) -> Result<Option<OAuthClientConfig>> {
        self.load_protected(CLIENT_FILE)
    }

    pub fn save_session(&self, tokens: &OAuthTokenSet) -> Result<()> {
        self.save_protected(SESSION_FILE, tokens)
    }

    pub fn load_session(&self) -> Result<Option<OAuthTokenSet>> {
        self.load_protected(SESSION_FILE)
    }

    pub fn clear_session(&self) -> Result<()> {
        let path = self.base_dir.join(SESSION_FILE);
        if path.exists() {
            fs::remove_file(path)?;
        }
        Ok(())
    }

    fn save_protected<T: Serialize>(&self, filename: &str, value: &T) -> Result<()> {
        fs::create_dir_all(&self.base_dir)?;
        let plaintext = Zeroizing::new(serde_json::to_vec(value)?);
        let protected = protect_bytes(&plaintext)?;
        let path = self.base_dir.join(filename);
        write_private_file(&path, &protected)?;
        Ok(())
    }

    fn load_protected<T: DeserializeOwned>(&self, filename: &str) -> Result<Option<T>> {
        let path = self.base_dir.join(filename);
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read(&path)?;
        let plaintext = unprotect_bytes(&raw)?;
        let parsed: T = serde_json::from_slice(&plaintext)?;
        Ok(Some(parsed))
    }
}

#[cfg(windows)]
const DPAPI_ENTROPY: &[u8] = b"VaultDrive-OAuth-DPAPI-v1";

#[cfg(windows)]
fn protect_bytes(plaintext: &[u8]) -> Result<Vec<u8>> {
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let mut input_copy = Zeroizing::new(plaintext.to_vec());
    let data_in = CRYPT_INTEGER_BLOB {
        cbData: input_copy
            .len()
            .try_into()
            .map_err(|_| DriveError::TokenStore("payload too large for DPAPI".into()))?,
        pbData: input_copy.as_mut_ptr(),
    };
    let mut entropy_copy = DPAPI_ENTROPY.to_vec();
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: entropy_copy.len() as u32,
        pbData: entropy_copy.as_mut_ptr(),
    };
    let mut data_out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    let ok = unsafe {
        CryptProtectData(
            &data_in,
            ptr::null(),
            &entropy,
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
    };
    if ok == 0 || data_out.pbData.is_null() {
        return Err(DriveError::TokenStore(
            "Windows DPAPI CryptProtectData failed".into(),
        ));
    }

    let result = unsafe {
        let slice = std::slice::from_raw_parts(data_out.pbData, data_out.cbData as usize);
        let out = slice.to_vec();
        LocalFree(data_out.pbData as _);
        out
    };
    Ok(result)
}

#[cfg(windows)]
fn unprotect_bytes(ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let mut input_copy = ciphertext.to_vec();
    let data_in = CRYPT_INTEGER_BLOB {
        cbData: input_copy
            .len()
            .try_into()
            .map_err(|_| DriveError::TokenStore("payload too large for DPAPI".into()))?,
        pbData: input_copy.as_mut_ptr(),
    };
    let mut entropy_copy = DPAPI_ENTROPY.to_vec();
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: entropy_copy.len() as u32,
        pbData: entropy_copy.as_mut_ptr(),
    };
    let mut data_out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &data_in,
            ptr::null_mut(),
            &entropy,
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
    };
    if ok == 0 || data_out.pbData.is_null() {
        return Err(DriveError::TokenStore(
            "Windows DPAPI CryptUnprotectData failed (token may belong to another Windows user)"
                .into(),
        ));
    }

    let result = unsafe {
        let slice = std::slice::from_raw_parts(data_out.pbData, data_out.cbData as usize);
        let out = Zeroizing::new(slice.to_vec());
        // Wipe DPAPI buffer before freeing.
        ptr::write_bytes(data_out.pbData, 0, data_out.cbData as usize);
        LocalFree(data_out.pbData as _);
        out
    };
    Ok(result)
}

#[cfg(not(windows))]
fn protect_bytes(plaintext: &[u8]) -> Result<Vec<u8>> {
    Ok(plaintext.to_vec())
}

#[cfg(not(windows))]
fn unprotect_bytes(ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(ciphertext.to_vec()))
}

fn write_private_file(path: &Path, data: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(data)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, data)?;
        Ok(())
    }
}
