use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::error::{DriveError, Result};

pub const DEFAULT_AUTH_URI: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const DEFAULT_TOKEN_URI: &str = "https://oauth2.googleapis.com/token";
/// Least-privilege scope: access only files/folders created by VaultDrive plus Drive account quota.
pub const DRIVE_FILE_SCOPE: &str = "https://www.googleapis.com/auth/drive.file";

/// OAuth 2.0 Desktop Application credentials obtained from Google Cloud Console.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthClientConfig {
    pub client_id: String,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default = "default_auth_uri")]
    pub auth_uri: String,
    #[serde(default = "default_token_uri")]
    pub token_uri: String,
}

fn default_auth_uri() -> String {
    DEFAULT_AUTH_URI.to_string()
}

fn default_token_uri() -> String {
    DEFAULT_TOKEN_URI.to_string()
}

#[derive(Deserialize)]
struct GoogleInstalledWrapper {
    installed: Option<GoogleRawClient>,
    web: Option<GoogleRawClient>,
}

#[derive(Deserialize)]
struct GoogleRawClient {
    client_id: String,
    client_secret: Option<String>,
    auth_uri: Option<String>,
    token_uri: Option<String>,
}

impl OAuthClientConfig {
    /// Parse a Google Cloud OAuth `client_secret_*.json` (Desktop App) or flat client JSON.
    pub fn from_google_json(raw: &str) -> Result<Self> {
        if let Ok(wrapper) = serde_json::from_str::<GoogleInstalledWrapper>(raw) {
            if let Some(c) = wrapper.installed.or(wrapper.web) {
                return Ok(Self {
                    client_id: c.client_id.trim().to_string(),
                    client_secret: c
                        .client_secret
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty()),
                    auth_uri: c.auth_uri.unwrap_or_else(default_auth_uri),
                    token_uri: c.token_uri.unwrap_or_else(default_token_uri),
                });
            }
        }
        let cfg: OAuthClientConfig = serde_json::from_str(raw)?;
        if cfg.client_id.trim().is_empty() {
            return Err(DriveError::OAuth(
                "client_id is empty in OAuth JSON".to_string(),
            ));
        }
        Ok(cfg)
    }

    pub fn manual(client_id: String, client_secret: Option<String>) -> Result<Self> {
        let client_id = client_id.trim().to_string();
        if client_id.is_empty() {
            return Err(DriveError::OAuth("Client ID cannot be empty".into()));
        }
        let client_secret = client_secret
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Ok(Self {
            client_id,
            client_secret,
            auth_uri: default_auth_uri(),
            token_uri: default_token_uri(),
        })
    }
}

/// Active OAuth 2.0 access + refresh token session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthTokenSet {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at_utc: DateTime<Utc>,
    pub token_type: String,
    pub scope: Option<String>,
}

impl OAuthTokenSet {
    /// Returns true if the access token is expired or within 2 minutes of expiring.
    pub fn needs_refresh(&self) -> bool {
        Utc::now() + ChronoDuration::seconds(120) >= self.expires_at_utc
    }
}

#[derive(Deserialize)]
struct TokenEndpointResponse {
    access_token: String,
    expires_in: i64,
    refresh_token: Option<String>,
    scope: Option<String>,
    token_type: Option<String>,
}

#[derive(Deserialize)]
struct TokenEndpointError {
    error: Option<String>,
    error_description: Option<String>,
}

fn random_url_safe(len_bytes: usize) -> String {
    let mut buf = vec![0u8; len_bytes];
    OsRng.fill_bytes(&mut buf);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

fn pkce_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
}

/// Run an interactive Google OAuth 2.0 Desktop PKCE browser login with a local loopback redirect.
pub fn authenticate_interactive(
    http: &reqwest::blocking::Client,
    client_cfg: &OAuthClientConfig,
    cancel: Arc<AtomicBool>,
) -> Result<OAuthTokenSet> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let local_port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;

    let redirect_uri = format!("http://127.0.0.1:{local_port}/callback");
    let code_verifier = random_url_safe(32);
    let code_challenge = pkce_challenge(&code_verifier);
    let expected_state = random_url_safe(16);

    let mut auth_url = Url::parse(&client_cfg.auth_uri)?;
    auth_url
        .query_pairs_mut()
        .append_pair("client_id", &client_cfg.client_id)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("response_type", "code")
        .append_pair("scope", DRIVE_FILE_SCOPE)
        .append_pair("access_type", "offline")
        .append_pair("prompt", "consent")
        .append_pair("code_challenge", &code_challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", &expected_state);

    open::that(auth_url.as_str())
        .map_err(|e| DriveError::OAuth(format!("failed to open system browser: {e}")))?;

    let deadline = Instant::now() + Duration::from_secs(300);
    let auth_code = wait_for_oauth_callback(&listener, &expected_state, &cancel, deadline)?;

    exchange_authorization_code(http, client_cfg, &auth_code, &redirect_uri, &code_verifier)
}

fn wait_for_oauth_callback(
    listener: &TcpListener,
    expected_state: &str,
    cancel: &AtomicBool,
    deadline: Instant,
) -> Result<String> {
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(DriveError::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(DriveError::OAuth(
                "timed out waiting for Google sign-in callback (5 minutes)".into(),
            ));
        }

        match listener.accept() {
            Ok((mut stream, _)) => {
                if let Some(code) = handle_callback_connection(&mut stream, expected_state)? {
                    return Ok(code);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(120));
            }
            Err(e) => return Err(DriveError::Io(e)),
        }
    }
}

fn handle_callback_connection(
    stream: &mut TcpStream,
    expected_state: &str,
) -> Result<Option<String>> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut buf = [0u8; 8192];
    let n = match stream.read(&mut buf) {
        Ok(0) => return Ok(None),
        Ok(n) => n,
        Err(_) => return Ok(None),
    };

    let req_str = String::from_utf8_lossy(&buf[..n]);
    let first_line = req_str.lines().next().unwrap_or("");
    let target = first_line.split_whitespace().nth(1).unwrap_or("/");

    if !target.starts_with("/callback") {
        let _ = write_http_response(stream, "404 Not Found", "text/plain", "Not Found");
        return Ok(None);
    }

    let parsed = Url::parse(&format!("http://127.0.0.1{target}"))?;
    let mut code: Option<String> = None;
    let mut state: Option<String> = None;
    let mut error: Option<String> = None;

    for (k, v) in parsed.query_pairs() {
        match k.as_ref() {
            "code" => code = Some(v.into_owned()),
            "state" => state = Some(v.into_owned()),
            "error" => error = Some(v.into_owned()),
            _ => {}
        }
    }

    if let Some(err) = error {
        let html = format!(
            "<!doctype html><html><body style='font-family:Segoe UI,sans-serif;background:#111827;color:#f3f4f6;display:flex;justify-content:center;align-items:center;height:100vh;margin:0;'><div style='background:#1f2937;padding:32px;border-radius:12px;max-width:440px;text-align:center;'><h2>Sign-in Cancelled</h2><p>Google returned: <code>{err}</code></p><p>You can close this tab.</p></div></body></html>"
        );
        let _ = write_http_response(stream, "200 OK", "text/html; charset=utf-8", &html);
        return Err(DriveError::OAuth(format!(
            "Google authorization declined: {err}"
        )));
    }

    if state.as_deref() != Some(expected_state) {
        let _ = write_http_response(
            stream,
            "400 Bad Request",
            "text/plain",
            "OAuth state mismatch",
        );
        return Err(DriveError::OAuth(
            "OAuth CSRF state mismatch on redirect callback".into(),
        ));
    }

    let Some(code) = code else {
        let _ = write_http_response(
            stream,
            "400 Bad Request",
            "text/plain",
            "Missing authorization code",
        );
        return Err(DriveError::OAuth(
            "OAuth callback did not include an authorization code".into(),
        ));
    };

    let success_html = "<!doctype html><html><body style='font-family:Segoe UI,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;justify-content:center;align-items:center;height:100vh;margin:0;'><div style='background:#1e293b;padding:36px;border-radius:14px;max-width:460px;text-align:center;border:1px solid #334155;'><h2 style='color:#34d399;margin-top:0;'>VaultDrive Connected</h2><p>Your Google Drive session is authenticated and protected locally with Windows DPAPI.</p><p style='color:#94a3b8;font-size:14px;'>You can safely close this browser tab and return to VaultDrive.</p></div></body></html>";
    let _ = write_http_response(stream, "200 OK", "text/html; charset=utf-8", success_html);
    Ok(Some(code))
}

fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}

fn exchange_authorization_code(
    http: &reqwest::blocking::Client,
    client_cfg: &OAuthClientConfig,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
) -> Result<OAuthTokenSet> {
    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("client_id", &client_cfg.client_id),
        ("redirect_uri", redirect_uri),
        ("code_verifier", code_verifier),
    ];
    if let Some(secret) = &client_cfg.client_secret {
        form.push(("client_secret", secret));
    }

    let resp = http.post(&client_cfg.token_uri).form(&form).send()?;
    parse_token_response(resp, None)
}

/// Refresh an expired access token using the persisted OAuth refresh token.
pub fn refresh_access_token(
    http: &reqwest::blocking::Client,
    client_cfg: &OAuthClientConfig,
    refresh_token: &str,
) -> Result<OAuthTokenSet> {
    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
        ("client_id", &client_cfg.client_id),
    ];
    if let Some(secret) = &client_cfg.client_secret {
        form.push(("client_secret", secret));
    }

    let resp = http.post(&client_cfg.token_uri).form(&form).send()?;
    parse_token_response(resp, Some(refresh_token.to_string()))
}

fn parse_token_response(
    resp: reqwest::blocking::Response,
    existing_refresh_token: Option<String>,
) -> Result<OAuthTokenSet> {
    let status = resp.status();
    let body = resp.text()?;
    if !status.is_success() {
        if let Ok(err) = serde_json::from_str::<TokenEndpointError>(&body) {
            let msg = format!(
                "{}: {}",
                err.error.unwrap_or_else(|| "oauth_error".into()),
                err.error_description.unwrap_or_default()
            );
            return Err(DriveError::OAuth(msg));
        }
        return Err(DriveError::Api {
            status: status.as_u16(),
            message: body,
        });
    }

    let parsed: TokenEndpointResponse = serde_json::from_str(&body)?;
    Ok(OAuthTokenSet {
        access_token: parsed.access_token,
        refresh_token: parsed.refresh_token.or(existing_refresh_token),
        expires_at_utc: Utc::now() + ChronoDuration::seconds(parsed.expires_in),
        token_type: parsed.token_type.unwrap_or_else(|| "Bearer".to_string()),
        scope: parsed.scope,
    })
}
