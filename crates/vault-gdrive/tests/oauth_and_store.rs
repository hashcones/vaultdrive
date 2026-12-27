use chrono::{Duration, Utc};
use tempfile::TempDir;
use vault_gdrive::{OAuthClientConfig, OAuthTokenSet, TokenStore};

#[test]
fn parse_google_installed_oauth_json_and_store_roundtrip() {
    let sample_google_json = r#"{
        "installed": {
            "client_id": "1234567890-abc.apps.googleusercontent.com",
            "project_id": "vaultdrive-test",
            "auth_uri": "https://accounts.google.com/o/oauth2/auth",
            "token_uri": "https://oauth2.googleapis.com/token",
            "client_secret": "GOCSPX-testsecret"
        }
    }"#;

    let cfg = OAuthClientConfig::from_google_json(sample_google_json).expect("parse google json");
    assert_eq!(cfg.client_id, "1234567890-abc.apps.googleusercontent.com");
    assert_eq!(cfg.client_secret.as_deref(), Some("GOCSPX-testsecret"));

    let dir = TempDir::new().unwrap();
    let store = TokenStore::with_dir(dir.path().to_path_buf()).unwrap();
    store.save_client_config(&cfg).unwrap();

    let loaded_cfg = store.load_client_config().unwrap().unwrap();
    assert_eq!(loaded_cfg.client_id, cfg.client_id);
    assert_eq!(loaded_cfg.client_secret, cfg.client_secret);

    let tokens = OAuthTokenSet {
        access_token: "ya29.test-access".into(),
        refresh_token: Some("1//test-refresh".into()),
        expires_at_utc: Utc::now() + Duration::hours(1),
        token_type: "Bearer".into(),
        scope: Some("https://www.googleapis.com/auth/drive.file".into()),
    };
    assert!(!tokens.needs_refresh());

    store.save_session(&tokens).unwrap();
    let loaded_tok = store.load_session().unwrap().unwrap();
    assert_eq!(loaded_tok.access_token, tokens.access_token);
    assert_eq!(loaded_tok.refresh_token, tokens.refresh_token);

    store.clear_session().unwrap();
    assert!(store.load_session().unwrap().is_none());
}
