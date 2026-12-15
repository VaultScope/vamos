mod common;

use common::test_config;

#[test]
fn test_config_defaults() {
    let config = test_config();
    assert_eq!(config.host, "127.0.0.1");
    assert_eq!(config.port, 3001);
    assert_eq!(config.db_max_connections, 5);
    assert_eq!(config.job_poll_interval_secs, 5);
    assert!(config.stripe_secret_key.is_none());
    assert_eq!(config.cors_origins, vec!["http://localhost:5173".to_string()]);
}

#[test]
fn test_encryption_key_bytes_exact_32() {
    let config = test_config();
    let key = config.encryption_key_bytes();
    assert_eq!(key.len(), 32);
    assert_eq!(&key[..31], b"test_encryption_key_32_bytes_!!");
}

#[test]
fn test_encryption_key_bytes_short_key_padded() {
    let mut config = test_config();
    config.encryption_key = "short".to_string();
    let key = config.encryption_key_bytes();
    assert_eq!(key.len(), 32);
    assert_eq!(&key[..5], b"short");
    assert_eq!(&key[5..], &[0u8; 27]);
}

#[test]
fn test_encryption_key_bytes_long_key_truncated() {
    let mut config = test_config();
    config.encryption_key = "z".repeat(64);
    let key = config.encryption_key_bytes();
    assert_eq!(key.len(), 32);
    assert!(key.iter().all(|&b| b == b'z'));
}

#[test]
fn test_encryption_key_bytes_64_hex_decoded() {
    let mut config = test_config();
    config.encryption_key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string();
    let key = config.encryption_key_bytes();
    assert_eq!(
        key,
        [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        ]
    );
}

#[test]
fn smtp_without_host_sends_nothing_outside_production() {
    let mut config = test_config();
    config.smtp_host = None;
    assert_eq!(config.smtp_relay_host(), None);
    config.smtp_host = Some("   ".into());
    assert_eq!(config.smtp_relay_host(), None);
    config.smtp_host = Some(" smtp.example.test ".into());
    assert_eq!(config.smtp_relay_host().as_deref(), Some("smtp.example.test"));
}

#[test]
fn pelican_without_url_refuses_to_act() {
    let engine = vaultscope_connectors::ocd_engine::OcdEngine::with_pelican(
        "test".into(),
        "example.test".into(),
        String::new(),
        Some("app-key".into()),
        Some("client-key".into()),
        1,
        None,
    );
    assert!(engine.pelican_url.is_empty(), "no silent production default");
    assert!(!engine.is_live_pelican());
}
