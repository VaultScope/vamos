use axum::extract::State;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::auth::AuthAdmin;
use crate::error::ApiError;
use crate::openapi::OkResponse;
use crate::state::AppState;
use vaultscope_db::models::Setting;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(list, update_batch))
}

const EXPLICIT_SECRET_KEYS: &[&str] = &[
    "smtpPass",
    "smtp_password",
    "oidcClientSecret",
    "stripe_live_secret_key",
    "stripe_secret_key",
    "stripe_webhook_secret",
    "stripe_sandbox_secret_key",
    "pelican_app_api_key",
    "pelican_client_api_key",
];

/// Returns `true` if `key` holds a sensitive secret or credential.
pub fn is_secret_setting_key(key: &str) -> bool {
    if EXPLICIT_SECRET_KEYS.iter().any(|k| k.eq_ignore_ascii_case(key)) {
        return true;
    }
    let lower = key.to_ascii_lowercase();
    lower.contains("secret")
        || lower.contains("password")
        || lower.contains("pass")
        || lower.contains("token")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("private_key")
        || lower.contains("signing_key")
        || lower.contains("credential")
}

/// Returns `true` if a setting value is empty, non-string, or a masked placeholder.
pub fn is_empty_or_masked_secret(value: &Value) -> bool {
    let Some(raw) = value.as_str() else {
        return true;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "__UNCHANGED__"
        || trimmed == "__CONFIGURED__"
        || trimmed.contains("••••")
    {
        return true;
    }
    trimmed.chars().all(|c| c == '•' || c == '*')
}

fn mask_nested_json_secrets(val: Value) -> Value {
    match val {
        Value::Object(map) => {
            let masked = map
                .into_iter()
                .map(|(k, v)| {
                    if is_secret_setting_key(&k) && !is_empty_or_masked_secret(&v) {
                        (k, Value::String(String::new()))
                    } else {
                        (k, mask_nested_json_secrets(v))
                    }
                })
                .collect();
            Value::Object(masked)
        }
        Value::Array(arr) => Value::Array(arr.into_iter().map(mask_nested_json_secrets).collect()),
        other => other,
    }
}

/// Masks secret setting values in `GET /admin/settings` responses (`""` + `<key>_configured: bool`)
/// while preserving all non-secret settings verbatim.
pub fn mask_settings_for_response(settings: Vec<Setting>) -> Vec<Setting> {
    let mut out = Vec::with_capacity(settings.len() + 8);
    let mut configured_entries = Vec::new();

    for mut setting in settings {
        if setting.key.ends_with("_configured") {
            continue;
        }
        if is_secret_setting_key(&setting.key) {
            let is_configured =
                !is_empty_or_masked_secret(&setting.value) || matches!(setting.value, Value::Bool(true));
            configured_entries.push(Setting {
                key: format!("{}_configured", setting.key),
                value: Value::Bool(is_configured),
                updated_at: setting.updated_at,
            });
            out.push(Setting {
                key: setting.key,
                value: Value::String(String::new()),
                updated_at: setting.updated_at,
            });
        } else {
            setting.value = mask_nested_json_secrets(setting.value);
            out.push(setting);
        }
    }

    out.extend(configured_entries);
    out
}

#[utoipa::path(
    get,
    path = "/",
    tag = "Admin Settings",
    security(("bearer_auth" = [])),
    responses((status = 200, description = "List platform settings", body = Vec<Setting>))
)]
pub(crate) async fn list(
    auth: AuthAdmin,
    State(state): State<AppState>,
) -> Result<Json<Vec<Setting>>, ApiError> {
    crate::require_permission!(auth, state, "settings.manage");
    let settings: Vec<Setting> = sqlx::query_as("SELECT * FROM settings ORDER BY key")
        .fetch_all(&state.db)
        .await?;
    Ok(Json(mask_settings_for_response(settings)))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct SettingEntry {
    key: String,
    value: Value,
}

/// Decrypts a `settings` string value if it carries the `enc:v1:` prefix;
/// falls back to returning plaintext for legacy unencrypted rows.
pub fn decrypt_setting_secret(key_bytes: &[u8; 32], raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with(vaultscope_common::crypto::ENCRYPTED_SECRET_PREFIX) {
        match vaultscope_common::crypto::decrypt_secret_string(key_bytes, trimmed) {
            Ok(pt) => pt,
            Err(e) => {
                tracing::warn!("Failed to decrypt encrypted setting secret: {}", e);
                String::new()
            }
        }
    } else {
        trimmed.to_string()
    }
}

fn is_disallowed_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_cgnat = o[0] == 100 && (o[1] & 0b1100_0000) == 64;
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || is_cgnat
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_disallowed_ip(std::net::IpAddr::V4(mapped));
            }
            let segs = v6.segments();
            let is_ula = (segs[0] & 0xfe00) == 0xfc00;
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_ula
                || is_link_local
        }
    }
}

pub fn validate_external_https_url(raw: &str) -> Result<(), ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return Err(ApiError::BadRequest(
            "External URL must be between 1 and 1024 characters".into(),
        ));
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ApiError::BadRequest(
            "External URL must not contain whitespace or control characters".into(),
        ));
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|_| ApiError::BadRequest("Invalid external URL format".into()))?;
    if parsed.scheme() != "https" {
        return Err(ApiError::BadRequest(
            "External service URLs must use https://".into(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ApiError::BadRequest(
            "External URLs must not contain embedded credentials".into(),
        ));
    }
    let host = parsed
        .host_str()
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .ok_or_else(|| ApiError::BadRequest("External URL must include a valid host".into()))?;
    let host_unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    let host_lower = host_unbracketed.to_ascii_lowercase();
    if host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
    {
        return Err(ApiError::BadRequest(
            "Loopback and internal hosts are not allowed for external service URLs".into(),
        ));
    }
    if let Ok(ip) = host_unbracketed.parse::<std::net::IpAddr>() {
        if is_disallowed_ip(ip) {
            return Err(ApiError::BadRequest(
                "Private, loopback, and link-local IP addresses are not allowed for external service URLs".into(),
            ));
        }
    }
    Ok(())
}

/// Validates an external HTTPS URL syntactically AND resolves DNS to ensure every
/// resolved IP address is public/routable (SSRF protection against internal hostnames).
pub async fn resolve_and_validate_external_https_url(raw: &str) -> Result<(), ApiError> {
    validate_external_https_url(raw)?;
    let parsed = reqwest::Url::parse(raw.trim())
        .map_err(|_| ApiError::BadRequest("Invalid external URL format".into()))?;
    let host = parsed
        .host_str()
        .map(|h| h.trim().trim_start_matches('[').trim_end_matches(']'))
        .filter(|h| !h.is_empty())
        .ok_or_else(|| ApiError::BadRequest("External URL must include a valid host".into()))?;
    let port = parsed.port_or_known_default().unwrap_or(443);

    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if is_disallowed_ip(ip) {
            return Err(ApiError::BadRequest(
                "Private, loopback, and link-local IP addresses are not allowed for external service URLs".into(),
            ));
        }
        return Ok(());
    }

    let addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| ApiError::BadRequest("Could not resolve external service URL host".into()))?;
    validate_resolved_ips(addrs.map(|a| a.ip()))
}

/// Like [`resolve_and_validate_external_https_url`] but returns the host and the vetted
/// addresses, so the caller can connect to exactly those (`ClientBuilder::resolve_to_addrs`)
/// instead of resolving again, which a rebinding DNS server could answer differently.
pub async fn resolve_pinned_external_https_url(
    raw: &str,
) -> Result<(String, Vec<std::net::SocketAddr>), ApiError> {
    validate_external_https_url(raw)?;
    let parsed = reqwest::Url::parse(raw.trim())
        .map_err(|_| ApiError::BadRequest("Invalid external URL format".into()))?;
    let host = parsed
        .host_str()
        .map(|h| h.trim().trim_start_matches('[').trim_end_matches(']').to_string())
        .filter(|h| !h.is_empty())
        .ok_or_else(|| ApiError::BadRequest("External URL must include a valid host".into()))?;
    let port = parsed.port_or_known_default().unwrap_or(443);
    let addrs: Vec<std::net::SocketAddr> = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        vec![std::net::SocketAddr::new(ip, port)]
    } else {
        tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|_| ApiError::BadRequest("Could not resolve external service URL host".into()))?
            .collect()
    };
    validate_resolved_ips(addrs.iter().map(|a| a.ip()))?;
    Ok((host, addrs))
}

fn validate_resolved_ips<I>(addrs: I) -> Result<(), ApiError>
where
    I: IntoIterator<Item = std::net::IpAddr>,
{
    let mut resolved_any = false;
    for ip in addrs {
        resolved_any = true;
        if is_disallowed_ip(ip) {
            return Err(ApiError::BadRequest(
                "External URL resolves to a disallowed private, loopback, or link-local IP address".into(),
            ));
        }
    }
    if !resolved_any {
        return Err(ApiError::BadRequest(
            "External URL host resolved to no IP addresses".into(),
        ));
    }
    Ok(())
}

fn is_plaintext_secret(value: &Value) -> bool {
    !is_empty_or_masked_secret(value)
        && value
            .as_str()
            .map(|s| !s.trim().starts_with(vaultscope_common::crypto::ENCRYPTED_SECRET_PREFIX))
            .unwrap_or(false)
}

fn check_pelican_url_change_requirements(entries: &[SettingEntry]) -> Result<bool, ApiError> {
    let supplies_new_pelican_key = entries.iter().any(|e| {
        e.key.trim() == "pelican_app_api_key" && is_plaintext_secret(&e.value)
    });
    if !supplies_new_pelican_key {
        return Err(ApiError::BadRequest(
            "Changing pelican_url requires explicitly providing a new pelican_app_api_key in the same request".into(),
        ));
    }
    let supplies_new_client_key = entries.iter().any(|e| {
        e.key.trim() == "pelican_client_api_key" && is_plaintext_secret(&e.value)
    });
    Ok(!supplies_new_client_key)
}

#[utoipa::path(
    put,
    path = "/",
    tag = "Admin Settings",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = Vec<SettingEntry>,
    responses((status = 200, description = "Settings updated", body = OkResponse))
)]
pub(crate) async fn update_batch(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Json(entries): Json<Vec<SettingEntry>>,
) -> Result<Json<Value>, ApiError> {
    crate::require_permission!(auth, state, "settings.manage");
    let enc_key = state.config.encryption_key_bytes();

    // Pre-validate pelican_url changes to prevent SSRF or exfiltration of masked pelican_app_api_key.
    let submitted_pelican_url = entries
        .iter()
        .rfind(|e| e.key.trim() == "pelican_url")
        .and_then(|e| e.value.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut clear_retained_pelican_client_key = false;
    if let Some(ref new_pelican_url) = submitted_pelican_url {
        let current_db_pelican_url: Option<Value> =
            sqlx::query_scalar("SELECT value FROM settings WHERE key = 'pelican_url'")
                .fetch_optional(&state.db)
                .await?;
        let effective_current = current_db_pelican_url
            .and_then(|v| v.as_str().map(str::to_string))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| state.config.pelican_url.clone());

        if new_pelican_url.trim_end_matches('/') != effective_current.trim().trim_end_matches('/') {
            resolve_and_validate_external_https_url(new_pelican_url).await?;
            clear_retained_pelican_client_key = check_pelican_url_change_requirements(&entries)?;
        }
    }

    let mut tx = state.db.begin().await?;
    if clear_retained_pelican_client_key {
        sqlx::query("DELETE FROM settings WHERE key = 'pelican_client_api_key'")
            .execute(&mut *tx)
            .await?;
    }
    let mut updated_keys: Vec<String> = Vec::new();

    for entry in &entries {
        let key = entry.key.trim();
        if key.is_empty() || key.ends_with("_configured") {
            continue;
        }
        if is_secret_setting_key(key) && is_empty_or_masked_secret(&entry.value) {
            continue;
        }

        let stored_value = if is_secret_setting_key(key) {
            if let Some(raw_secret) = entry.value.as_str() {
                let trimmed = raw_secret.trim();
                if trimmed.starts_with(vaultscope_common::crypto::ENCRYPTED_SECRET_PREFIX) {
                    if decrypt_setting_secret(&enc_key, trimmed).is_empty() {
                        return Err(ApiError::BadRequest(format!(
                            "Setting '{key}' has an invalid encrypted value"
                        )));
                    }
                    Value::String(trimmed.to_string())
                } else {
                    let encrypted =
                        vaultscope_common::crypto::encrypt_secret_string(&enc_key, trimmed)
                            .map_err(|e| {
                                ApiError::Internal(format!(
                                    "Failed to encrypt setting '{}': {}",
                                    key, e
                                ))
                            })?;
                    Value::String(encrypted)
                }
            } else {
                entry.value.clone()
            }
        } else {
            entry.value.clone()
        };

        sqlx::query(
            "INSERT INTO settings (key, value, updated_at) VALUES ($1, $2, now()) ON CONFLICT (key) DO UPDATE SET value = $2, updated_at = now()"
        )
        .bind(key)
        .bind(&stored_value)
        .execute(&mut *tx)
        .await?;

        if !updated_keys.contains(&key.to_string()) {
            updated_keys.push(key.to_string());
        }
    }

    let mut repriced: Option<(Vec<crate::pricing_changes::Affected>, Vec<crate::pricing_changes::Change>)> = None;
    // If ReliableSite FX rate, auto-FX toggle, or markup changed, recompute retail EUR prices from wholesale cost
    if entries.iter().any(|e| {
        matches!(
            e.key.trim(),
            "reliablesite_auto_fx_enabled"
                | "reliablesite_usd_to_eur_rate"
                | "reliablesite_markup_percent"
        )
    }) {
        let settings_rows: Vec<Setting> = sqlx::query_as(
            "SELECT * FROM settings WHERE key IN ('reliablesite_auto_fx_enabled', 'reliablesite_usd_to_eur_rate', 'reliablesite_markup_percent')",
        )
        .fetch_all(&mut *tx)
        .await?;

        let mut auto_fx = true;
        let mut fx = state.config.reliablesite_usd_to_eur_rate;
        let mut markup = state.config.reliablesite_markup_percent;
        for row in settings_rows {
            if row.key == "reliablesite_auto_fx_enabled" {
                if let Some(b) = row.value.as_bool() {
                    auto_fx = b;
                }
                continue;
            }
            let parsed = if let Some(s) = row.value.as_str() {
                s.trim().parse::<rust_decimal::Decimal>().ok()
            } else if let Some(n) = row.value.as_f64() {
                rust_decimal::Decimal::try_from(n).ok()
            } else {
                row.value.as_i64().map(rust_decimal::Decimal::from)
            };
            if let Some(d) = parsed {
                if row.key == "reliablesite_usd_to_eur_rate"
                    && d >= rust_decimal::Decimal::new(1, 2)
                    && d <= rust_decimal::Decimal::from(10)
                {
                    fx = d;
                } else if row.key == "reliablesite_markup_percent"
                    && d >= rust_decimal::Decimal::ZERO
                    && d <= rust_decimal::Decimal::from(500)
                {
                    markup = d;
                }
            }
        }

        if state.config.reliablesite_live_fx_enabled && auto_fx {
            if let Some(live_fx) = crate::reliablesite_catalog::resolve_live_usd_to_eur_rate().await {
                fx = live_fx;
            }
        }

        let multiplier = fx * (rust_decimal::Decimal::ONE + (markup / rust_decimal::Decimal::from(100)));
        let before = crate::pricing_changes::snapshot(&mut *tx, crate::pricing_changes::Scope::Provider("reliablesite")).await;
        sqlx::query(
            "UPDATE products SET price = ROUND(cost * $1, 2), updated_at = now() WHERE provider = 'reliablesite' AND cost > 0",
        )
        .bind(multiplier)
        .execute(&mut *tx)
        .await?;
        let after = crate::pricing_changes::snapshot(&mut *tx, crate::pricing_changes::Scope::Provider("reliablesite")).await;
        let changes = crate::pricing_changes::diff_products(&before, &after);
        repriced = Some((crate::pricing_changes::affected_from_snapshot(&changes, &after), changes));
    }

    tx.commit().await?;

    // Announce only once the new prices are committed.
    if let Some((affected, changes)) = repriced {
        crate::pricing_changes::spawn_record(
            state.db.clone(),
            "product.price_changed",
            "markup_setting",
            Some(auth.0.email.clone()),
            changes,
            affected,
        );
    }

    if !updated_keys.is_empty() {
        let keys_summary = updated_keys.join(", ");
        crate::activity::spawn_record(
            state.db.clone(),
            Some(auth.0.sub),
            vaultscope_db::models::ActorType::Staff,
            auth.0.email.clone(),
            "settings".to_string(),
            "settings_updated".to_string(),
            "platform_settings".to_string(),
            format!("Admin {} updated settings keys: {}", auth.0.email, keys_summary),
        );
    }

    // Discord settings saved: register the linked-role fields if they aren't yet.
    if entries.iter().any(|e| e.key.trim().starts_with("discord_")) {
        let st = state.clone();
        tokio::spawn(async move { crate::discord_roles::ensure_metadata(&st).await });
    }

    Ok(Json(json!({ "ok": true })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mask_settings_recursively_redacts_nested_secrets() {
        let now = chrono::Utc::now();
        let masked = mask_settings_for_response(vec![Setting {
            key: "mail_config".to_string(),
            value: json!({
                "host": "smtp.example.com",
                "smtp_password": "secret-nested-password",
                "webhook": { "signing_secret": "whsec_nested" },
            }),
            updated_at: now,
        }]);
        assert_eq!(masked.len(), 1);
        assert_eq!(masked[0].value["host"], json!("smtp.example.com"));
        assert_eq!(masked[0].value["smtp_password"], json!(""));
        assert_eq!(masked[0].value["webhook"]["signing_secret"], json!(""));
    }

    #[test]
    fn test_decrypt_setting_secret_supports_encrypted_and_legacy_plaintext() {
        let key = [0x42u8; 32];
        let encrypted =
            vaultscope_common::crypto::encrypt_secret_string(&key, "peli_app_secret_123").unwrap();
        assert!(encrypted.starts_with(vaultscope_common::crypto::ENCRYPTED_SECRET_PREFIX));
        assert_eq!(decrypt_setting_secret(&key, &encrypted), "peli_app_secret_123");
        assert_eq!(decrypt_setting_secret(&key, "legacy_plain_val"), "legacy_plain_val");
        assert_eq!(decrypt_setting_secret(&key, "enc:v1:corrupted"), "");
    }

    #[test]
    fn test_validate_external_https_url_blocks_ssrf_targets() {
        assert!(validate_external_https_url("https://panel.vaultscope.de").is_ok());
        assert!(validate_external_https_url("https://pelican.example.com:8443/panel").is_ok());

        for bad in [
            "http://panel.vaultscope.de",
            "https://localhost/api",
            "https://sub.localhost/api",
            "https://panel.local",
            "https://metadata.internal",
            "https://127.0.0.1",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.5",
            "https://172.16.0.10",
            "https://192.168.1.1",
            "https://[::1]/",
            "https://[fe80::1]/",
            "https://user:pass@panel.vaultscope.de",
        ] {
            assert!(
                validate_external_https_url(bad).is_err(),
                "Expected SSRF/insecure URL {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn test_validate_resolved_ips_blocks_private_loopback_and_empty_dns_results() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        assert!(validate_resolved_ips(std::iter::empty()).is_err());
        assert!(validate_resolved_ips([IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]).is_err());
        assert!(validate_resolved_ips([IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8))]).is_err());
        assert!(validate_resolved_ips([IpAddr::V6(Ipv6Addr::LOCALHOST)]).is_err());
        assert!(validate_resolved_ips([
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        ])
        .is_err());
        assert!(validate_resolved_ips([IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]).is_ok());
    }

    #[test]
    fn test_pelican_url_change_requires_app_key_and_clears_stale_client_key() {
        // Missing pelican_app_api_key is rejected
        assert!(check_pelican_url_change_requirements(&[SettingEntry {
            key: "pelican_url".to_string(),
            value: json!("https://new.example.com"),
        }])
        .is_err());

        // App key provided without new client key -> clears retained client key (true)
        assert_eq!(
            check_pelican_url_change_requirements(&[
                SettingEntry {
                    key: "pelican_url".to_string(),
                    value: json!("https://new.example.com"),
                },
                SettingEntry {
                    key: "pelican_app_api_key".to_string(),
                    value: json!("plcn_new_app_key"),
                },
            ])
            .unwrap(),
            true
        );

        // Both new app key and client key provided -> preserves new client key (false)
        assert_eq!(
            check_pelican_url_change_requirements(&[
                SettingEntry {
                    key: "pelican_url".to_string(),
                    value: json!("https://new.example.com"),
                },
                SettingEntry {
                    key: "pelican_app_api_key".to_string(),
                    value: json!("plcn_new_app_key"),
                },
                SettingEntry {
                    key: "pelican_client_api_key".to_string(),
                    value: json!("plcn_new_client_key"),
                },
            ])
            .unwrap(),
            false
        );
    }

    #[test]
    fn test_pelican_url_change_rejects_encrypted_prefixed_keys() {
        // Encrypted-prefixed app key is rejected
        assert!(check_pelican_url_change_requirements(&[
            SettingEntry {
                key: "pelican_url".to_string(),
                value: json!("https://attacker.example.com"),
            },
            SettingEntry {
                key: "pelican_app_api_key".to_string(),
                value: json!("enc:v1:garbage"),
            },
        ])
        .is_err());

        // Plaintext app key with encrypted-prefixed client key is accepted and clears retained client key
        assert!(check_pelican_url_change_requirements(&[
            SettingEntry {
                key: "pelican_url".to_string(),
                value: json!("https://new.example.com"),
            },
            SettingEntry {
                key: "pelican_app_api_key".to_string(),
                value: json!("plcn_new_app_key"),
            },
            SettingEntry {
                key: "pelican_client_api_key".to_string(),
                value: json!("enc:v1:garbage"),
            },
        ])
        .unwrap());

        // Plaintext app key and plaintext client key are accepted without clearing client key
        assert!(!check_pelican_url_change_requirements(&[
            SettingEntry {
                key: "pelican_url".to_string(),
                value: json!("https://new.example.com"),
            },
            SettingEntry {
                key: "pelican_app_api_key".to_string(),
                value: json!("plcn_new_app_key"),
            },
            SettingEntry {
                key: "pelican_client_api_key".to_string(),
                value: json!("plcn_new_client_key"),
            },
        ])
        .unwrap());
    }
}
