use std::env;
use std::fmt;

/// VaultScope's own production mail server and OCD panel.
pub const PRODUCTION_SMTP_HOST: &str = "mail.vaultscope.de";
pub const PRODUCTION_PELICAN_URL: &str = "https://ocd.vaultscope.de";

/// Whether an unset `SMTP_HOST` / `PELICAN_URL` may fall back to the production systems above.
/// Only release builds without `DEV_MODE` do; debug builds (`cargo run`) and `DEV_MODE` never do,
/// so a local or test run cannot log in to or act on production systems.
pub fn production_fallbacks_allowed(dev_mode: bool) -> bool {
    cfg!(not(debug_assertions)) && !dev_mode
}

#[derive(Clone)]
pub struct Config {
    pub database_url: String,
    pub db_max_connections: u32,
    pub host: String,
    pub port: u16,
    pub jwt_secret: String,
    pub encryption_key: String,
    pub authentik_enabled: bool,
    pub authentik_issuer: String,
    pub authentik_client_id_admin: String,
    pub authentik_client_id_storefront: String,
    pub authentik_client_secret_admin: String,
    pub authentik_client_secret_storefront: String,
    pub authentik_api_token: Option<String>,
    pub stripe_secret_key: Option<String>,
    pub cors_origins: Vec<String>,
    pub job_poll_interval_secs: u64,
    pub redis_url: String,
    pub hetzner_api_token: Option<String>,
    pub reliablesite_api_key: Option<String>,
    pub reliablesite_api_url: Option<String>,
    pub reliablesite_order_api_url: Option<String>,
    pub reliablesite_inventory_url: Option<String>,
    pub reliablesite_payment_method: Option<String>,
    pub reliablesite_live_fx_enabled: bool,
    pub reliablesite_usd_to_eur_rate: rust_decimal::Decimal,
    pub reliablesite_markup_percent: rust_decimal::Decimal,
    pub default_tax_rate_percent: rust_decimal::Decimal,
    pub sftpgo_url: Option<String>,
    pub sftpgo_user: Option<String>,
    pub sftpgo_pass: Option<String>,
    pub pelican_url: String,
    pub pelican_app_api_key: Option<String>,
    pub pelican_client_api_key: Option<String>,
    pub pelican_default_egg_id: i64,
    pub pelican_default_node_id: Option<i64>,
    pub stripe_webhook_secret: Option<String>,
    pub smtp_host: Option<String>,
    pub smtp_username: Option<String>,
    pub smtp_password: Option<String>,
    pub smtp_from: Option<String>,
    pub dev_mode: bool,
    pub storefront_url: String,
    /// OCD panel single sign-on; `None` unless `OCD_SSO_CLIENT_SECRET` is set.
    pub ocd_sso: Option<OcdSsoConfig>,
}

/// The OCD panel as an OAuth client of VaultScope (see `routes::ocd_sso`).
#[derive(Clone)]
pub struct OcdSsoConfig {
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    /// Panel role given to linked CAMOS staff with `ocd.panel_admin` and 2FA
    /// (`OCD_PANEL_STAFF_ROLE_ID`). `None`: nobody gets panel staff rights via sign-in.
    pub staff_role_id: Option<i64>,
}

impl OcdSsoConfig {
    /// Reads `OCD_SSO_CLIENT_SECRET` (at least 32 characters), `OCD_SSO_CLIENT_ID` and
    /// `OCD_SSO_REDIRECT_URI`. A short secret disables single sign-on with a warning.
    pub fn from_env() -> Option<Self> {
        let secret = env::var("OCD_SSO_CLIENT_SECRET").ok()?.trim().to_string();
        if secret.len() < 32 {
            tracing::warn!("OCD_SSO_CLIENT_SECRET is shorter than 32 characters; OCD single sign-on stays off");
            return None;
        }
        Some(Self {
            client_id: env::var("OCD_SSO_CLIENT_ID").ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty()).unwrap_or_else(|| "ocd-panel".into()),
            client_secret: secret,
            redirect_uri: env::var("OCD_SSO_REDIRECT_URI")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "https://ocd.vaultscope.de/auth/oauth/callback/authentik".into()),
            staff_role_id: env::var("OCD_PANEL_STAFF_ROLE_ID").ok().and_then(|v| v.trim().parse().ok()).filter(|id: &i64| *id > 0),
        })
    }
}

fn redact_opt(v: &Option<String>) -> Option<&'static str> {
    v.as_ref().map(|_| "[REDACTED]")
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("database_url", &"[REDACTED]")
            .field("db_max_connections", &self.db_max_connections)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("jwt_secret", &"[REDACTED]")
            .field("encryption_key", &"[REDACTED]")
            .field("authentik_enabled", &self.authentik_enabled)
            .field("authentik_issuer", &self.authentik_issuer)
            .field("authentik_client_id_admin", &self.authentik_client_id_admin)
            .field(
                "authentik_client_id_storefront",
                &self.authentik_client_id_storefront,
            )
            .field("authentik_client_secret_admin", &"[REDACTED]")
            .field("authentik_client_secret_storefront", &"[REDACTED]")
            .field("authentik_api_token", &redact_opt(&self.authentik_api_token))
            .field("stripe_secret_key", &redact_opt(&self.stripe_secret_key))
            .field("cors_origins", &self.cors_origins)
            .field("job_poll_interval_secs", &self.job_poll_interval_secs)
            .field("redis_url", &"[REDACTED]")
            .field("hetzner_api_token", &redact_opt(&self.hetzner_api_token))
            .field("reliablesite_api_key", &redact_opt(&self.reliablesite_api_key))
            .field("reliablesite_api_url", &self.reliablesite_api_url)
            .field("reliablesite_order_api_url", &self.reliablesite_order_api_url)
            .field("reliablesite_inventory_url", &self.reliablesite_inventory_url)
            .field("reliablesite_payment_method", &self.reliablesite_payment_method)
            .field("reliablesite_live_fx_enabled", &self.reliablesite_live_fx_enabled)
            .field("reliablesite_usd_to_eur_rate", &self.reliablesite_usd_to_eur_rate)
            .field("reliablesite_markup_percent", &self.reliablesite_markup_percent)
            .field("default_tax_rate_percent", &self.default_tax_rate_percent)
            .field("sftpgo_url", &self.sftpgo_url)
            .field("sftpgo_user", &self.sftpgo_user)
            .field("sftpgo_pass", &redact_opt(&self.sftpgo_pass))
            .field("pelican_url", &self.pelican_url)
            .field("pelican_app_api_key", &redact_opt(&self.pelican_app_api_key))
            .field("pelican_client_api_key", &redact_opt(&self.pelican_client_api_key))
            .field("pelican_default_egg_id", &self.pelican_default_egg_id)
            .field("pelican_default_node_id", &self.pelican_default_node_id)
            .field("stripe_webhook_secret", &redact_opt(&self.stripe_webhook_secret))
            .field("smtp_host", &self.smtp_host)
            .field("smtp_username", &self.smtp_username)
            .field("smtp_password", &redact_opt(&self.smtp_password))
            .field("smtp_from", &self.smtp_from)
            .field("dev_mode", &self.dev_mode)
            .field("storefront_url", &self.storefront_url)
            .field("ocd_sso_enabled", &self.ocd_sso.is_some())
            .finish()
    }
}

impl Config {
    pub fn from_env() -> Self {
        let dev_mode = env::var("DEV_MODE")
            .map(|v| v == "true" || v == "1")
            .unwrap_or(false);

        let encryption_key = required("ENCRYPTION_KEY");
        validate_encryption_key(&encryption_key);

        let jwt_secret = required("JWT_SECRET");
        validate_jwt_secret(&jwt_secret);

        let auth_mode = env::var("AUTH_MODE").unwrap_or_else(|_| "local".to_string());
        let authentik_enabled = env::var("AUTHENTIK_ENABLED")
            .map(|v| v == "true" || v == "1")
            .unwrap_or_else(|_| env::var("AUTHENTIK_ISSUER").is_ok() && auth_mode != "local");

        let authentik_client_secret_admin = required_oidc_secret(
            "AUTHENTIK_CLIENT_SECRET_ADMIN",
            authentik_enabled,
            dev_mode,
        );
        let authentik_client_secret_storefront = required_oidc_secret(
            "AUTHENTIK_CLIENT_SECRET_STOREFRONT",
            authentik_enabled,
            dev_mode,
        );

        let storefront_url = env::var("STOREFRONT_URL").unwrap_or_else(|_| {
            if dev_mode {
                "http://localhost:5173".to_string()
            } else {
                "https://vaultscope.de".to_string()
            }
        });

        let cors_origins = match env::var("CORS_ORIGINS") {
            Ok(raw) => raw
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            Err(_) if dev_mode => vec![
                "http://localhost:5173".to_string(),
                "http://localhost:5174".to_string(),
            ],
            Err(_) => {
                tracing::warn!(
                    "CORS_ORIGINS is not set in non-dev mode; defaulting strictly to STOREFRONT_URL ({})",
                    storefront_url
                );
                vec![storefront_url.clone()]
            }
        };

        Self {
            database_url: required("DATABASE_URL"),
            db_max_connections: env::var("DB_MAX_CONNECTIONS")
                .unwrap_or_else(|_| "10".to_string())
                .parse()
                .expect("DB_MAX_CONNECTIONS must be a number"),
            host: env::var("HOST").unwrap_or_else(|_| "0.0.0.0".to_string()),
            port: env::var("PORT")
                .unwrap_or_else(|_| "3000".to_string())
                .parse()
                .expect("PORT must be a number"),
            jwt_secret,
            encryption_key,
            authentik_enabled,
            authentik_issuer: env::var("AUTHENTIK_ISSUER").unwrap_or_else(|_| "http://localhost:9000".to_string()),
            authentik_client_id_admin: env::var("AUTHENTIK_CLIENT_ID_ADMIN").unwrap_or_else(|_| "vaultscope-admin".to_string()),
            authentik_client_id_storefront: env::var("AUTHENTIK_CLIENT_ID_STOREFRONT").unwrap_or_else(|_| "vaultscope-storefront".to_string()),
            authentik_client_secret_admin,
            authentik_client_secret_storefront,
            authentik_api_token: env::var("AUTHENTIK_API_TOKEN").ok(),
            stripe_secret_key: env::var("STRIPE_SECRET_KEY").ok(),
            cors_origins,
            job_poll_interval_secs: env::var("JOB_POLL_INTERVAL_SECS")
                .unwrap_or_else(|_| "5".to_string())
                .parse()
                .expect("JOB_POLL_INTERVAL_SECS must be a number"),
            redis_url: resolve_redis_url_from_env(),
            hetzner_api_token: env::var("HETZNER_API_TOKEN").ok(),
            reliablesite_api_key: env::var("RELIABLESITE_API_KEY").ok(),
            reliablesite_api_url: env::var("RELIABLESITE_API_URL").ok(),
            reliablesite_order_api_url: env::var("RELIABLESITE_ORDER_API_URL").ok(),
            reliablesite_inventory_url: env::var("RELIABLESITE_INVENTORY_URL").ok(),
            reliablesite_payment_method: env::var("RELIABLESITE_PAYMENT_METHOD").ok(),
            reliablesite_live_fx_enabled: env::var("RELIABLESITE_LIVE_FX_ENABLED")
                .map(|v| v != "false" && v != "0")
                .unwrap_or(true),
            reliablesite_usd_to_eur_rate: env::var("RELIABLESITE_USD_TO_EUR_RATE")
                .ok()
                .and_then(|s| s.trim().parse::<rust_decimal::Decimal>().ok())
                .filter(|d| *d > rust_decimal::Decimal::ZERO)
                .unwrap_or_else(|| rust_decimal::Decimal::new(91, 2)),
            reliablesite_markup_percent: env::var("RELIABLESITE_MARKUP_PERCENT")
                .ok()
                .and_then(|s| s.trim().parse::<rust_decimal::Decimal>().ok())
                .filter(|d| *d >= rust_decimal::Decimal::ZERO)
                .unwrap_or_else(|| rust_decimal::Decimal::new(15, 0)),
            default_tax_rate_percent: env::var("TAX_RATE_PERCENT")
                .ok()
                .and_then(|s| s.trim().parse::<rust_decimal::Decimal>().ok())
                .filter(|d| *d >= rust_decimal::Decimal::ZERO && *d <= rust_decimal::Decimal::from(100))
                .unwrap_or(rust_decimal::Decimal::ZERO),
            sftpgo_url: env::var("SFTPGO_URL").ok(),
            sftpgo_user: env::var("SFTPGO_USER").ok(),
            sftpgo_pass: env::var("SFTPGO_PASS").ok(),
            pelican_url: env::var("PELICAN_URL")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    if production_fallbacks_allowed(dev_mode) {
                        tracing::warn!("PELICAN_URL is not set; using {PRODUCTION_PELICAN_URL}");
                        PRODUCTION_PELICAN_URL.to_string()
                    } else {
                        // Empty means "not configured": the OCD engine refuses every Pelican call.
                        String::new()
                    }
                }),
            pelican_app_api_key: env::var("PELICAN_APP_API_KEY")
                .or_else(|_| env::var("PELICAN_API_KEY"))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            pelican_client_api_key: env::var("PELICAN_CLIENT_API_KEY")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            pelican_default_egg_id: env::var("PELICAN_DEFAULT_EGG_ID")
                .ok()
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(1),
            pelican_default_node_id: env::var("PELICAN_DEFAULT_NODE_ID")
                .ok()
                .and_then(|s| s.trim().parse::<i64>().ok()),
            stripe_webhook_secret: env::var("STRIPE_WEBHOOK_SECRET").ok(),
            smtp_host: env::var("SMTP_HOST").ok(),
            smtp_username: env::var("SMTP_USERNAME").ok(),
            smtp_password: env::var("SMTP_PASSWORD").ok(),
            smtp_from: env::var("SMTP_FROM").ok(),
            dev_mode,
            storefront_url,
            ocd_sso: OcdSsoConfig::from_env(),
        }
    }

    pub fn encryption_key_bytes(&self) -> [u8; 32] {
        let trimmed = self.encryption_key.trim();
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            if let Ok(decoded) = hex::decode(trimmed) {
                if decoded.len() == 32 {
                    let mut key = [0u8; 32];
                    key.copy_from_slice(&decoded);
                    return key;
                }
            }
        }

        let bytes = self.encryption_key.as_bytes();
        let mut key = [0u8; 32];

        // Since we validated the key is at least 32 bytes, we can safely take first 32
        let len = bytes.len().min(32);
        key[..len].copy_from_slice(&bytes[..len]);

        key
    }

    pub fn reliablesite_connector(&self) -> vaultscope_connectors::reliablesite::ReliableSite {
        use vaultscope_connectors::reliablesite::{
            inventory_soap::DEFAULT_INVENTORY_URL, order_api::DEFAULT_ORDER_API_URL, ReliableSite,
        };

        let api_key = self
            .reliablesite_api_key
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_string();

        let order_url = self
            .reliablesite_order_api_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.reliablesite_api_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.contains("api.reliablesite.net"))
            })
            .unwrap_or(DEFAULT_ORDER_API_URL)
            .to_string();

        let inventory_url = self
            .reliablesite_inventory_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_INVENTORY_URL)
            .to_string();

        ReliableSite::with_endpoints(
            api_key,
            order_url,
            inventory_url,
            self.reliablesite_payment_method.clone(),
        )
    }

    /// SMTP relay to send through, or `None` when mail is not configured and nothing may be sent.
    /// See [`production_fallbacks_allowed`].
    pub fn smtp_relay_host(&self) -> Option<String> {
        if let Some(host) = self.smtp_host.as_deref().map(str::trim).filter(|h| !h.is_empty()) {
            return Some(host.to_string());
        }
        if production_fallbacks_allowed(self.dev_mode) {
            tracing::warn!("SMTP_HOST is not set; sending through {PRODUCTION_SMTP_HOST}");
            return Some(PRODUCTION_SMTP_HOST.to_string());
        }
        None
    }

    pub async fn ocd_engine_connector(
        &self,
        db: Option<&sqlx::PgPool>,
    ) -> vaultscope_connectors::ocd_engine::OcdEngine {
        let mut pelican_url = self.pelican_url.clone();
        let mut app_key = self.pelican_app_api_key.clone();
        let mut client_key = self.pelican_client_api_key.clone();
        let mut default_egg_id = self.pelican_default_egg_id;
        let mut default_node_id = self.pelican_default_node_id;
        let mut cf_token = env::var("CLOUDFLARE_API_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let mut cf_zone_id = env::var("CLOUDFLARE_ZONE_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let mut cf_target_ip = env::var("CLOUDFLARE_TARGET_IP")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let mut ocd_domain_base = env::var("OCD_DOMAIN_BASE")
            .ok()
            .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty());

        let enc_key = self.encryption_key_bytes();
        if let Some(pool) = db {
            if let Ok(rows) = sqlx::query_as::<_, vaultscope_db::models::Setting>(
                "SELECT * FROM settings WHERE key IN ('pelican_url', 'pelican_app_api_key', 'pelican_client_api_key', 'pelican_default_egg_id', 'pelican_default_node_id', 'cloudflare_api_token', 'cloudflare_zone_id', 'cloudflare_target_ip', 'ocd_domain_base')",
            )
            .fetch_all(pool)
            .await
            {
                let mut db_pelican_url: Option<String> = None;
                let mut db_app_key: Option<String> = None;
                let mut db_client_key: Option<String> = None;

                for r in rows {
                    match r.key.as_str() {
                        "pelican_url" => {
                            if let Some(s) = r.value.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                                db_pelican_url = Some(s.to_string());
                            }
                        }
                        "pelican_app_api_key" => {
                            if let Some(s) = r.value.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                                let dec = crate::routes::admin::settings::decrypt_setting_secret(&enc_key, s);
                                if !dec.is_empty() {
                                    db_app_key = Some(dec);
                                }
                            }
                        }
                        "pelican_client_api_key" => {
                            if let Some(s) = r.value.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                                let dec = crate::routes::admin::settings::decrypt_setting_secret(&enc_key, s);
                                if !dec.is_empty() {
                                    db_client_key = Some(dec);
                                }
                            }
                        }
                        "pelican_default_egg_id" => {
                            if let Some(n) = r
                                .value
                                .as_i64()
                                .or_else(|| r.value.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
                            {
                                if n > 0 {
                                    default_egg_id = n;
                                }
                            }
                        }
                        "pelican_default_node_id" => {
                            if let Some(n) = r
                                .value
                                .as_i64()
                                .or_else(|| r.value.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
                            {
                                if n > 0 {
                                    default_node_id = Some(n);
                                }
                            }
                        }
                        "cloudflare_api_token" => {
                            if let Some(s) = r.value.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                                let dec = crate::routes::admin::settings::decrypt_setting_secret(&enc_key, s);
                                if !dec.is_empty() {
                                    cf_token = Some(dec);
                                }
                            }
                        }
                        "cloudflare_zone_id" => {
                            if let Some(s) = r.value.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                                cf_zone_id = Some(s.to_string());
                            }
                        }
                        "cloudflare_target_ip" => {
                            if let Some(s) = r.value.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                                cf_target_ip = Some(s.to_string());
                            }
                        }
                        "ocd_domain_base" => {
                            if let Some(s) = r
                                .value
                                .as_str()
                                .map(|v| v.trim().trim_end_matches('.').to_ascii_lowercase())
                                .filter(|s| !s.is_empty())
                            {
                                ocd_domain_base = Some(s);
                            }
                        }
                        _ => {}
                    }
                }

                if let Some(url) = db_pelican_url {
                    if url.trim().trim_end_matches('/')
                        != self.pelican_url.trim().trim_end_matches('/')
                    {
                        app_key = None;
                        client_key = None;
                    }
                    pelican_url = url;
                }
                if let Some(key) = db_app_key {
                    app_key = Some(key);
                }
                if let Some(key) = db_client_key {
                    client_key = Some(key);
                }
            }
        }

        let base_domain = ocd_domain_base.unwrap_or_else(|| "vaultscope.dev".to_string());

        let (effective_pelican_url, pinned_pelican) = if !pelican_url.is_empty() && !self.dev_mode {
            match crate::routes::admin::settings::resolve_pinned_external_https_url(&pelican_url).await {
                Ok((host, addrs)) => (pelican_url, Some((host, addrs))),
                Err(e) => {
                    tracing::warn!(url = %pelican_url, error = ?e, "Pelican URL failed external HTTPS/SSRF validation; refusing to connect");
                    (String::new(), None)
                }
            }
        } else {
            (pelican_url, None)
        };

        let mut engine = vaultscope_connectors::ocd_engine::OcdEngine::with_pelican(
            "Frankfurt (DE-FRA1)".to_string(),
            base_domain,
            effective_pelican_url,
            app_key,
            client_key,
            default_egg_id,
            default_node_id,
        )
        .with_cloudflare(cf_token, cf_zone_id, cf_target_ip);
        if let Some((host, addrs)) = pinned_pelican {
            engine = engine.with_pinned_pelican_addrs(&host, &addrs);
        }
        engine
    }

    pub async fn ocd_ingress_sync_token(&self, db: Option<&sqlx::PgPool>) -> Option<String> {
        let enc_key = self.encryption_key_bytes();
        let mut token = env::var("OCD_INGRESS_SYNC_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(pool) = db {
            if let Ok(Some(row)) = sqlx::query_as::<_, vaultscope_db::models::Setting>(
                "SELECT * FROM settings WHERE key = 'ocd_ingress_sync_token'",
            )
            .fetch_optional(pool)
            .await
            {
                if let Some(s) = row.value.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    let dec = crate::routes::admin::settings::decrypt_setting_secret(&enc_key, s);
                    if !dec.is_empty() {
                        token = Some(dec);
                    }
                }
            }
        }
        token
    }
}

fn required(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("{} must be set", name))
}

fn required_oidc_secret(name: &str, authentik_enabled: bool, dev_mode: bool) -> String {
    let val = env::var(name).unwrap_or_default();
    if authentik_enabled && !dev_mode && val.trim().is_empty() {
        panic!("{} must be set when AUTHENTIK_ENABLED is true in non-dev mode", name);
    }
    val
}

/// SEC-002 FIX: Validate encryption key strength
fn validate_encryption_key(key: &str) {
    // Minimum length check: 32 bytes = 64 hex chars or 44 base64 chars
    if key.len() < 32 {
        panic!(
            "ENCRYPTION_KEY must be at least 32 characters long (got {} chars). \
             Generate a secure key with: openssl rand -hex 32",
            key.len()
        );
    }

    // Reject common weak development keys
    let weak_keys = [
        "dev", "test", "secret", "password", "changeme", "localhost",
        "development", "testing", "mysecret", "key", "encryption",
        "12345", "qwerty", "admin", "root", "demo", "placeholder", "example",
    ];

    let is_prod = env::var("ENVIRONMENT").unwrap_or_default() == "production";
    let key_lower = key.to_lowercase();
    if is_prod {
        for weak in &weak_keys {
            if key_lower.contains(weak) {
                panic!(
                    "ENCRYPTION_KEY appears to be a weak development key containing '{}'. \
                     Use a cryptographically secure random key. \
                     Generate one with: openssl rand -hex 32",
                    weak
                );
            }
        }
    }

    // Check if key has sufficient entropy (not all same character)
    let chars: Vec<char> = key.chars().collect();
    let unique_chars: std::collections::HashSet<_> = chars.iter().collect();
    if unique_chars.len() < 8 {
        panic!(
            "ENCRYPTION_KEY has insufficient entropy (only {} unique characters). \
             Use a cryptographically secure random key. \
             Generate one with: openssl rand -hex 32",
            unique_chars.len()
        );
    }
    let trimmed_key = key.trim();
    let is_64_hex = trimmed_key.len() == 64 && trimmed_key.bytes().all(|b| b.is_ascii_hexdigit());
    if !is_64_hex {
        let prefix_unique: std::collections::HashSet<u8> = key.as_bytes().iter().take(32).copied().collect();
        if prefix_unique.len() < 8 {
            panic!(
                "ENCRYPTION_KEY first 32 bytes have insufficient entropy (only {} unique bytes). Generate a secure 64-hex key with: openssl rand -hex 32",
                prefix_unique.len()
            );
        }
    }

    #[cfg(not(debug_assertions))]
    {
        // In production/release builds, require even stronger keys
        if key.len() < 64 {
            panic!(
                "ENCRYPTION_KEY must be at least 64 characters in production (got {} chars). \
                 Generate a secure key with: openssl rand -hex 32",
                key.len()
            );
        }
    }
}

/// SEC-002 FIX: Validate JWT secret strength
pub fn validate_jwt_secret(secret: &str) {
    validate_jwt_secret_with_mode(secret, cfg!(not(debug_assertions)));
}

pub fn validate_jwt_secret_with_mode(secret: &str, release_mode: bool) {
    if secret.len() < 32 {
        panic!(
            "JWT_SECRET must be at least 32 characters long (got {} chars). \
             Generate a secure secret with: openssl rand -hex 32",
            secret.len()
        );
    }

    // Reject common weak secrets
    let weak_secrets = ["secret", "jwt", "token", "auth", "key"];
    let secret_lower = secret.to_lowercase();
    for weak in &weak_secrets {
        if secret_lower == *weak {
            panic!(
                "JWT_SECRET is too weak ('{}'). \
                 Use a cryptographically secure random secret. \
                 Generate one with: openssl rand -hex 32",
                weak
            );
        }
    }

    let unique_chars: std::collections::HashSet<char> = secret.chars().collect();
    if unique_chars.len() < 12 {
        panic!(
            "JWT_SECRET has insufficient entropy (only {} unique characters, minimum 12). \
             Use a cryptographically secure random secret. \
             Generate one with: openssl rand -hex 32",
            unique_chars.len()
        );
    }

    if release_mode {
        if secret.len() < 64 {
            panic!(
                "JWT_SECRET must be at least 64 characters in release mode (got {} chars). \
                 Generate a secure secret with: openssl rand -hex 32",
                secret.len()
            );
        }
        for placeholder in ["change-me", "changeme", "dev-secret", "replace-me"] {
            if secret_lower.contains(placeholder) {
                panic!(
                    "JWT_SECRET contains placeholder substring '{}'. \
                     Use a cryptographically secure random secret.",
                    placeholder
                );
            }
        }
    }
}

fn resolve_redis_url_from_env() -> String {
    resolve_redis_url_with(
        env::var("REDIS_URL").ok(),
        env::var("REDIS_PASSWORD").ok(),
    )
}

fn resolve_redis_url_with(redis_url: Option<String>, redis_password: Option<String>) -> String {
    let base = redis_url
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "redis://redis:6379".to_string());
    let Some(pw) = redis_password.filter(|p| !p.is_empty()) else {
        return base;
    };
    if let Ok(mut parsed) = reqwest::Url::parse(&base) {
        if parsed.password().is_none() {
            let _ = parsed.set_password(Some(&pw));
            return parsed.to_string();
        }
    }
    base
}

#[cfg(test)]
mod tests {
    use super::resolve_redis_url_with;

    #[test]
    fn resolve_redis_url_percent_encodes_redis_password() {
        let resolved = resolve_redis_url_with(
            Some("redis://redis:6379".to_string()),
            Some("p@ss:w/rd#1".to_string()),
        );
        assert_eq!(resolved, "redis://:p%40ss%3Aw%2Frd%231@redis:6379");

        let preserved = resolve_redis_url_with(
            Some("redis://:explicit@redis:6379/0".to_string()),
            Some("ignored".to_string()),
        );
        assert_eq!(preserved, "redis://:explicit@redis:6379/0");

        let empty_pw = resolve_redis_url_with(None, Some("".to_string()));
        assert_eq!(empty_pw, "redis://redis:6379");
    }
}

#[cfg(test)]
mod fallback_tests {
    use super::*;

    #[test]
    fn debug_builds_and_dev_mode_never_fall_back_to_production() {
        // Tests run as debug builds, so no fallback in either mode.
        assert!(!production_fallbacks_allowed(false));
        assert!(!production_fallbacks_allowed(true));
    }
}
