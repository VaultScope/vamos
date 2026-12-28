//! Discord roles for customers and partners.
//!
//! A customer links their Discord account from the dashboard (OAuth: `identify` +
//! `role_connections.write`). VaultScope then keeps two things in step:
//!
//! * **Linked-role values** (Discord "role connection" metadata): how many running services the
//!   customer has per category. Server admins create roles in Discord's server settings with
//!   conditions such as "OCD ≥ 1". Discord allows at most five values per app; these are them.
//! * **Bot roles**: Verified Customer (active account with a verified email) and Partner (set by
//!   staff in CAMOS), given and removed by the bot using the role IDs configured in CAMOS.
//!
//! Everything is configured through `settings` (`discord_*`, edited in CAMOS); secrets are
//! encrypted there like every other secret setting.

use std::time::Duration;

use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::ApiError;
use crate::state::AppState;

/// The linked-role values: key, English name, English description, German name, German description.
pub const METADATA_FIELDS: [(&str, &str, &str, &str, &str); 5] = [
    ("ocd", "OCD apps", "Running OCD container apps", "OCD-Apps", "Laufende OCD-Container-Apps"),
    ("vps", "VPS", "Running cloud servers (VPS)", "VPS", "Laufende Cloud-Server (VPS)"),
    ("dedicated", "Dedicated servers", "Running dedicated servers", "Dedizierte Server", "Laufende dedizierte Server"),
    ("sftp", "SFTP storage", "Running SFTP storage plans", "SFTP-Speicher", "Laufende SFTP-Speichertarife"),
    ("game_servers", "Game servers", "Running game servers", "Gameserver", "Laufende Gameserver"),
];

const STATE_TTL_MINUTES: i64 = 10;
const SYNC_EVERY: Duration = Duration::from_secs(600);

fn api_base() -> String {
    // Only the environment can change this (tests point it at a mock); never a setting.
    std::env::var("DISCORD_API_BASE")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "https://discord.com/api/v10".to_string())
}

fn authorize_base() -> String {
    std::env::var("DISCORD_AUTHORIZE_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "https://discord.com/oauth2/authorize".to_string())
}

/// Discord IDs ("snowflakes") are 17-20 digit numbers.
pub fn is_snowflake(s: &str) -> bool {
    (15..=21).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

// ---------------------------------------------------------------------------------------
// Configuration (settings discord_*)
// ---------------------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct DiscordConfig {
    pub enabled: bool,
    pub client_id: String,
    pub client_secret: String,
    pub bot_token: String,
    pub guild_id: String,
    pub partner_role_id: String,
    pub verified_role_id: String,
    pub metadata_registered_at: Option<String>,
    /// The application the fields were registered on (re-register when the ID changes).
    pub metadata_client_id: String,
}

fn setting_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.trim().to_string(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

impl DiscordConfig {
    pub async fn load(state: &AppState) -> Self {
        let rows: Vec<(String, Value)> =
            sqlx::query_as("SELECT key, value FROM settings WHERE key LIKE 'discord\\_%'")
                .fetch_all(&state.db)
                .await
                .unwrap_or_default();
        let enc = state.config.encryption_key_bytes();
        let mut c = DiscordConfig::default();
        for (k, v) in rows {
            let text = crate::routes::admin::settings::decrypt_setting_secret(&enc, &setting_text(&v));
            match k.as_str() {
                "discord_enabled" => c.enabled = matches!(text.to_ascii_lowercase().as_str(), "true" | "1" | "yes" | "on"),
                "discord_client_id" => c.client_id = text,
                "discord_client_secret" => c.client_secret = text,
                "discord_bot_token" => c.bot_token = text,
                "discord_guild_id" => c.guild_id = text,
                "discord_partner_role_id" => c.partner_role_id = text,
                "discord_verified_customer_role_id" => c.verified_role_id = text,
                "discord_metadata_registered_at" => c.metadata_registered_at = Some(text).filter(|s| !s.is_empty()),
                "discord_metadata_client_id" => c.metadata_client_id = text,
                _ => {}
            }
        }
        c
    }

    /// Customers can link their account.
    pub fn oauth_ready(&self) -> bool {
        self.enabled && is_snowflake(&self.client_id) && !self.client_secret.is_empty()
    }

    /// The bot can give roles.
    pub fn bot_ready(&self) -> bool {
        !self.bot_token.is_empty() && is_snowflake(&self.guild_id)
    }

    /// The bot can write to people.
    pub fn can_write(&self) -> bool {
        self.enabled && !self.bot_token.is_empty()
    }

    pub fn redirect_uri(state: &AppState) -> String {
        format!("{}/dashboard/discord/callback", state.config.storefront_url.trim_end_matches('/'))
    }

    pub fn verification_url(state: &AppState) -> String {
        format!("{}/discord/link", state.config.storefront_url.trim_end_matches('/'))
    }
}

// ---------------------------------------------------------------------------------------
// Discord HTTP
// ---------------------------------------------------------------------------------------

fn http() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .user_agent("VaultScope (https://vaultscope.de, 1.0)")
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

/// Sends a request, waiting once (up to 10 s) when Discord rate-limits it.
async fn send(req: reqwest::RequestBuilder) -> Result<reqwest::Response, String> {
    let retry = req.try_clone();
    let resp = req.send().await.map_err(|e| format!("Discord unreachable: {e}"))?;
    if resp.status() != reqwest::StatusCode::TOO_MANY_REQUESTS {
        return Ok(resp);
    }
    let wait = resp
        .json::<Value>()
        .await
        .ok()
        .and_then(|v| v["retry_after"].as_f64())
        .unwrap_or(1.0)
        .clamp(0.1, 10.0);
    tokio::time::sleep(Duration::from_secs_f64(wait)).await;
    match retry {
        Some(r) => r.send().await.map_err(|e| format!("Discord unreachable: {e}")),
        None => Err("Discord rate limit".into()),
    }
}

async fn discord_error(resp: reqwest::Response) -> String {
    let status = resp.status().as_u16();
    let body: Value = resp.json().await.unwrap_or(Value::Null);
    let msg = body["message"].as_str().or(body["error_description"].as_str()).or(body["error"].as_str()).unwrap_or("");
    let code = body["code"].as_i64().map(|c| format!(" (code {c})")).unwrap_or_default();
    format!("Discord answered {status}{code}: {msg}").trim_end_matches(": ").to_string()
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: String,
    expires_in: i64,
    #[serde(default)]
    scope: String,
}

enum TokenError {
    /// The grant (code or refresh token) is no longer valid: the user revoked access.
    InvalidGrant,
    Other(String),
}

async fn token_request(cfg: &DiscordConfig, form: &[(&str, &str)]) -> Result<TokenResponse, TokenError> {
    let mut fields: Vec<(&str, &str)> = vec![("client_id", cfg.client_id.as_str()), ("client_secret", cfg.client_secret.as_str())];
    fields.extend_from_slice(form);
    let resp = send(http().post(format!("{}/oauth2/token", api_base())).form(&fields))
        .await
        .map_err(TokenError::Other)?;
    let status = resp.status().as_u16();
    if !resp.status().is_success() {
        let body: Value = resp.json().await.unwrap_or(Value::Null);
        // Only Discord's "invalid_grant" means the grant is dead; a wrong client secret
        // ("invalid_client") must never be mistaken for a revoked link.
        if status == 400 && body["error"].as_str() == Some("invalid_grant") {
            return Err(TokenError::InvalidGrant);
        }
        let what = body["error"].as_str().unwrap_or("");
        return Err(TokenError::Other(format!("Discord token request answered {status} {what}").trim_end().to_string()));
    }
    resp.json::<TokenResponse>().await.map_err(|e| TokenError::Other(format!("Unexpected token response: {e}")))
}

/// Writes to somebody as the bot. Discord only lets it if they share a server and take messages from there.
pub async fn direct_message(state: &AppState, user_id: &str, message: &Value) -> Result<(), crate::alerts::Problem> {
    use crate::alerts::Problem;
    let later = || Problem { why: "unreachable", for_good: false, wait: None };
    let cfg = DiscordConfig::load(state).await;
    if !cfg.can_write() {
        return Err(later());
    }
    let post = |path: String, body: &Value| http().post(format!("{}{path}", api_base())).header("Authorization", format!("Bot {}", cfg.bot_token)).json(body);
    let refused = |status: u16| if (400..500).contains(&status) && status != 429 && status != 401 { Problem { why: "closed", for_good: true, wait: None } } else { later() };
    let opened = send(post("/users/@me/channels".into(), &json!({ "recipient_id": user_id }))).await.map_err(|_| later())?;
    if !opened.status().is_success() {
        return Err(refused(opened.status().as_u16()));
    }
    let channel: Value = opened.json().await.map_err(|_| later())?;
    let channel = channel["id"].as_str().filter(|id| is_snowflake(id)).ok_or_else(later)?.to_string();
    let sent = send(post(format!("/channels/{channel}/messages"), message)).await.map_err(|_| later())?;
    match sent.status().is_success() {
        true => Ok(()),
        false => Err(refused(sent.status().as_u16())),
    }
}

async fn set_member_role(cfg: &DiscordConfig, user_id: &str, role_id: &str, add: bool) -> Result<(), String> {
    let url = format!("{}/guilds/{}/members/{}/roles/{}", api_base(), cfg.guild_id, user_id, role_id);
    let req = if add { http().put(url) } else { http().delete(url) };
    let resp = send(req.header("Authorization", format!("Bot {}", cfg.bot_token)).header("X-Audit-Log-Reason", "VaultScope account roles")).await?;
    if resp.status().is_success() {
        return Ok(());
    }
    let status = resp.status().as_u16();
    let body: Value = resp.json().await.unwrap_or(Value::Null);
    match body["code"].as_i64() {
        // Removing from someone who left the server is fine.
        Some(10007) if !add => Ok(()),
        Some(10007) => Err("Not a member of the Discord server yet; roles are given once they join.".into()),
        Some(10011) => Err(format!("Role {role_id} doesn't exist on the Discord server.")),
        Some(50013) => Err("The bot lacks permission: give it Manage Roles and move its role above the roles it gives.".into()),
        _ => Err(format!("Discord answered {status}: {}", body["message"].as_str().unwrap_or(""))),
    }
}

/// Registers the five linked-role values on the Discord application (needs the bot token).
pub async fn register_metadata(cfg: &DiscordConfig) -> Result<(), String> {
    if !is_snowflake(&cfg.client_id) || cfg.bot_token.is_empty() {
        return Err("Set the Discord application (client) ID and the bot token first.".into());
    }
    let records: Vec<Value> = METADATA_FIELDS
        .iter()
        .map(|(key, name, desc, name_de, desc_de)| {
            json!({
                "type": 2, // INTEGER_GREATER_THAN_OR_EQUAL
                "key": key,
                "name": name,
                "description": desc,
                "name_localizations": { "de": name_de },
                "description_localizations": { "de": desc_de },
            })
        })
        .collect();
    let resp = send(
        http()
            .put(format!("{}/applications/{}/role-connections/metadata", api_base(), cfg.client_id))
            .header("Authorization", format!("Bot {}", cfg.bot_token))
            .json(&records),
    )
    .await?;
    if resp.status().is_success() {
        Ok(())
    } else {
        Err(discord_error(resp).await)
    }
}

async fn store_setting(db: &sqlx::PgPool, key: &str, value: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO settings (key, value) VALUES ($1, to_jsonb($2::text))
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
    )
    .bind(key)
    .bind(value)
    .execute(db)
    .await
    .map(|_| ())
}

/// Registers the fields and remembers when and on which application.
pub async fn register_and_record(state: &AppState, cfg: &DiscordConfig) -> Result<String, String> {
    register_metadata(cfg).await?;
    let now = Utc::now().to_rfc3339();
    store_setting(&state.db, "discord_metadata_registered_at", &now).await.map_err(|e| e.to_string())?;
    store_setting(&state.db, "discord_metadata_client_id", &cfg.client_id).await.map_err(|e| e.to_string())?;
    Ok(now)
}

/// Registers the linked-role fields once the application ID and bot token are set, and
/// again whenever the application ID changes. Without them Discord offers no conditions.
pub async fn ensure_metadata(state: &AppState) {
    let cfg = DiscordConfig::load(state).await;
    if !cfg.enabled || !is_snowflake(&cfg.client_id) || cfg.bot_token.is_empty() {
        return;
    }
    if cfg.metadata_registered_at.is_some() && cfg.metadata_client_id == cfg.client_id {
        return;
    }
    match register_and_record(state, &cfg).await {
        Ok(_) => tracing::info!("Discord linked-role fields registered"),
        Err(e) => tracing::warn!(error = %e, "could not register Discord linked-role fields"),
    }
}

// ---------------------------------------------------------------------------------------
// Setup check (asks Discord; for CAMOS)
// ---------------------------------------------------------------------------------------

#[derive(Debug, Serialize, ToSchema)]
pub struct SetupCheck {
    pub id: &'static str,
    pub label: &'static str,
    pub ok: bool,
    /// What's wrong and how to fix it (empty when ok).
    pub detail: String,
}

fn check(id: &'static str, label: &'static str, ok: bool, detail: impl Into<String>) -> SetupCheck {
    SetupCheck { id, label, ok, detail: if ok { String::new() } else { detail.into() } }
}

const MANAGE_ROLES: u64 = 1 << 28;
const ADMINISTRATOR: u64 = 1 << 3;

async fn bot_get(cfg: &DiscordConfig, path: &str) -> Result<(u16, Value), String> {
    let resp = send(http().get(format!("{}{}", api_base(), path)).header("Authorization", format!("Bot {}", cfg.bot_token))).await?;
    let status = resp.status().as_u16();
    Ok((status, resp.json().await.unwrap_or(Value::Null)))
}

/// Checks every step of the setup against Discord and says what to fix.
pub async fn check_setup(state: &AppState) -> Vec<SetupCheck> {
    let cfg = DiscordConfig::load(state).await;
    let redirect = DiscordConfig::redirect_uri(state);
    let verification = DiscordConfig::verification_url(state);
    let mut out = vec![check("enabled", "Discord roles switched on", cfg.enabled, "Tick Enabled and save.")];

    if !is_snowflake(&cfg.client_id) || cfg.bot_token.is_empty() {
        out.push(check("app", "Application ID and bot token", false, "Enter the application ID and the bot token, then save."));
        return out;
    }

    // The bot token belongs to this application, and the portal has both URLs.
    match bot_get(&cfg, "/applications/@me").await {
        Ok((200, app)) => {
            let app_id = app["id"].as_str().unwrap_or("");
            out.push(check(
                "app",
                "Bot token belongs to this application",
                app_id == cfg.client_id,
                format!("The bot token is for application {app_id}, but the application ID is {}. Use the token of the same application.", cfg.client_id),
            ));
            let ver = app["role_connections_verification_url"].as_str().unwrap_or("");
            out.push(check(
                "verification_url",
                "Linked Roles Verification URL",
                ver.trim_end_matches('/') == verification,
                format!("Developer Portal → General Information → Linked Roles Verification URL must be {verification} (now: {}).", if ver.is_empty() { "empty" } else { ver }),
            ));
            let redirects: Vec<&str> = app["redirect_uris"].as_array().map(|a| a.iter().filter_map(|v| v.as_str()).collect()).unwrap_or_default();
            out.push(check(
                "redirect",
                "OAuth2 redirect",
                redirects.contains(&redirect.as_str()),
                format!("Developer Portal → OAuth2 → Redirects: add {redirect}"),
            ));
        }
        Ok((401, _)) => {
            out.push(check("app", "Bot token", false, "Discord rejected the bot token. Reset it in Developer Portal → Bot and paste the new one."));
            return out;
        }
        Ok((code, _)) => out.push(check("app", "Application", false, format!("Discord answered {code}."))),
        Err(e) => {
            out.push(check("app", "Application", false, e));
            return out;
        }
    }

    // Client secret: a client-credentials grant only succeeds with the right secret.
    let secret_ok = !cfg.client_secret.is_empty()
        && token_request(&cfg, &[("grant_type", "client_credentials"), ("scope", "identify")]).await.is_ok();
    out.push(check("secret", "Client secret", secret_ok, "Discord rejected the client secret. Copy it again from Developer Portal → OAuth2."));

    // Linked-role fields.
    let fields_ok = match bot_get(&cfg, &format!("/applications/{}/role-connections/metadata", cfg.client_id)).await {
        Ok((200, Value::Array(fields))) => {
            let keys: Vec<&str> = fields.iter().filter_map(|f| f["key"].as_str()).collect();
            METADATA_FIELDS.iter().all(|(k, ..)| keys.contains(k))
        }
        _ => false,
    };
    let fields_ok = fields_ok || {
        // Not there yet: register now.
        register_and_record(state, &cfg).await.is_ok()
    };
    out.push(check("fields", "Linked-role fields registered", fields_ok, "Registering the fields failed; check the bot token and try again."));

    // Bot on the server, allowed to manage roles, and placed above the roles it gives.
    if !is_snowflake(&cfg.guild_id) {
        out.push(check("guild", "Server ID", false, "Enter the server (guild) ID."));
        return out;
    }
    let member = bot_get(&cfg, &format!("/guilds/{}/members/{}", cfg.guild_id, cfg.client_id)).await;
    let roles = bot_get(&cfg, &format!("/guilds/{}/roles", cfg.guild_id)).await;
    let (Ok((200, member)), Ok((200, Value::Array(roles)))) = (member, roles) else {
        out.push(check(
            "guild",
            "Bot is on the server",
            false,
            "Invite the bot: Developer Portal → OAuth2 → URL Generator, scope bot, permission Manage Roles; open the link and pick your server.",
        ));
        return out;
    };
    out.push(check("guild", "Bot is on the server", true, ""));
    let bot_roles: Vec<&str> = member["roles"].as_array().map(|a| a.iter().filter_map(|v| v.as_str()).collect()).unwrap_or_default();
    let find = |id: &str| roles.iter().find(|r| r["id"].as_str() == Some(id));
    let perms = |r: &Value| r["permissions"].as_str().and_then(|p| p.parse::<u64>().ok()).unwrap_or(0);
    let everyone = find(&cfg.guild_id).map(perms).unwrap_or(0);
    let mut bot_perms = everyone;
    let mut bot_top = 0i64;
    for r in bot_roles.iter().filter_map(|id| find(id)) {
        bot_perms |= perms(r);
        bot_top = bot_top.max(r["position"].as_i64().unwrap_or(0));
    }
    out.push(check(
        "manage_roles",
        "Bot may manage roles",
        bot_perms & (MANAGE_ROLES | ADMINISTRATOR) != 0,
        "Give the bot's role the Manage Roles permission (Server Settings → Roles).",
    ));
    for (id, label, role_id) in [
        ("verified_role", "Verified Customer role", &cfg.verified_role_id),
        ("partner_role", "Partner role", &cfg.partner_role_id),
    ] {
        if !is_snowflake(role_id) {
            out.push(check(id, label, false, "Enter the role ID (right-click the role → Copy Role ID)."));
            continue;
        }
        match find(role_id) {
            None => out.push(check(id, label, false, format!("Role {role_id} doesn't exist on this server."))),
            Some(r) => {
                let name = r["name"].as_str().unwrap_or("?").to_string();
                let below = r["position"].as_i64().unwrap_or(0) < bot_top;
                out.push(check(
                    id,
                    label,
                    below && !r["managed"].as_bool().unwrap_or(false),
                    format!("Drag the bot's role above \"{name}\" in Server Settings → Roles; a bot can only give roles below its own."),
                ));
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------
// What a customer should have
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RoleState {
    pub ocd: i64,
    pub vps: i64,
    pub dedicated: i64,
    pub sftp: i64,
    pub game_servers: i64,
    pub verified_customer: bool,
    pub partner: bool,
}

/// Running services per category, the account state and the partner flag.
pub async fn desired_state(db: &sqlx::PgPool, customer_id: Uuid) -> Result<RoleState, sqlx::Error> {
    let (ocd, vps, dedicated, sftp, game_servers): (i64, i64, i64, i64, i64) = sqlx::query_as(
        r#"SELECT COUNT(*) FILTER (WHERE k = 'ocd'),
                  COUNT(*) FILTER (WHERE k = 'vps'),
                  COUNT(*) FILTER (WHERE k = 'dedicated'),
                  COUNT(*) FILTER (WHERE k = 'sftp'),
                  COUNT(*) FILTER (WHERE k = 'game_servers')
           FROM (
               SELECT CASE
                   WHEN LOWER(COALESCE(p.category, '')) IN ('odp', 'ocd') OR p.provider = 'ocd_engine'
                        OR s.ocd_template_slug IS NOT NULL THEN 'ocd'
                   WHEN LOWER(COALESCE(p.category, '')) IN ('game', 'games', 'gameserver', 'gameservers', 'game_server', 'game_servers') THEN 'game_servers'
                   WHEN LOWER(COALESCE(p.category, '')) = 'dedicated' OR p.provider IN ('reliablesite', 'hetzner_robot') THEN 'dedicated'
                   WHEN LOWER(COALESCE(p.category, '')) IN ('sftp', 'storage') OR p.provider = 'sftpgo' THEN 'sftp'
                   WHEN LOWER(COALESCE(p.category, '')) IN ('vps', 'cloud') OR p.provider = 'hetzner_cloud' THEN 'vps'
               END AS k
               FROM services s
               LEFT JOIN products p ON p.id = s.product_id
               WHERE s.customer_id = $1 AND s.status = 'running'::service_status
           ) t"#,
    )
    .bind(customer_id)
    .fetch_one(db)
    .await?;
    let (status, email_verified, is_partner): (String, bool, bool) =
        sqlx::query_as("SELECT status::text, email_verified, is_partner FROM customers WHERE id = $1")
            .bind(customer_id)
            .fetch_one(db)
            .await?;
    Ok(RoleState {
        ocd,
        vps,
        dedicated,
        sftp,
        game_servers,
        verified_customer: status.eq_ignore_ascii_case("active") && email_verified,
        partner: is_partner,
    })
}

// ---------------------------------------------------------------------------------------
// Links
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DiscordLink {
    pub customer_id: Uuid,
    pub discord_user_id: String,
    pub discord_username: String,
    pub access_token_enc: String,
    pub refresh_token_enc: String,
    pub token_expires_at: DateTime<Utc>,
    pub synced_state: Option<Value>,
    pub last_synced_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
}

pub async fn get_link(db: &sqlx::PgPool, customer_id: Uuid) -> Result<Option<DiscordLink>, sqlx::Error> {
    sqlx::query_as(
        "SELECT customer_id, discord_user_id, discord_username, access_token_enc, refresh_token_enc, token_expires_at,
                synced_state, last_synced_at, last_error, created_at
         FROM discord_links WHERE customer_id = $1",
    )
    .bind(customer_id)
    .fetch_optional(db)
    .await
}

fn hash_state(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}

/// Starts linking: returns the Discord authorization URL for this customer.
pub async fn start_link(state: &AppState, customer_id: Uuid) -> Result<String, ApiError> {
    let cfg = DiscordConfig::load(state).await;
    if !cfg.oauth_ready() {
        return Err(ApiError::BadRequest("Discord linking isn't available right now.".into()));
    }
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let raw = hex::encode(bytes);
    sqlx::query("DELETE FROM discord_link_states WHERE expires_at < now() OR customer_id = $1")
        .bind(customer_id)
        .execute(&state.db)
        .await?;
    sqlx::query("INSERT INTO discord_link_states (state_hash, customer_id, expires_at) VALUES ($1, $2, now() + make_interval(mins => $3))")
        .bind(hash_state(&raw))
        .bind(customer_id)
        .bind(STATE_TTL_MINUTES as i32)
        .execute(&state.db)
        .await?;
    let redirect = DiscordConfig::redirect_uri(state);
    let url = reqwest::Url::parse_with_params(
        &authorize_base(),
        &[
            ("client_id", cfg.client_id.as_str()),
            ("redirect_uri", redirect.as_str()),
            ("response_type", "code"),
            ("scope", "identify role_connections.write"),
            ("state", raw.as_str()),
            ("prompt", "consent"),
        ],
    )
    .map_err(|_| ApiError::Internal("Could not build the Discord link".into()))?;
    Ok(url.to_string())
}

/// Finishes linking after Discord redirected back with `code` and `state`.
pub async fn complete_link(state: &AppState, customer_id: Uuid, code: &str, raw_state: &str) -> Result<(), ApiError> {
    let cfg = DiscordConfig::load(state).await;
    if !cfg.oauth_ready() {
        return Err(ApiError::BadRequest("Discord linking isn't available right now.".into()));
    }
    let code = code.trim();
    if code.is_empty() || code.len() > 200 || raw_state.len() > 200 {
        return Err(ApiError::BadRequest("Invalid Discord response.".into()));
    }
    // One-time: the state must belong to this customer and be unused and fresh.
    let ok: Option<Uuid> = sqlx::query_scalar(
        "DELETE FROM discord_link_states WHERE state_hash = $1 AND customer_id = $2 AND expires_at > now() RETURNING customer_id",
    )
    .bind(hash_state(raw_state.trim()))
    .bind(customer_id)
    .fetch_optional(&state.db)
    .await?;
    if ok.is_none() {
        return Err(ApiError::BadRequest("This Discord link has expired. Please start again.".into()));
    }

    let redirect = DiscordConfig::redirect_uri(state);
    let tokens = token_request(&cfg, &[("grant_type", "authorization_code"), ("code", code), ("redirect_uri", redirect.as_str())])
        .await
        .map_err(|e| {
            let e = match e {
                TokenError::InvalidGrant => "invalid_grant".to_string(),
                TokenError::Other(e) => e,
            };
            tracing::warn!(%customer_id, error = %e, "Discord code exchange failed");
            ApiError::BadRequest("Discord didn't accept the authorization. Please try again.".into())
        })?;
    if !tokens.scope.split_whitespace().any(|s| s == "role_connections.write") {
        return Err(ApiError::BadRequest("Please allow VaultScope to update your linked roles on Discord.".into()));
    }
    let me: Value = send(http().get(format!("{}/users/@me", api_base())).bearer_auth(&tokens.access_token))
        .await
        .map_err(ApiError::Internal)?
        .json()
        .await
        .map_err(|_| ApiError::Internal("Unexpected answer from Discord".into()))?;
    let discord_id = me["id"].as_str().filter(|s| is_snowflake(s)).ok_or_else(|| ApiError::Internal("Unexpected answer from Discord".into()))?;
    let username = me["global_name"].as_str().filter(|s| !s.is_empty()).or(me["username"].as_str()).unwrap_or("Discord user");

    let enc = state.config.encryption_key_bytes();
    let access = vaultscope_common::crypto::encrypt_secret_string(&enc, &tokens.access_token)
        .map_err(|_| ApiError::Internal("Could not store the Discord link".into()))?;
    let refresh = vaultscope_common::crypto::encrypt_secret_string(&enc, &tokens.refresh_token)
        .map_err(|_| ApiError::Internal("Could not store the Discord link".into()))?;

    let taken: Option<Uuid> = sqlx::query_scalar("SELECT customer_id FROM discord_links WHERE discord_user_id = $1 AND customer_id <> $2")
        .bind(discord_id)
        .bind(customer_id)
        .fetch_optional(&state.db)
        .await?;
    if taken.is_some() {
        return Err(ApiError::BadRequest("This Discord account is already linked to another VaultScope account.".into()));
    }
    // Linking a different Discord account replaces the old link: take the old account's roles away first.
    if let Some(old) = get_link(&state.db, customer_id).await? {
        if old.discord_user_id != discord_id {
            remove_bot_roles(&cfg, &old.discord_user_id).await;
        }
    }
    sqlx::query(
        "INSERT INTO discord_links (customer_id, discord_user_id, discord_username, access_token_enc, refresh_token_enc, token_expires_at)
         VALUES ($1, $2, $3, $4, $5, now() + make_interval(secs => $6))
         ON CONFLICT (customer_id) DO UPDATE SET
             discord_user_id = EXCLUDED.discord_user_id, discord_username = EXCLUDED.discord_username,
             access_token_enc = EXCLUDED.access_token_enc, refresh_token_enc = EXCLUDED.refresh_token_enc,
             token_expires_at = EXCLUDED.token_expires_at, synced_state = NULL, last_error = NULL, updated_at = now()",
    )
    .bind(customer_id)
    .bind(discord_id)
    .bind(username)
    .bind(access)
    .bind(refresh)
    .bind(tokens.expires_in.clamp(60, 60 * 60 * 24 * 30) as f64)
    .execute(&state.db)
    .await?;
    let _ = sync_customer(state, customer_id, true).await;
    Ok(())
}

async fn remove_bot_roles(cfg: &DiscordConfig, discord_user_id: &str) {
    if !cfg.bot_ready() {
        return;
    }
    for role in [&cfg.verified_role_id, &cfg.partner_role_id] {
        if is_snowflake(role) {
            if let Err(e) = set_member_role(cfg, discord_user_id, role, false).await {
                tracing::warn!(error = %e, "could not remove a Discord role");
            }
        }
    }
}

/// Takes the bot roles away from a Discord user whose VaultScope account is gone.
pub async fn remove_roles_of_deleted(state: &AppState, discord_user_id: &str) {
    let cfg = DiscordConfig::load(state).await;
    remove_bot_roles(&cfg, discord_user_id).await;
}

/// Removes the link: clears the linked-role values, takes the bot roles away, revokes the token.
pub async fn unlink(state: &AppState, customer_id: Uuid) -> Result<bool, ApiError> {
    let Some(link) = get_link(&state.db, customer_id).await? else { return Ok(false) };
    let cfg = DiscordConfig::load(state).await;
    if let Ok(token) = access_token(state, &cfg, &link).await {
        let _ = put_role_connection(&cfg, &token, "", &RoleState::default()).await;
        let _ = send(
            http()
                .post(format!("{}/oauth2/token/revoke", api_base()))
                .form(&[("client_id", cfg.client_id.as_str()), ("client_secret", cfg.client_secret.as_str()), ("token", token.as_str())]),
        )
        .await;
    }
    remove_bot_roles(&cfg, &link.discord_user_id).await;
    sqlx::query("DELETE FROM discord_links WHERE customer_id = $1").bind(customer_id).execute(&state.db).await?;
    Ok(true)
}

/// A valid access token for the link, refreshed when it's about to expire.
/// `Err(None)` means the customer revoked access on Discord's side.
async fn access_token(state: &AppState, cfg: &DiscordConfig, link: &DiscordLink) -> Result<String, Option<String>> {
    let enc = state.config.encryption_key_bytes();
    if link.token_expires_at > Utc::now() + chrono::Duration::minutes(5) {
        return vaultscope_common::crypto::decrypt_secret_string(&enc, &link.access_token_enc)
            .map_err(|_| Some("Stored Discord token can't be read".to_string()));
    }
    let refresh = vaultscope_common::crypto::decrypt_secret_string(&enc, &link.refresh_token_enc)
        .map_err(|_| Some("Stored Discord token can't be read".to_string()))?;
    let tokens = match token_request(cfg, &[("grant_type", "refresh_token"), ("refresh_token", refresh.as_str())]).await {
        Ok(t) => t,
        Err(TokenError::InvalidGrant) => return Err(None),
        Err(TokenError::Other(e)) => return Err(Some(e)),
    };
    let access = vaultscope_common::crypto::encrypt_secret_string(&enc, &tokens.access_token).map_err(|_| Some("encrypt".to_string()))?;
    let refresh = vaultscope_common::crypto::encrypt_secret_string(&enc, &tokens.refresh_token).map_err(|_| Some("encrypt".to_string()))?;
    let _ = sqlx::query(
        "UPDATE discord_links SET access_token_enc = $2, refresh_token_enc = $3, token_expires_at = now() + make_interval(secs => $4), updated_at = now()
         WHERE customer_id = $1",
    )
    .bind(link.customer_id)
    .bind(access)
    .bind(refresh)
    .bind(tokens.expires_in.clamp(60, 60 * 60 * 24 * 30) as f64)
    .execute(&state.db)
    .await;
    Ok(tokens.access_token)
}

async fn put_role_connection(cfg: &DiscordConfig, token: &str, platform_username: &str, s: &RoleState) -> Result<(), String> {
    let mut body = json!({
        "platform_name": "VaultScope",
        "metadata": {
            "ocd": s.ocd.to_string(),
            "vps": s.vps.to_string(),
            "dedicated": s.dedicated.to_string(),
            "sftp": s.sftp.to_string(),
            "game_servers": s.game_servers.to_string(),
        },
    });
    if !platform_username.is_empty() {
        body["platform_username"] = json!(platform_username.chars().take(100).collect::<String>());
    }
    let resp = send(
        http()
            .put(format!("{}/users/@me/applications/{}/role-connection", api_base(), cfg.client_id))
            .bearer_auth(token)
            .json(&body),
    )
    .await?;
    if resp.status().is_success() {
        Ok(())
    } else {
        Err(discord_error(resp).await)
    }
}

// ---------------------------------------------------------------------------------------
// Sync
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncOutcome {
    NotConfigured,
    NotLinked,
    Unchanged,
    Synced,
    /// The customer revoked access on Discord; the link was removed.
    Revoked,
    Failed(String),
}

/// Brings one customer's Discord roles in line. Without `force` nothing is sent when the
/// state matches what was last pushed successfully.
pub async fn sync_customer(state: &AppState, customer_id: Uuid, force: bool) -> SyncOutcome {
    let cfg = DiscordConfig::load(state).await;
    if !cfg.oauth_ready() {
        return SyncOutcome::NotConfigured;
    }
    let link = match get_link(&state.db, customer_id).await {
        Ok(Some(l)) => l,
        Ok(None) => return SyncOutcome::NotLinked,
        Err(e) => return SyncOutcome::Failed(e.to_string()),
    };
    let desired = match desired_state(&state.db, customer_id).await {
        Ok(d) => d,
        Err(e) => return SyncOutcome::Failed(e.to_string()),
    };
    let previous: Option<RoleState> = link.synced_state.clone().and_then(|v| serde_json::from_value(v).ok());
    if !force && previous.as_ref() == Some(&desired) {
        return SyncOutcome::Unchanged;
    }

    let token = match access_token(state, &cfg, &link).await {
        Ok(t) => t,
        Err(None) => {
            tracing::info!(%customer_id, "Discord access revoked by the user; removing the link");
            remove_bot_roles(&cfg, &link.discord_user_id).await;
            let _ = sqlx::query("DELETE FROM discord_links WHERE customer_id = $1").bind(customer_id).execute(&state.db).await;
            return SyncOutcome::Revoked;
        }
        Err(Some(e)) => return record_failure(state, customer_id, e).await,
    };

    let username: String = sqlx::query_scalar("SELECT username FROM customers WHERE id = $1")
        .bind(customer_id)
        .fetch_one(&state.db)
        .await
        .unwrap_or_default();
    let mut errors: Vec<String> = Vec::new();
    if let Err(e) = put_role_connection(&cfg, &token, &username, &desired).await {
        errors.push(format!("Linked roles: {e}"));
    }
    if cfg.bot_ready() {
        let prev = previous.clone().unwrap_or_default();
        for (role, want, had, label) in [
            (&cfg.verified_role_id, desired.verified_customer, prev.verified_customer, "Verified Customer"),
            (&cfg.partner_role_id, desired.partner, prev.partner, "Partner"),
        ] {
            if !is_snowflake(role) || (!force && previous.is_some() && want == had) {
                continue;
            }
            if let Err(e) = set_member_role(&cfg, &link.discord_user_id, role, want).await {
                errors.push(format!("{label} role: {e}"));
            }
        }
    }
    if !errors.is_empty() {
        return record_failure(state, customer_id, errors.join(" ")).await;
    }
    let _ = sqlx::query(
        "UPDATE discord_links SET synced_state = $2, last_synced_at = now(), last_error = NULL, updated_at = now() WHERE customer_id = $1",
    )
    .bind(customer_id)
    .bind(serde_json::to_value(&desired).unwrap_or(Value::Null))
    .execute(&state.db)
    .await;
    SyncOutcome::Synced
}

async fn record_failure(state: &AppState, customer_id: Uuid, error: String) -> SyncOutcome {
    tracing::warn!(%customer_id, %error, "Discord role sync failed");
    let _ = sqlx::query("UPDATE discord_links SET last_error = $2, updated_at = now() WHERE customer_id = $1")
        .bind(customer_id)
        .bind(error.chars().take(500).collect::<String>())
        .execute(&state.db)
        .await;
    SyncOutcome::Failed(error)
}

#[derive(Debug, Default, Serialize, ToSchema)]
#[schema(as = DiscordSyncSummary)]
pub struct SyncSummary {
    pub linked: usize,
    pub synced: usize,
    pub unchanged: usize,
    pub failed: usize,
    pub revoked: usize,
}

pub async fn sync_all(state: &AppState, force: bool) -> SyncSummary {
    let ids: Vec<Uuid> = sqlx::query_scalar("SELECT customer_id FROM discord_links ORDER BY created_at")
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();
    let mut s = SyncSummary { linked: ids.len(), ..Default::default() };
    for id in ids {
        match sync_customer(state, id, force).await {
            SyncOutcome::Synced => {
                s.synced += 1;
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            SyncOutcome::Unchanged | SyncOutcome::NotLinked => s.unchanged += 1,
            SyncOutcome::Revoked => s.revoked += 1,
            SyncOutcome::Failed(_) => s.failed += 1,
            SyncOutcome::NotConfigured => return s,
        }
    }
    s
}

/// Re-checks every linked customer every 10 minutes (service changes, payments, suspensions).
pub async fn run_sync_loop(state: AppState, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    let mut wait = Duration::from_secs(20);
    loop {
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = shutdown.changed() => return,
        }
        wait = SYNC_EVERY;
        ensure_metadata(&state).await;
        let s = sync_all(&state, false).await;
        if s.synced + s.failed + s.revoked > 0 {
            tracing::info!(synced = s.synced, failed = s.failed, revoked = s.revoked, "Discord roles checked");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snowflakes() {
        assert!(is_snowflake("1234567890123456789"));
        assert!(!is_snowflake("12345"));
        assert!(!is_snowflake("12345678901234567x9"));
        assert!(!is_snowflake(""));
    }

    #[test]
    fn five_linked_role_values_with_valid_keys() {
        assert_eq!(METADATA_FIELDS.len(), 5, "Discord allows at most five");
        for (key, name, desc, name_de, desc_de) in METADATA_FIELDS {
            assert!(key.len() <= 50 && key.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'));
            assert!(name.len() <= 100 && name_de.len() <= 100 && desc.len() <= 200 && desc_de.len() <= 200);
        }
    }
}
