//! Apps that a customer lets into the account: Vi in Discord, and MCP clients such as Claude Code
//! or Codex. Nothing is given out before the customer said yes on /dashboard/api. What an app then
//! holds is a row in `customer_api_keys`, so permissions, channels, the activity log and removing
//! it work as for every other key.
//!
//! * MCP clients sign in with OAuth 2.1 and PKCE, as the MCP specification asks for (2026-07-28,
//!   basic/authorization). They get an access token for an hour and a refresh token that changes at
//!   every use. Both only work through our MCP server.
//! * Vi has no address the browser could come back to. It asks with the device flow (RFC 8628) and
//!   a secret of its own, sends the member a link, and picks up an API key after the yes.

use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use rand::RngCore;
use reqwest::Url;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use vaultscope_db::models::ActorType;

use crate::auth::permissions::{self, GRANULAR_PERMISSIONS};
use crate::auth::{hash_api_key as hash, APP_TOKEN_PREFIX, CUSTOMER_API_KEY_PREFIX};
use crate::error::ApiError;
use crate::routes::admin::settings::resolve_pinned_external_https_url;
use crate::state::AppState;

pub const VI: &str = "vi";
/// How long a question can be answered, and an answer be picked up.
pub const QUESTION_SECONDS: i64 = 600;
const CODE_SECONDS: i64 = 60;
pub const ACCESS_SECONDS: i64 = 3600;
/// A connection that nobody used for this long is over.
const REFRESH_DAYS: i64 = 90;
/// Two copies of a client that share their sign-in may both renew it, or an answer may get lost.
/// After this time, a refresh token that comes back was copied by somebody.
const RETRY_SECONDS: i64 = 120;
/// Vi asks every five seconds whether there is an answer.
pub const POLL_SECONDS: i64 = 5;
const MOST_APPS: i64 = 25;

/// What an app may do that doesn't say what it wants: look, but change nothing.
pub const LOOK: &[&str] = &["account:read", "billing:read", "ocd:read", "services:read", "tickets:read"];

/// Editors that take the answer under an address scheme of their own.
const EDITORS: &[&str] = &["cursor", "vscode", "vscode-insiders", "windsurf"];

const GONE: &str = "This link has expired or was already used. Start again in the app.";

pub fn random() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn long_secret(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|s| s.trim().to_string()).filter(|s| s.len() >= 32)
}

/// Vi proves itself with a secret that both sides have in their environment. Without it Vi can't
/// ask, and members paste a key as before.
pub fn is_vi(secret: &str) -> bool {
    long_secret("VI_APP_SECRET").is_some_and(|ours| bool::from(ours.as_bytes().ct_eq(secret.trim().as_bytes())))
}

/// The address of our MCP server. Tokens of MCP clients are made for it and nothing else.
pub fn mcp_address() -> String {
    std::env::var("MCP_PUBLIC_URL").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).unwrap_or_else(|| "https://mcp.vaultscope.dev/mcp".into())
}

/// Where customers say yes, and who vouches for the tokens.
pub fn issuer(state: &AppState) -> String {
    state.config.storefront_url.trim().trim_end_matches('/').to_string()
}

/// A name as it may stand on the page: one line, no invisible characters, and without the name of
/// the server that some clients add ("Claude Code (vaultscope)").
pub fn clean_name(raw: &str) -> Option<String> {
    let visible: String = raw.chars().filter(|c| !c.is_control() && !matches!(*c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')).collect();
    let line = visible.split_whitespace().collect::<Vec<_>>().join(" ");
    let short = match line.rfind(" (") {
        Some(at) if line.ends_with(')') => &line[..at],
        _ => &line,
    };
    let name: String = short.chars().take(60).collect();
    let name = name.trim().to_string();
    (!name.is_empty()).then_some(name)
}

fn is_this_computer(url: &Url) -> bool {
    url.scheme() == "http" && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
}

/// Where a browser may be sent with an answer. Everything else is refused, because a browser would
/// also run a `javascript:` address.
pub fn redirect_allowed(uri: &str) -> bool {
    if uri.len() > 500 {
        return false;
    }
    let Ok(url) = Url::parse(uri) else { return false };
    if url.fragment().is_some() || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    is_this_computer(&url) || (url.scheme() == "https" && url.host_str().is_some()) || EDITORS.contains(&url.scheme())
}

/// The same address, letter by letter. Programs on this computer get a free port at every start, so
/// theirs may differ (RFC 8252, 7.3).
pub fn same_redirect(registered: &str, asked: &str) -> bool {
    if registered == asked {
        return true;
    }
    let (Ok(mut a), Ok(mut b)) = (Url::parse(registered), Url::parse(asked)) else { return false };
    if !is_this_computer(&a) || !is_this_computer(&b) {
        return false;
    }
    a.set_port(None).is_ok() && b.set_port(None).is_ok() && a == b
}

/// The host the answer goes to. `None` is a program on the customer's own computer.
fn answer_host(uri: &str) -> Option<String> {
    let url = Url::parse(uri).ok()?;
    if url.scheme() == "https" { url.host_str().map(str::to_string) } else { None }
}

// ── Clients ─────────────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Debug, sqlx::FromRow)]
pub struct Client {
    pub id: String,
    pub name: String,
    pub redirect_uris: Vec<String>,
}

/// RFC 7591. The answer holds no secret: these programs could not keep one.
pub async fn register(state: &AppState, name: Option<&str>, redirect_uris: Vec<String>) -> Result<Client, &'static str> {
    if redirect_uris.is_empty() || redirect_uris.len() > 10 || !redirect_uris.iter().all(|uri| redirect_allowed(uri)) {
        return Err("invalid_redirect_uri");
    }
    let client = Client { id: format!("mcp_{}", &random()[..32]), name: name.and_then(clean_name).unwrap_or_else(|| "MCP client".into()), redirect_uris };
    tidy(&state.db).await;
    sqlx::query("INSERT INTO app_clients (id, name, redirect_uris) VALUES ($1, $2, $3)")
        .bind(&client.id)
        .bind(&client.name)
        .bind(&client.redirect_uris)
        .execute(&state.db)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Registering an MCP client failed");
            "server_error"
        })?;
    Ok(client)
}

/// Whether this client asked before. Without that it holds no code and no token, so an exchange need
/// not look for its description, which anybody could have us fetch.
pub async fn is_known(state: &AppState, id: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM app_clients WHERE id = $1)").bind(id).fetch_one(&state.db).await
}

/// `Ok(None)`: nobody knows this client.
pub async fn client(state: &AppState, id: &str) -> Result<Option<Client>, ApiError> {
    if id.is_empty() || id.len() > 500 {
        return Ok(None);
    }
    let known: Option<(String, String, Vec<String>, bool)> =
        sqlx::query_as("SELECT id, name, redirect_uris, COALESCE(fresh_until > now(), true) FROM app_clients WHERE id = $1").bind(id).fetch_optional(&state.db).await?;
    match known {
        Some((id, name, redirect_uris, true)) => return Ok(Some(Client { id, name, redirect_uris })),
        None if !id.starts_with("https://") => return Ok(None),
        _ => {}
    }
    let Some((client, seconds)) = described_at(id).await else { return Ok(None) };
    sqlx::query(
        "INSERT INTO app_clients (id, name, redirect_uris, fresh_until) VALUES ($1, $2, $3, now() + make_interval(secs => $4))
         ON CONFLICT (id) DO UPDATE SET name = excluded.name, redirect_uris = excluded.redirect_uris, fresh_until = excluded.fresh_until",
    )
    .bind(&client.id)
    .bind(&client.name)
    .bind(&client.redirect_uris)
    .bind(seconds as f64)
    .execute(&state.db)
    .await?;
    Ok(Some(client))
}

/// Whether this can be the address of a client's description (draft-ietf-oauth-client-id-metadata-document, 3).
fn is_description_address(id: &str) -> bool {
    let Ok(url) = Url::parse(id) else { return false };
    // The parser removes dot segments, so an address that comes out changed had some.
    url.scheme() == "https" && url.path().len() > 1 && url.query().is_none() && url.fragment().is_none() && url.username().is_empty() && url.password().is_none() && url.as_str() == id
}

#[derive(Deserialize)]
struct Description {
    client_id: String,
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
    token_endpoint_auth_method: Option<String>,
}

/// Reads what a client says about itself at its own address, and for how many seconds that counts.
async fn described_at(id: &str) -> Option<(Client, u64)> {
    if !is_description_address(id) {
        return None;
    }
    let read = async {
        // Only public addresses, and the connection goes to exactly those that were checked.
        let (host, addresses) = resolve_pinned_external_https_url(id).await.map_err(|e| format!("{e:?}"))?;
        let http = reqwest::Client::builder()
            .resolve_to_addrs(&host, &addresses)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(5))
            .no_proxy()
            .user_agent("VaultScope (+https://vaultscope.de)")
            .build()
            .map_err(|e| e.to_string())?;
        let mut answer = http.get(id).header("accept", "application/json").send().await.map_err(|e| e.to_string())?;
        if answer.status() != reqwest::StatusCode::OK {
            return Err(format!("HTTP {}", answer.status()));
        }
        let seconds = answer.headers().get("cache-control").and_then(|v| v.to_str().ok()).and_then(max_age).unwrap_or(3600).clamp(300, 86_400);
        let mut body = Vec::new();
        while let Some(part) = answer.chunk().await.map_err(|e| e.to_string())? {
            body.extend_from_slice(&part);
            if body.len() > 16 * 1024 {
                return Err("longer than 16 KB".into());
            }
        }
        Ok::<_, String>((body, seconds))
    };
    match read.await.and_then(|(body, seconds)| Ok((understood(id, &body)?, seconds))) {
        Ok(found) => Some(found),
        Err(e) => {
            tracing::info!(client = %id, error = %e, "The description of an MCP client could not be read");
            None
        }
    }
}

fn max_age(header: &str) -> Option<u64> {
    header.split(',').find_map(|part| part.trim().strip_prefix("max-age=")?.parse().ok())
}

fn understood(id: &str, body: &[u8]) -> Result<Client, String> {
    let said: Description = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    if said.client_id != id {
        return Err("it describes another client".into());
    }
    if said.token_endpoint_auth_method.is_some_and(|m| m != "none") {
        return Err("it wants to prove itself in a way that is not offered".into());
    }
    let redirect_uris: Vec<String> = said.redirect_uris.into_iter().filter(|uri| redirect_allowed(uri)).take(20).collect();
    if redirect_uris.is_empty() {
        return Err("it names no address that answers may go to".into());
    }
    let name = said.client_name.as_deref().and_then(clean_name).ok_or("it has no name")?;
    Ok(Client { id: id.to_string(), name, redirect_uris })
}

// ── The question ────────────────────────────────────────────────────────────────────────────────

/// What stands in the address of /dashboard/api: the code of a link that Vi sent, or the parameters
/// of an authorization request.
#[derive(Clone, Debug, Default, Deserialize, utoipa::ToSchema, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(default)]
pub struct Asked {
    pub request: Option<String>,
    pub response_type: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub scope: Option<String>,
    pub resource: Option<String>,
    pub state: Option<String>,
}

pub struct Question {
    pub app: String,
    pub name: String,
    pub user: Option<(String, String)>,
    pub scopes: Vec<String>,
    pub ends_at: Option<DateTime<Utc>>,
    way: Way,
}

enum Way {
    /// Vi asks again and again whether its question was answered.
    Waiting(Uuid),
    /// The browser takes the answer back to the client.
    Back { uri: String, challenge: String, state: Option<String> },
}

impl Question {
    /// The host the browser goes to afterwards; `None` when it stays on the customer's computer.
    pub fn host(&self) -> Option<String> {
        match &self.way {
            Way::Back { uri, .. } => answer_host(uri),
            Way::Waiting(_) => None,
        }
    }

    /// Whether the answer goes to a program on the customer's computer.
    pub fn on_this_computer(&self) -> bool {
        matches!(&self.way, Way::Back { uri, .. } if answer_host(uri).is_none())
    }

    /// The customer may give an MCP client more or less than it asked for. Vi has no use for more.
    pub fn may_get(&self, scopes: &[String]) -> bool {
        match self.way {
            Way::Waiting(_) => scopes.iter().all(|s| self.scopes.contains(s)),
            Way::Back { .. } => scopes.iter().all(|s| GRANULAR_PERMISSIONS.contains(&s.as_str())),
        }
    }
}

/// The site that vouches for an MCP client's name. Clients that registered themselves can call
/// themselves anything.
pub fn described_by(app: &str) -> Option<String> {
    app.starts_with("https://").then(|| Url::parse(app).ok()?.host_str().map(str::to_string)).flatten()
}

/// The permissions in a `scope` that exist here. Clients also send words that mean nothing to us.
pub fn known_scopes(raw: Option<&str>) -> Vec<String> {
    let mut found: Vec<String> = raw.unwrap_or_default().split_whitespace().filter(|s| GRANULAR_PERMISSIONS.contains(s)).map(str::to_string).collect();
    if found.is_empty() {
        found = LOOK.iter().map(|s| s.to_string()).collect();
    }
    found.sort();
    found.dedup();
    found
}

fn bad(text: &str) -> ApiError {
    ApiError::BadRequest(text.into())
}

/// Whether tokens for this address are ours to give. The bare host stands for the server, too.
pub fn is_our_mcp(resource: &str) -> bool {
    let (Ok(asked), Ok(ours)) = (Url::parse(resource.trim()), Url::parse(&mcp_address())) else { return false };
    asked.origin() == ours.origin() && matches!(asked.path().trim_end_matches('/'), p if p.is_empty() || p == ours.path().trim_end_matches('/'))
}

pub async fn question(state: &AppState, asked: &Asked) -> Result<Question, ApiError> {
    if let Some(link) = asked.request.as_deref().map(str::trim).filter(|l| !l.is_empty()) {
        type Row = (Uuid, String, String, Option<String>, Option<String>, Vec<String>, DateTime<Utc>);
        let (id, app, name, user_id, user_name, scopes, ends_at): Row = sqlx::query_as(
            "SELECT id, app, app_name, app_user_id, app_user_name, scopes, expires_at FROM app_grants
             WHERE link_hash = $1 AND state = 'waiting' AND expires_at > now()",
        )
        .bind(hash(link))
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound(GONE.into()))?;
        return Ok(Question { app, name, user: user_id.zip(user_name), scopes, ends_at: Some(ends_at), way: Way::Waiting(id) });
    }

    const PARTS: &str = "This request is not complete. Start again in the app.";
    let given = |v: &Option<String>| v.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    if !permissions::mcp_gateway_ready() {
        return Err(bad("Signing in with MCP clients is not set up here. Use an API key."));
    }
    let (Some(id), Some("code")) = (given(&asked.client_id), asked.response_type.as_deref()) else { return Err(bad(PARTS)) };
    let client = client(state, &id).await?.ok_or_else(|| bad("This app is not known here. Remove its connection in the app and add it again."))?;
    let uri = match given(&asked.redirect_uri) {
        Some(uri) => uri,
        None if client.redirect_uris.len() == 1 => client.redirect_uris[0].clone(),
        None => return Err(bad(PARTS)),
    };
    if !redirect_allowed(&uri) || !client.redirect_uris.iter().any(|known| same_redirect(known, &uri)) {
        return Err(bad("This app wants the answer at an address it did not name before. Nothing was connected."));
    }
    let challenge = given(&asked.code_challenge).filter(|c| c.len() == 43 && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    let (Some(challenge), Some("S256")) = (challenge, asked.code_challenge_method.as_deref()) else { return Err(bad(PARTS)) };
    if given(&asked.resource).is_some_and(|r| !is_our_mcp(&r)) {
        return Err(bad("This app asks for access to a different server. Nothing was connected."));
    }
    Ok(Question {
        app: client.id,
        name: client.name,
        user: None,
        scopes: known_scopes(asked.scope.as_deref()),
        ends_at: None,
        way: Way::Back { uri, challenge, state: asked.state.clone().filter(|s| !s.is_empty()) },
    })
}

/// The address of the client with the answer in it.
fn back(state: &AppState, uri: &str, given: Option<&str>, answer: (&str, &str)) -> Result<String, ApiError> {
    let mut url = Url::parse(uri).map_err(|_| bad("This request is not complete. Start again in the app."))?;
    {
        let mut query = url.query_pairs_mut();
        query.append_pair(answer.0, answer.1);
        if let Some(given) = given {
            query.append_pair("state", given);
        }
        query.append_pair("iss", &issuer(state));
    }
    Ok(url.into())
}

pub struct Yes<'a> {
    pub customer: Uuid,
    pub scopes: &'a [String],
    pub days: Option<i64>,
    pub device: Option<&'a str>,
    /// The only services and groups it counts for.
    pub only: Option<&'a crate::auth::reach::Reach>,
    /// Whether it has to ask before it does something with consequences.
    pub ask_first: bool,
}

/// The customer's yes. Returns where the browser goes next, if anywhere.
pub async fn allow(state: &AppState, asked: &Asked, yes: Yes<'_>) -> Result<Option<String>, ApiError> {
    let question = question(state, asked).await?;
    if yes.scopes.is_empty() || !question.may_get(yes.scopes) {
        return Err(bad("Choose at least one of the permissions that are offered."));
    }
    let apps: i64 = sqlx::query_scalar("SELECT count(*) FROM customer_api_keys WHERE customer_id = $1 AND app IS NOT NULL AND revoked_at IS NULL").bind(yes.customer).fetch_one(&state.db).await?;
    if apps >= MOST_APPS {
        return Err(bad("25 apps are connected, which is the most. Remove one that you no longer use first."));
    }
    let days = yes.days.map(|d| d as i32);
    let (services, groups) = (yes.only.map(|it| &it.services), yes.only.map(|it| &it.groups));
    match question.way {
        Way::Waiting(id) => {
            // Vi gets a minute more, or a yes in the last second would be lost.
            let done = sqlx::query(
                "UPDATE app_grants SET state = 'allowed', customer_id = $2, scopes = $3, key_days = $4, only_services = $5, only_groups = $6, ask_first = $7, expires_at = GREATEST(expires_at, now() + interval '1 minute')
                 WHERE id = $1 AND state = 'waiting' AND expires_at > now()",
            )
            .bind(id)
            .bind(yes.customer)
            .bind(yes.scopes)
            .bind(days)
            .bind(services)
            .bind(groups)
            .bind(yes.ask_first)
            .execute(&state.db)
            .await?;
            if done.rows_affected() == 0 {
                return Err(ApiError::NotFound(GONE.into()));
            }
            Ok(None)
        }
        Way::Back { uri, challenge, state: given } => {
            let code = random();
            sqlx::query(
                "INSERT INTO app_grants (id, app, app_name, app_device, secret_hash, redirect_uri, code_challenge, state, scopes, key_days, customer_id, only_services, only_groups, ask_first, expires_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, 'allowed', $8, $9, $10, $11, $12, $13, now() + make_interval(secs => $14))",
            )
            .bind(Uuid::now_v7())
            .bind(&question.app)
            .bind(&question.name)
            .bind(answer_host(&uri).is_none().then_some(yes.device).flatten())
            .bind(hash(&code))
            .bind(&uri)
            .bind(&challenge)
            .bind(yes.scopes)
            .bind(days)
            .bind(yes.customer)
            .bind(services)
            .bind(groups)
            .bind(yes.ask_first)
            .bind(CODE_SECONDS as f64)
            .execute(&state.db)
            .await?;
            sqlx::query("UPDATE app_clients SET used_at = now() WHERE id = $1").bind(&question.app).execute(&state.db).await?;
            back(state, &uri, given.as_deref(), ("code", &code)).map(Some)
        }
    }
}

/// The customer's no.
pub async fn refuse(state: &AppState, asked: &Asked) -> Result<Option<String>, ApiError> {
    match question(state, asked).await?.way {
        Way::Waiting(id) => {
            sqlx::query("UPDATE app_grants SET state = 'refused' WHERE id = $1 AND state = 'waiting'").bind(id).execute(&state.db).await?;
            Ok(None)
        }
        Way::Back { uri, state: given, .. } => back(state, &uri, given.as_deref(), ("error", "access_denied")).map(Some),
    }
}

/// Vi asks for a member. Returns its own secret and the code for the link.
pub async fn ask_for_vi(state: &AppState, scopes: &[String], user_id: &str, user_name: &str) -> Result<(String, String), sqlx::Error> {
    tidy(&state.db).await;
    let (secret, link) = (random(), random()[..32].to_string());
    let mut tx = state.db.begin().await?;
    // Only the newest link of a member counts.
    sqlx::query("DELETE FROM app_grants WHERE app = $1 AND app_user_id = $2 AND state = 'waiting'").bind(VI).bind(user_id).execute(&mut *tx).await?;
    sqlx::query(
        "INSERT INTO app_grants (id, app, app_name, app_user_id, app_user_name, secret_hash, link_hash, state, scopes, expires_at)
         VALUES ($1, $2, 'Vi', $3, $4, $5, $6, 'waiting', $7, now() + make_interval(secs => $8))",
    )
    .bind(Uuid::now_v7())
    .bind(VI)
    .bind(user_id)
    .bind(user_name)
    .bind(hash(&secret))
    .bind(hash(&link))
    .bind(scopes)
    .bind(QUESTION_SECONDS as f64)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((secret, link))
}

// ── What the app gets ───────────────────────────────────────────────────────────────────────────

pub struct Given {
    pub access: String,
    pub refresh: Option<String>,
    /// Seconds; `None` works until the customer removes it.
    pub expires_in: Option<i64>,
    pub scopes: Vec<String>,
}

#[derive(Debug)]
pub enum No {
    /// An error code of RFC 6749 or RFC 8628.
    Because(&'static str),
    Failed(sqlx::Error),
}

impl From<sqlx::Error> for No {
    fn from(e: sqlx::Error) -> Self {
        No::Failed(e)
    }
}

#[derive(sqlx::FromRow)]
struct Grant {
    id: Uuid,
    app: String,
    app_name: String,
    app_user_id: Option<String>,
    app_user_name: Option<String>,
    app_device: Option<String>,
    redirect_uri: Option<String>,
    code_challenge: Option<String>,
    state: String,
    scopes: Vec<String>,
    key_days: Option<i32>,
    only_services: Option<Vec<Uuid>>,
    only_groups: Option<Vec<Uuid>>,
    ask_first: bool,
    customer_id: Option<Uuid>,
    key_id: Option<Uuid>,
    polled_at: Option<DateTime<Utc>>,
    expires_at: DateTime<Utc>,
}

async fn grant(tx: &mut Transaction<'_, Postgres>, app: &str, secret: &str) -> Result<Option<Grant>, sqlx::Error> {
    sqlx::query_as("SELECT * FROM app_grants WHERE secret_hash = $1 AND app = $2 FOR UPDATE").bind(hash(secret)).bind(app).fetch_optional(&mut **tx).await
}

/// Vi fetches the key of an answered question.
pub async fn fetch_for_vi(state: &AppState, secret: &str) -> Result<Given, No> {
    let mut tx = state.db.begin().await?;
    let Some(g) = grant(&mut tx, VI, secret).await? else { return Err(No::Because("invalid_grant")) };
    let now = Utc::now();
    match g.state.as_str() {
        "refused" => return Err(No::Because("access_denied")),
        "used" => return Err(No::Because("invalid_grant")),
        _ if g.expires_at <= now => return Err(No::Because("expired_token")),
        "allowed" => {}
        _ => {
            let too_soon = g.polled_at.is_some_and(|at| now - at < Duration::seconds(POLL_SECONDS - 1));
            sqlx::query("UPDATE app_grants SET polled_at = now() WHERE id = $1").bind(g.id).execute(&mut *tx).await?;
            tx.commit().await?;
            return Err(No::Because(if too_soon { "slow_down" } else { "authorization_pending" }));
        }
    }
    let token = format!("{CUSTOMER_API_KEY_PREFIX}{}", random());
    let (key, ends_at) = connect(&mut tx, &g, &token, &["api"]).await?;
    tx.commit().await?;
    connected(state, &g, key).await;
    Ok(Given { access: token, refresh: None, expires_in: ends_at.map(|at| (at - now).num_seconds()), scopes: g.scopes })
}

/// PKCE, S256.
fn proves(challenge: &str, verifier: &str) -> bool {
    let made = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    bool::from(made.as_bytes().ct_eq(challenge.as_bytes()))
}

/// An MCP client turns its code into tokens.
pub async fn exchange(state: &AppState, client: &str, code: &str, verifier: &str, redirect_uri: Option<&str>) -> Result<Given, No> {
    let mut tx = state.db.begin().await?;
    let Some(g) = grant(&mut tx, client, code).await? else { return Err(No::Because("invalid_grant")) };
    if g.state == "used" {
        // A code that comes twice was read by somebody else. What it opened is closed again.
        if let Some(key) = g.key_id {
            end(&mut tx, key).await?;
            tx.commit().await?;
        }
        return Err(No::Because("invalid_grant"));
    }
    let fits = g.state == "allowed"
        && g.expires_at > Utc::now()
        && g.code_challenge.as_deref().is_some_and(|c| proves(c, verifier))
        && redirect_uri.is_none_or(|uri| g.redirect_uri.as_deref() == Some(uri));
    if !fits {
        return Err(No::Because("invalid_grant"));
    }
    // Nobody can sign in with the key itself, only with the tokens that belong to it.
    let (key, ends_at) = connect(&mut tx, &g, &format!("{APP_TOKEN_PREFIX}{}", random()), &["mcp"]).await?;
    let given = tokens(&mut tx, key, ends_at, g.scopes.clone()).await?;
    tx.commit().await?;
    connected(state, &g, key).await;
    Ok(given)
}

/// Writes the row that a connection is, and closes the one it replaces.
async fn connect(tx: &mut Transaction<'_, Postgres>, g: &Grant, secret: &str, channels: &[&str]) -> Result<(Uuid, Option<DateTime<Utc>>), No> {
    let customer = g.customer_id.ok_or(No::Because("invalid_grant"))?;
    let active: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM customers WHERE id = $1 AND status::text = 'active' AND lifecycle_state = 'active')").bind(customer).fetch_one(&mut **tx).await?;
    if !active {
        return Err(No::Because("invalid_grant"));
    }
    // A client that registered itself is one installation, and a member has one Discord account. A
    // client with an address of its own has the same id on every computer, so those stay side by side.
    sqlx::query(
        "UPDATE customer_api_keys SET revoked_at = now()
         WHERE customer_id = $1 AND app = $2 AND app NOT LIKE 'https://%' AND app_user_id IS NOT DISTINCT FROM $3 AND revoked_at IS NULL",
    )
    .bind(customer)
    .bind(&g.app)
    .bind(&g.app_user_id)
    .execute(&mut **tx)
    .await?;
    let key = Uuid::now_v7();
    let start: String = secret.chars().take(secret.rfind('_').map_or(0, |at| at + 1) + 8).collect();
    let ends_at: Option<DateTime<Utc>> = sqlx::query_scalar(
        "INSERT INTO customer_api_keys (id, customer_id, name, key_prefix, key_hash, scopes, channels, expires_at, app, app_user_id, app_user_name, app_device, only_services, only_groups, ask_first)
         VALUES ($1, $2, $3, $4, $5, $6, $7, now() + make_interval(days => $8), $9, $10, $11, $12, $13, $14, $15) RETURNING expires_at",
    )
    .bind(key)
    .bind(customer)
    .bind(&g.app_name)
    .bind(start)
    .bind(hash(secret))
    .bind(&g.scopes)
    .bind(channels)
    .bind(g.key_days)
    .bind(&g.app)
    .bind(&g.app_user_id)
    .bind(&g.app_user_name)
    .bind(&g.app_device)
    .bind(&g.only_services)
    .bind(&g.only_groups)
    .bind(g.ask_first)
    .fetch_one(&mut **tx)
    .await?;
    sqlx::query("UPDATE app_grants SET state = 'used', key_id = $2 WHERE id = $1").bind(g.id).bind(key).execute(&mut **tx).await?;
    Ok((key, ends_at))
}

async fn connected(state: &AppState, g: &Grant, key: Uuid) {
    let whose = g.app_user_name.as_deref().map(|name| format!(" for the Discord account {name}")).unwrap_or_default();
    note(state, key, "app_connected", &format!("Connected {}{whose} (permissions: {})", g.app_name, g.scopes.join(", "))).await;
}

/// Writes into the customer's activity log what happened with a connection.
async fn note(state: &AppState, key: Uuid, action: &str, detail: &str) {
    let who: Result<Option<(Uuid, String, String)>, _> =
        sqlx::query_as("SELECT c.id, c.email, k.name FROM customer_api_keys k JOIN customers c ON c.id = k.customer_id WHERE k.id = $1").bind(key).fetch_optional(&state.db).await;
    if let Ok(Some((customer, email, name))) = who {
        crate::activity::spawn_record(state.db.clone(), Some(customer), ActorType::Customer, email, "security".into(), action.into(), name, detail.into());
    }
}

async fn tokens(tx: &mut Transaction<'_, Postgres>, key: Uuid, ends_at: Option<DateTime<Utc>>, scopes: Vec<String>) -> Result<Given, sqlx::Error> {
    let now = Utc::now();
    let no_later = |at: DateTime<Utc>| ends_at.map_or(at, |end| end.min(at));
    let (access, refresh) = (format!("{APP_TOKEN_PREFIX}{}", random()), format!("vs_renew_{}", random()));
    let access_ends = no_later(now + Duration::seconds(ACCESS_SECONDS));
    for (token, kind, at) in [(&access, "access", access_ends), (&refresh, "refresh", no_later(now + Duration::days(REFRESH_DAYS)))] {
        sqlx::query("INSERT INTO app_tokens (token_hash, key_id, kind, expires_at) VALUES ($1, $2, $3, $4)").bind(hash(token)).bind(key).bind(kind).bind(at).execute(&mut **tx).await?;
    }
    Ok(Given { access, refresh: Some(refresh), expires_in: Some((access_ends - now).num_seconds()), scopes })
}

/// A new pair of tokens for the old refresh token.
pub async fn renew(state: &AppState, client: &str, refresh: &str) -> Result<Given, No> {
    type Row = (Uuid, Option<DateTime<Utc>>, Option<DateTime<Utc>>, Vec<String>);
    let mut tx = state.db.begin().await?;
    let row: Option<Row> = sqlx::query_as(
        "SELECT k.id, t.used_at, k.expires_at, k.scopes FROM app_tokens t
         JOIN customer_api_keys k ON k.id = t.key_id
         JOIN customers c ON c.id = k.customer_id
         WHERE t.token_hash = $1 AND t.kind = 'refresh' AND t.expires_at > now() AND k.app = $2 AND k.revoked_at IS NULL
           AND c.status::text = 'active' AND c.lifecycle_state = 'active'
         FOR UPDATE OF t",
    )
    .bind(hash(refresh))
    .bind(client)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((key, used_at, ends_at, scopes)) = row else { return Err(No::Because("invalid_grant")) };
    if used_at.is_some_and(|at| Utc::now() - at > Duration::seconds(RETRY_SECONDS)) {
        end(&mut tx, key).await?;
        tx.commit().await?;
        note(state, key, "app_blocked", "Removed the access: an old sign-in of the app was used a second time").await;
        return Err(No::Because("invalid_grant"));
    }
    sqlx::query("UPDATE app_tokens SET used_at = COALESCE(used_at, now()) WHERE token_hash = $1").bind(hash(refresh)).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM app_tokens WHERE key_id = $1 AND (expires_at < now() OR used_at < now() - interval '7 days')").bind(key).execute(&mut *tx).await?;
    let given = tokens(&mut tx, key, ends_at, scopes).await?;
    tx.commit().await?;
    Ok(given)
}

/// Ends a connection at once: from now on neither its key nor its tokens open anything.
async fn end(tx: &mut Transaction<'_, Postgres>, key: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE customer_api_keys SET revoked_at = COALESCE(revoked_at, now()) WHERE id = $1").bind(key).execute(&mut **tx).await?;
    sqlx::query("DELETE FROM app_tokens WHERE key_id = $1").bind(key).execute(&mut **tx).await?;
    Ok(())
}

/// The app gives its access back (RFC 7009), as Vi does on /disconnect. Keys that a customer made by hand
/// stay: whoever finds one should not be able to end it.
pub async fn give_back(state: &AppState, token: &str) -> Result<(), sqlx::Error> {
    let mut tx = state.db.begin().await?;
    let key: Option<Uuid> = sqlx::query_scalar(
        "SELECT k.id FROM customer_api_keys k WHERE k.app IS NOT NULL AND k.revoked_at IS NULL
           AND (k.key_hash = $1 OR k.id = (SELECT key_id FROM app_tokens WHERE token_hash = $1))",
    )
    .bind(hash(token))
    .fetch_optional(&mut *tx)
    .await?;
    let Some(key) = key else { return Ok(()) };
    end(&mut tx, key).await?;
    tx.commit().await?;
    note(state, key, "app_left", "Removed the access: the app gave it back").await;
    Ok(())
}

/// Remembers which program came through the MCP server with a key ("claude-code 2.1").
pub fn seen_with(db: PgPool, key: Uuid, client: &str) {
    let (name, version) = client.rsplit_once('/').map_or((client, None), |(name, version)| (name, Some(version)));
    let Some(name) = clean_name(name) else { return };
    let version = version.and_then(clean_name);
    tokio::spawn(async move {
        let done = sqlx::query(
            "INSERT INTO api_key_clients (key_id, name, version)
             SELECT $1, $2, $3 WHERE (SELECT count(*) FROM api_key_clients WHERE key_id = $1 AND name <> $2) < 20
             ON CONFLICT (key_id, name) DO UPDATE SET version = excluded.version, last_seen_at = now()
             WHERE api_key_clients.last_seen_at < now() - interval '1 minute'",
        )
        .bind(key)
        .bind(&name)
        .bind(&version)
        .execute(&db)
        .await;
        if let Err(e) = done {
            tracing::warn!(error = %e, "Remembering an MCP client failed");
        }
    });
}

/// Removes what nobody can use any more.
async fn tidy(db: &PgPool) {
    for sql in [
        "DELETE FROM app_grants WHERE expires_at < now() - interval '1 day'",
        "UPDATE customer_api_keys k SET revoked_at = now() WHERE k.app IS NOT NULL AND k.app <> 'vi' AND k.revoked_at IS NULL
           AND NOT EXISTS (SELECT 1 FROM app_tokens t WHERE t.key_id = k.id AND t.expires_at > now())",
        "DELETE FROM app_tokens WHERE expires_at < now() - interval '1 day'",
        "DELETE FROM app_clients c WHERE COALESCE(c.used_at + interval '90 days', c.created_at + interval '7 days') < now()
           AND NOT EXISTS (SELECT 1 FROM customer_api_keys k WHERE k.app = c.id AND k.revoked_at IS NULL)",
    ] {
        if let Err(e) = sqlx::query(sql).execute(db).await {
            tracing::warn!(error = %e, "Cleaning up after connected apps failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_only_go_where_a_browser_may_go() {
        for good in ["https://claude.ai/api/mcp/auth_callback", "http://localhost:3118/callback", "http://127.0.0.1/callback", "http://[::1]:9/cb", "cursor://anysphere.cursor-mcp/oauth/callback", "vscode://dynamicauthprovider/x"] {
            assert!(redirect_allowed(good), "{good}");
        }
        for wrong in ["javascript:alert(1)", "data:text/html,x", "http://example.com/callback", "https://user:pw@example.com/", "https://example.com/#x", "file:///etc/passwd", "ms-msdt:/id", "http://localhost.example.com/cb", "http://127.0.0.1.example.com/", "nonsense", ""] {
            assert!(!redirect_allowed(wrong), "{wrong}");
        }
    }

    #[test]
    fn only_the_port_of_this_computer_may_differ() {
        assert!(same_redirect("http://127.0.0.1/callback", "http://127.0.0.1:50123/callback"));
        assert!(same_redirect("http://localhost:3000/callback", "http://localhost:3118/callback"));
        assert!(!same_redirect("http://localhost/callback", "http://127.0.0.1/callback"));
        assert!(!same_redirect("http://localhost/callback", "http://localhost:3118/other"));
        assert!(!same_redirect("https://example.com/cb", "https://example.com:8443/cb"));
        assert!(!same_redirect("https://example.com/cb", "https://example.com/cb?x=1"));
    }

    #[test]
    fn names_are_one_plain_line() {
        assert_eq!(clean_name("Claude Code (vaultscope)").as_deref(), Some("Claude Code"));
        assert_eq!(clean_name("  Codex\n\u{202e} CLI ").as_deref(), Some("Codex CLI"));
        assert_eq!(clean_name("(x)").as_deref(), Some("(x)"));
        assert_eq!(clean_name("\u{200b}"), None);
        assert_eq!(clean_name(&"x".repeat(200)).unwrap().len(), 60);
    }

    #[test]
    fn a_client_is_only_described_at_its_own_address() {
        assert!(is_description_address("https://claude.ai/oauth/claude-code-client-metadata"));
        for wrong in ["http://claude.ai/x", "https://claude.ai/", "https://claude.ai", "https://claude.ai/a/../b", "https://claude.ai/a?b=1", "https://claude.ai/a#b", "https://me@claude.ai/a"] {
            assert!(!is_description_address(wrong), "{wrong}");
        }
        let id = "https://example.com/client";
        let said = |v: serde_json::Value| understood(id, v.to_string().as_bytes());
        let good = said(serde_json::json!({ "client_id": id, "client_name": "Editor", "redirect_uris": ["http://localhost/callback", "javascript:alert(1)"] })).unwrap();
        assert_eq!((good.name.as_str(), good.redirect_uris.len()), ("Editor", 1));
        assert!(said(serde_json::json!({ "client_id": "https://example.com/other", "client_name": "Editor", "redirect_uris": ["http://localhost/callback"] })).is_err());
        assert!(said(serde_json::json!({ "client_id": id, "client_name": "Editor", "redirect_uris": [] })).is_err());
        assert!(said(serde_json::json!({ "client_id": id, "client_name": "Editor", "redirect_uris": ["http://localhost/cb"], "token_endpoint_auth_method": "client_secret_basic" })).is_err());
    }

    #[test]
    fn unknown_scopes_never_become_permissions() {
        assert_eq!(known_scopes(Some("services:power offline_access admin services:power")), ["services:power"]);
        assert_eq!(known_scopes(Some("openid")), LOOK);
        assert_eq!(known_scopes(None), LOOK);
        assert!(!known_scopes(Some("full")).contains(&"full".to_string()));
    }

    #[test]
    fn the_proof_must_fit_the_challenge() {
        // The example of RFC 7636, appendix B.
        assert!(proves("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"));
        assert!(!proves("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXK"));
    }
}
