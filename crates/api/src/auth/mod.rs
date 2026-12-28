pub mod confirm;
pub mod jwt;
pub mod approval;
pub mod permissions;
pub mod reach;

use axum::extract::{ConnectInfo, FromRef, FromRequestParts};
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use axum::http::HeaderMap;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::ApiError;
use crate::state::{AppState, SseTicketEntry};

pub const CUSTOMER_API_KEY_PREFIX: &str = "vs_live_";
/// What an MCP client signs in with after the customer let it in (see `crate::apps`). Behind it
/// stands an API key like any other.
pub const APP_TOKEN_PREFIX: &str = "vs_app_";
const API_KEY_JTI_PREFIX: &str = "api_key:";
const IMPERSONATE_JTI_PREFIX: &str = "impersonate:";

/// Validated customer API key identity, granted permissions and channels attached to request extensions.
#[derive(Clone, Debug)]
pub struct AuthenticatedApiKey {
    pub claims: Claims,
    pub key_id: Uuid,
    pub name: String,
    pub scopes: Vec<String>,
    pub channels: Vec<String>,
    pub expires_at: Option<DateTime<Utc>>,
    /// Set for a key that counts only for a part of the account.
    pub reach: Option<reach::Reach>,
    /// The services that such a key reaches. Filled in once a request has passed the check.
    pub only: Option<Vec<Uuid>>,
    /// What has consequences waits for the customer's yes.
    pub ask_first: bool,
}

impl AuthenticatedApiKey {
    /// Whether this service may be in what the key gets to see.
    pub fn sees(&self, service: Uuid) -> bool {
        match &self.only {
            Some(ids) => ids.contains(&service),
            None => self.reach.is_none(),
        }
    }
}

/// Validates, deduplicates, and canonicalizes requested customer API key permissions
/// (granular permissions or the legacy `read`/`services`/`support`/`full` bundles).
pub fn normalize_api_key_scopes(requested: Option<&[String]>) -> Result<Vec<String>, ApiError> {
    permissions::normalize_grants(requested)
}

/// Enforces least-privilege permissions for customer API keys on `/api/storefront/*` routes.
/// Interactive-only account, security, credential, and billing-email actions remain forbidden for static API keys.
pub fn is_api_key_authorized(
    method: &axum::http::Method,
    storefront_subpath: &str,
    scopes: &[String],
) -> bool {
    permissions::is_authorized(method, storefront_subpath, scopes)
}

/// Returns true when `Claims` represent a CAMOS staff impersonation session.
pub fn is_impersonated_session(claims: &Claims) -> bool {
    claims
        .jti
        .as_deref()
        .is_some_and(|j| j.starts_with(IMPERSONATE_JTI_PREFIX))
}

/// Enforces security boundaries for CAMOS staff impersonation tokens on `/api/storefront/*` routes.
pub fn is_impersonated_route_allowed(
    method: &axum::http::Method,
    storefront_subpath: &str,
) -> bool {
    let sub = storefront_subpath.strip_prefix("/api/storefront").unwrap_or(storefront_subpath);
    let sub = if sub.is_empty() { "/" } else { sub };
    let is_read = *method == axum::http::Method::GET || *method == axum::http::Method::HEAD;

    if (sub == "/api-keys" || sub.starts_with("/api-keys/")) && !is_read {
        return false;
    }
    if (sub == "/profile" || sub.starts_with("/profile/")) && !is_read {
        return false;
    }
    if (sub == "/discord" || sub.starts_with("/discord/")) && !is_read {
        return false;
    }
    // Where the customer gets alerts is up to them.
    if (sub == "/alerts" || sub.starts_with("/alerts/")) && !is_read {
        return false;
    }
    // Nobody writes in public in a customer's name.
    if sub.starts_with("/forum/") && !is_read {
        return false;
    }
    // Where the customer is signed in is nobody else's business.
    if sub == "/sessions" || sub.starts_with("/sessions/") {
        return false;
    }
    // Hiding a notice or the first steps for good is up to the customer.
    if (sub.starts_with("/notices/") || sub.starts_with("/first-steps/")) && !is_read {
        return false;
    }
    // These answers may cost something.
    if sub.starts_with("/services/") && sub.ends_with("/details") && !is_read {
        return false;
    }
    // Agreeing to something, maybe at a price, is up to the customer.
    if sub.starts_with("/tickets/") && sub.contains("/offers/") {
        return false;
    }
    // Whom a service belongs to is decided by both owners alone.
    if sub.starts_with("/transfers") || (sub.starts_with("/services/") && sub.ends_with("/transfer") && !is_read) {
        return false;
    }
    // The command connects the server to the storage.
    if sub.starts_with("/services/") && sub.ends_with("/server-backup") && !is_read {
        return false;
    }
    if permissions::reveals_a_login(sub) {
        return false;
    }
    if sub == "/ocd/export"
        || sub == "/ocd/moves"
        || sub.starts_with("/ocd/moves/")
        || sub == "/ocd/migrate"
        || sub == "/ocd/migrations"
        || sub.starts_with("/ocd/migrations/")
    {
        return false;
    }
    if sub.starts_with("/ocd/instances/") && sub.ends_with("/env") && !is_read {
        return false;
    }
    // Files hold passwords and the data of the customer's own users. A link to them is as good.
    if sub.starts_with("/services/") && (sub.trim_end_matches('/').ends_with("/storage/files") || sub.contains("/storage/shares")) {
        return false;
    }
    if sub.starts_with("/ocd/instances/") && (sub.ends_with("/files") || sub.contains("/files/") || sub.ends_with("/command") || sub.ends_with("/variables")) {
        return false;
    }
    if sub.starts_with("/ocd/instances/") && (sub.ends_with("/password") || sub.ends_with("/reset-password") || sub.ends_with("/download-link")) {
        return false;
    }
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Claims {
    pub sub: Uuid,
    pub email: String,
    pub role: String,
    pub audience: Audience,
    pub exp: i64,
    pub iat: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_version: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Audience {
    Admin,
    Storefront,
}

pub struct AuthAdmin(pub Claims);
pub struct AuthCustomer(pub Claims);

impl<S> FromRequestParts<S> for AuthAdmin
where
    S: Send + Sync,
    AppState: FromRef<S>,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let app_state = AppState::from_ref(state);
        // SEC-003: Pass expected audience to JWT/ticket verification
        let claims = extract_claims(parts, &app_state, Audience::Admin).await?;
        // Double-check audience (defense in depth)
        if claims.audience != Audience::Admin {
            return Err(ApiError::Forbidden);
        }
        verify_admin_live(&app_state, &claims).await?;
        Ok(AuthAdmin(claims))
    }
}

impl<S> FromRequestParts<S> for AuthCustomer
where
    S: Send + Sync,
    AppState: FromRef<S>,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let app_state = AppState::from_ref(state);
        // SEC-003: Pass expected audience to JWT/ticket verification
        let claims = extract_claims(parts, &app_state, Audience::Storefront).await?;
        // Double-check audience (defense in depth)
        if claims.audience != Audience::Storefront {
            return Err(ApiError::Forbidden);
        }
        if !is_api_key_session(&claims) {
            let peer = parts.extensions.get::<ConnectInfo<std::net::SocketAddr>>().map(|c| c.0.ip());
            crate::sessions::check(&app_state, &claims, &parts.headers, peer).await?;
        }
        Ok(AuthCustomer(claims))
    }
}

pub async fn verify_admin_live(state: &AppState, claims: &Claims) -> Result<(), ApiError> {
    let claim_version = claims.auth_version.ok_or(ApiError::Unauthorized)?;
    let row: Option<(i64, String, Option<String>, Option<String>)> = sqlx::query_as(
        r#"SELECT s.auth_version, s.external_id, c.status::text, c.lifecycle_state
           FROM staff s
           LEFT JOIN customers c ON ('customer_' || c.id::text) = s.external_id
           WHERE s.id = $1"#,
    )
    .bind(claims.sub)
    .fetch_optional(&state.db)
    .await?;

    let Some((db_ver, external_id, cust_status, cust_lifecycle)) = row else {
        return Err(ApiError::Unauthorized);
    };
    if claim_version != db_ver {
        return Err(ApiError::Unauthorized);
    }
    if external_id.starts_with("customer_") {
        match (cust_status.as_deref(), cust_lifecycle.as_deref()) {
            (Some("active"), Some("active")) => {}
            _ => return Err(ApiError::Unauthorized),
        }
    }
    Ok(())
}

/// Whether a Bearer string is meant to be an API key or an app's token, rather than a session.
pub fn starts_like_a_key(token: &str) -> bool {
    token.starts_with(CUSTOMER_API_KEY_PREFIX) || token.starts_with(APP_TOKEN_PREFIX)
}

/// Returns true when a Bearer string matches the VaultScope customer API key format.
pub fn is_customer_api_key(token: &str) -> bool {
    let Some(suffix) = token.strip_prefix(CUSTOMER_API_KEY_PREFIX).or_else(|| token.strip_prefix(APP_TOKEN_PREFIX)) else {
        return false;
    };
    suffix.len() >= 16
        && suffix.len() <= 120
        && suffix.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Computes the hex-encoded SHA-256 hash stored for API key verification.
pub fn hash_api_key(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// Returns true when `Claims` were minted from a customer API key rather than an interactive JWT.
/// The API key a request came with, if it came with one.
pub fn api_key_id(claims: &Claims) -> Option<Uuid> {
    claims.jti.as_deref()?.strip_prefix(API_KEY_JTI_PREFIX)?.parse().ok()
}

pub fn is_api_key_session(claims: &Claims) -> bool {
    claims
        .jti
        .as_deref()
        .is_some_and(|j| j.starts_with(API_KEY_JTI_PREFIX))
}

#[derive(sqlx::FromRow)]
struct CustomerApiKeyAuthRow {
    key_id: Uuid,
    customer_id: Uuid,
    email: String,
    key_name: String,
    scopes: Vec<String>,
    channels: Vec<String>,
    only_services: Option<Vec<Uuid>>,
    only_groups: Option<Vec<Uuid>>,
    ask_first: bool,
    status: String,
    lifecycle_state: String,
    auth_version: i64,
    expires_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
    last_used_at: Option<DateTime<Utc>>,
}

/// Authenticates a customer API key against PostgreSQL and updates `last_used_at` at most once per minute.
pub async fn verify_customer_api_key_db(
    pool: &sqlx::PgPool,
    raw_token: &str,
) -> Result<AuthenticatedApiKey, ApiError> {
    if !is_customer_api_key(raw_token) {
        return Err(ApiError::Unauthorized);
    }

    let key_hash = hash_api_key(raw_token);
    let row = sqlx::query_as::<_, CustomerApiKeyAuthRow>(&format!(
        r#"SELECT k.id AS key_id,
                  k.customer_id,
                  c.email,
                  k.name AS key_name,
                  k.scopes,
                  k.channels,
                  k.only_services,
                  k.only_groups,
                  k.ask_first,
                  c.status::text AS status,
                  c.lifecycle_state,
                  c.auth_version,
                  k.expires_at,
                  k.revoked_at,
                  k.last_used_at
           FROM customer_api_keys k
           JOIN customers c ON c.id = k.customer_id
           {}"#,
        if raw_token.starts_with(APP_TOKEN_PREFIX) {
            "JOIN app_tokens t ON t.key_id = k.id WHERE t.token_hash = $1 AND t.kind = 'access' AND t.expires_at > now()"
        } else {
            "WHERE k.key_hash = $1"
        }
    ))
    .bind(&key_hash)
    .fetch_optional(pool)
    .await?;

    let Some(row) = row else {
        return Err(ApiError::Unauthorized);
    };

    let now = Utc::now();
    if row.revoked_at.is_some()
        || row.expires_at.is_some_and(|exp| exp <= now)
        || row.status != "active"
        || row.lifecycle_state != "active"
    {
        return Err(ApiError::Unauthorized);
    }

    let should_touch_last_used = row
        .last_used_at
        .is_none_or(|prev| now.signed_duration_since(prev) > Duration::seconds(60));
    if should_touch_last_used {
        let pool = pool.clone();
        let key_id = row.key_id;
        tokio::spawn(async move {
            let _ = sqlx::query(
                r#"UPDATE customer_api_keys
                   SET last_used_at = $1
                   WHERE id = $2
                     AND (last_used_at IS NULL OR last_used_at < $1 - interval '60 seconds')"#,
            )
            .bind(now)
            .bind(key_id)
            .execute(&pool)
            .await;
        });
    }

    let exp = row
        .expires_at
        .map(|dt| dt.timestamp())
        .unwrap_or_else(|| (now + Duration::days(365)).timestamp());

    Ok(AuthenticatedApiKey {
        claims: Claims {
            sub: row.customer_id,
            email: row.email,
            role: "customer".to_string(),
            audience: Audience::Storefront,
            exp,
            iat: now.timestamp(),
            auth_version: Some(row.auth_version),
            jti: Some(format!("{}{}", API_KEY_JTI_PREFIX, row.key_id)),
        },
        key_id: row.key_id,
        name: row.key_name,
        scopes: row.scopes,
        channels: row.channels,
        expires_at: row.expires_at,
        reach: (row.only_services.is_some() || row.only_groups.is_some())
            .then(|| reach::Reach { services: row.only_services.unwrap_or_default(), groups: row.only_groups.unwrap_or_default() }),
        only: None,
        ask_first: row.ask_first,
    })
}

/// Authenticates a customer API key using `AppState`.
pub async fn authenticate_customer_api_key(
    state: &AppState,
    raw_token: &str,
) -> Result<Claims, ApiError> {
    Ok(verify_customer_api_key_db(&state.db, raw_token).await?.claims)
}

pub const SESSION_COOKIE_STOREFRONT: &str = "vs_session";
pub const SESSION_COOKIE_ADMIN: &str = "vs_admin_session";

pub fn session_cookie_name(audience: &Audience) -> &'static str {
    match audience {
        Audience::Admin => SESSION_COOKIE_ADMIN,
        Audience::Storefront => SESSION_COOKIE_STOREFRONT,
    }
}

/// Extracts a named cookie value from incoming `Cookie` headers.
pub fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for hdr in headers.get_all(axum::http::header::COOKIE) {
        let Ok(raw) = hdr.to_str() else { continue };
        for pair in raw.split(';') {
            let mut kv = pair.trim().splitn(2, '=');
            if kv.next().map(str::trim) == Some(name) {
                if let Some(val) = kv.next().map(str::trim).filter(|v| !v.is_empty()) {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

/// Builds a hardened `Set-Cookie` header value for an interactive browser session JWT.
pub fn session_cookie_header(
    audience: &Audience,
    token: &str,
    max_age_secs: i64,
    dev_mode: bool,
) -> axum::http::HeaderValue {
    let name = session_cookie_name(audience);
    let max_age = max_age_secs.max(0);
    let secure = if dev_mode { "" } else { "; Secure" };
    let val = format!(
        "{name}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}{secure}"
    );
    axum::http::HeaderValue::from_str(&val)
        .unwrap_or_else(|_| axum::http::HeaderValue::from_static(""))
}

/// A change of the password or of two-factor sign-in ends every session of the account. The one
/// that made it goes on: its cookie moves to the new version and ends when it would have anyway.
/// `auth_version` is what the change itself wrote, so a sign-out that came later still counts.
/// Only for browsers: whoever sends a token along holds it themselves.
pub async fn renewed_session(state: &AppState, headers: &HeaderMap, claims: &Claims, auth_version: i64) -> HeaderMap {
    let mut out = HeaderMap::new();
    let by_cookie = !headers.contains_key(AUTHORIZATION) && extract_cookie(headers, SESSION_COOKIE_STOREFRONT).is_some();
    if !by_cookie || claims.audience != Audience::Storefront || is_impersonated_session(claims) || is_api_key_session(claims) {
        return out;
    }
    let now = Utc::now().timestamp();
    let renewed = Claims {
        iat: now,
        auth_version: Some(auth_version),
        jti: Some(Uuid::now_v7().to_string()),
        ..claims.clone()
    };
    if let Ok(token) = jwt::sign(&renewed, &state.config.jwt_secret) {
        if let Err(e) = crate::sessions::renew(&state.db, claims, &renewed).await {
            tracing::warn!(error = %e, "A session was not moved to its new token");
        }
        let cookie = session_cookie_header(&Audience::Storefront, &token, renewed.exp - now, state.config.dev_mode);
        out.insert(axum::http::header::SET_COOKIE, cookie);
    }
    out
}

/// Builds a `Set-Cookie` header value that clears the session cookie immediately.
pub fn clear_session_cookie_header(audience: &Audience, dev_mode: bool) -> axum::http::HeaderValue {
    let name = session_cookie_name(audience);
    let secure = if dev_mode { "" } else { "; Secure" };
    let val = format!("{name}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0{secure}");
    axum::http::HeaderValue::from_str(&val)
        .unwrap_or_else(|_| axum::http::HeaderValue::from_static(""))
}

/// Authenticates a Bearer JWT, customer API key, or HttpOnly session cookie against the live database.
pub async fn authenticate_any_bearer(
    headers: &HeaderMap,
    state: &AppState,
) -> Result<Claims, ApiError> {
    if let Some(auth_header) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        let token = auth_header
            .strip_prefix("Bearer ")
            .map(str::trim)
            .ok_or(ApiError::Unauthorized)?;

        if starts_like_a_key(token) {
            return authenticate_customer_api_key(state, token).await;
        }

        let claims = jwt::verify_any_audience(token, &state.config.jwt_secret)?;
        match claims.audience {
            Audience::Admin => verify_admin_live(state, &claims).await?,
            Audience::Storefront => crate::sessions::check(state, &claims, headers, None).await?,
        }
        return Ok(claims);
    }

    if let Some(tok) = extract_cookie(headers, SESSION_COOKIE_ADMIN) {
        if let Ok(claims) = jwt::verify(&tok, &state.config.jwt_secret, Audience::Admin) {
            if verify_admin_live(state, &claims).await.is_ok() {
                return Ok(claims);
            }
        }
    }
    if let Some(tok) = extract_cookie(headers, SESSION_COOKIE_STOREFRONT) {
        if let Ok(claims) = jwt::verify(&tok, &state.config.jwt_secret, Audience::Storefront) {
            if crate::sessions::check(state, &claims, headers, None).await.is_ok() {
                return Ok(claims);
            }
        }
    }

    Err(ApiError::Unauthorized)
}

async fn extract_claims(
    parts: &Parts,
    state: &AppState,
    expected_audience: Audience,
) -> Result<Claims, ApiError> {
    if let Some(verified) = parts.extensions.get::<AuthenticatedApiKey>() {
        if expected_audience != Audience::Storefront {
            return Err(ApiError::Forbidden);
        }
        return Ok(verified.claims.clone());
    }

    if let Some(header) = parts
        .headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let token = header
            .strip_prefix("Bearer ")
            .map(str::trim)
            .ok_or(ApiError::Unauthorized)?;
        if starts_like_a_key(token) {
            if expected_audience != Audience::Storefront {
                return Err(ApiError::Forbidden);
            }
            return authenticate_customer_api_key(state, token).await;
        }
        return jwt::verify(token, &state.config.jwt_secret, expected_audience);
    }

    if let Some(cookie_token) = extract_cookie(&parts.headers, session_cookie_name(&expected_audience)) {
        return jwt::verify(&cookie_token, &state.config.jwt_secret, expected_audience);
    }

    // Never accept raw JWTs via `?token=` query string.
    // Only single-use short-lived `?ticket=` is accepted on SSE `/events` endpoints.
    if parts.uri.path().ends_with("/events") {
        if let Some(query) = parts.uri.query() {
            if let Some(ticket) = query.split('&').find_map(|pair| {
                let mut kv = pair.splitn(2, '=');
                if kv.next()? == "ticket" {
                    kv.next()
                } else {
                    None
                }
            }) {
                return consume_sse_ticket(state, ticket, expected_audience).await;
            }
        }
    }

    Err(ApiError::Unauthorized)
}

async fn consume_sse_ticket(
    state: &AppState,
    ticket: &str,
    expected_audience: Audience,
) -> Result<Claims, ApiError> {
    if ticket.is_empty()
        || ticket.len() > 128
        || !ticket.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(ApiError::Unauthorized);
    }

    let now = Utc::now().timestamp();
    let mut entry: Option<SseTicketEntry> = None;

    if let Some(mut conn) = state.redis.clone() {
        let key = format!("vs:sse:{}", ticket);
        let script = redis::Script::new(
            r#"local v = redis.call('GET', KEYS[1])
               if v then redis.call('DEL', KEYS[1]) end
               return v"#,
        );
        match script.key(&key).invoke_async::<_, Option<String>>(&mut conn).await {
            Ok(Some(raw)) => {
                entry = serde_json::from_str(&raw).ok();
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!("Redis SSE ticket lookup failed: {}", e);
            }
        }
    }

    if entry.is_none() {
        let mut store = state.sse_tickets.write().await;
        entry = store.remove(ticket);
        store.retain(|_, v| v.expires_at >= now);
    }

    let entry = entry.ok_or(ApiError::Unauthorized)?;
    if entry.expires_at < now {
        return Err(ApiError::Unauthorized);
    }
    if entry.audience != expected_audience {
        return Err(ApiError::Forbidden);
    }

    Ok(Claims {
        sub: entry.sub,
        email: entry.email,
        role: entry.role,
        audience: entry.audience,
        exp: entry.expires_at,
        iat: now,
        auth_version: entry.auth_version,
        jti: entry.jti,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_customer_api_key_format_and_hashing() {
        let valid = "vs_live_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(is_customer_api_key(valid));
        assert!(!is_customer_api_key("vs_live_short"));
        assert!(!is_customer_api_key("vs_test_0123456789abcdef0123456789abcdef"));
        assert!(!is_customer_api_key("vs_live_zzzzzzzzzzzzzzzzzzzz"));

        let h1 = hash_api_key(valid);
        let h2 = hash_api_key(valid);
        assert_eq!(h1.len(), 64);
        assert_eq!(h1, h2);
        assert_ne!(h1, valid);
    }

    #[test]
    fn detects_api_key_session_claims() {
        let base = Claims {
            sub: Uuid::nil(),
            email: "user@example.com".into(),
            role: "customer".into(),
            audience: Audience::Storefront,
            exp: 0,
            iat: 0,
            auth_version: Some(1),
            jti: Some("api_key:00000000-0000-0000-0000-000000000001".into()),
        };
        assert!(is_api_key_session(&base));

        let jwt_claims = Claims {
            jti: Some("normal-jwt-jti".into()),
            ..base
        };
        assert!(!is_api_key_session(&jwt_claims));
    }

    #[test]
    fn normalizes_and_validates_api_key_scopes() {
        assert_eq!(normalize_api_key_scopes(None).unwrap(), vec!["full"]);
        assert_eq!(
            normalize_api_key_scopes(Some(&[
                " READ ".into(),
                "Services".into(),
                "read".into(),
            ]))
            .unwrap(),
            vec!["read", "services"]
        );
        assert_eq!(
            normalize_api_key_scopes(Some(&["read".into(), "full".into()])).unwrap(),
            vec!["full"]
        );
        assert!(normalize_api_key_scopes(Some(&[])).is_err());
        assert!(normalize_api_key_scopes(Some(&["admin".into()])).is_err());
    }

    #[test]
    fn enforces_api_key_scope_and_sensitive_route_matrix() {
        use axum::http::Method;

        let read_only = vec!["read".to_string()];
        assert!(is_api_key_authorized(&Method::GET, "/services", &read_only));
        assert!(is_api_key_authorized(&Method::GET, "/profile", &read_only));
        assert!(is_api_key_authorized(&Method::GET, "/api-keys", &read_only));
        assert!(!is_api_key_authorized(&Method::GET, "/services/1/credentials", &read_only));
        assert!(!is_api_key_authorized(&Method::GET, "/services/1/ipmi", &read_only));
        assert!(!is_api_key_authorized(&Method::GET, "/ocd/export", &read_only));
        assert!(!is_api_key_authorized(&Method::POST, "/services/1/start", &read_only));
        assert!(!is_api_key_authorized(&Method::POST, "/tickets", &read_only));
        assert!(!is_api_key_authorized(&Method::POST, "/orders", &read_only));

        let services = vec!["services".to_string()];
        assert!(is_api_key_authorized(&Method::GET, "/billing", &services));
        assert!(is_api_key_authorized(&Method::GET, "/ocd/export", &services));
        assert!(is_api_key_authorized(&Method::POST, "/services/1/start", &services));
        assert!(is_api_key_authorized(&Method::POST, "/ocd/instances/1/env", &services));
        assert!(!is_api_key_authorized(&Method::GET, "/services/1/credentials", &services));
        assert!(!is_api_key_authorized(&Method::POST, "/services/1/ipmi", &services));
        assert!(!is_api_key_authorized(&Method::POST, "/services/1/console", &services));
        assert!(!is_api_key_authorized(&Method::POST, "/ocd/domains/addon", &services));
        assert!(!is_api_key_authorized(&Method::POST, "/ocd/domains/addon/payment-intent", &services));
        assert!(!is_api_key_authorized(&Method::POST, "/tickets", &services));
        assert!(!is_api_key_authorized(&Method::POST, "/orders", &services));

        let support = vec!["support".to_string()];
        assert!(is_api_key_authorized(&Method::GET, "/tickets", &support));
        assert!(is_api_key_authorized(&Method::POST, "/tickets/1/messages", &support));
        assert!(!is_api_key_authorized(&Method::GET, "/profile", &support));
        assert!(!is_api_key_authorized(&Method::GET, "/billing", &support));
        assert!(!is_api_key_authorized(&Method::GET, "/services/1/credentials", &support));
        assert!(!is_api_key_authorized(&Method::POST, "/services/1/start", &support));

        let full = vec!["full".to_string()];
        assert!(is_api_key_authorized(&Method::POST, "/services/1/start", &full));
        assert!(is_api_key_authorized(&Method::POST, "/tickets", &full));
        assert!(is_api_key_authorized(&Method::POST, "/orders", &full));
        assert!(is_api_key_authorized(&Method::POST, "/ocd/domains/addon", &full));
        // Interactive-only security & credential actions remain forbidden even for 'full'
        assert!(!is_api_key_authorized(&Method::GET, "/services/1/credentials", &full));
        assert!(!is_api_key_authorized(&Method::POST, "/services/1/ipmi", &full));
        assert!(!is_api_key_authorized(&Method::POST, "/api-keys", &full));
        assert!(!is_api_key_authorized(&Method::DELETE, "/api-keys/123", &full));
        assert!(!is_api_key_authorized(&Method::DELETE, "/profile", &full));
        assert!(!is_api_key_authorized(&Method::PUT, "/profile", &full));
        assert!(!is_api_key_authorized(&Method::POST, "/profile/password", &full));
        assert!(!is_api_key_authorized(&Method::POST, "/profile/mfa/disable", &full));

        // Impersonation route boundaries
        assert!(is_impersonated_route_allowed(&Method::GET, "/services"));
        assert!(!is_impersonated_route_allowed(&Method::GET, "/services/1/credentials"));
        assert!(!is_impersonated_route_allowed(&Method::POST, "/services/1/ipmi"));
        assert!(!is_impersonated_route_allowed(&Method::GET, "/services/1/server/access"));
        assert!(!is_impersonated_route_allowed(&Method::POST, "/services/1/server/rescue"));
        assert!(!is_impersonated_route_allowed(&Method::PUT, "/services/1/storage/keys/"));
        assert!(!is_impersonated_route_allowed(&Method::GET, "/services/1/storage/files"));
        assert!(!is_impersonated_route_allowed(&Method::GET, "/services/1/storage/shares"));
        assert!(!is_impersonated_route_allowed(&Method::DELETE, "/services/1/storage/shares/2"));
        assert!(is_impersonated_route_allowed(&Method::GET, "/services/1/storage"));
        assert!(is_impersonated_route_allowed(&Method::GET, "/services/1/server"));
        assert!(!is_impersonated_route_allowed(&Method::POST, "/services/1/console"));
        assert!(!is_impersonated_route_allowed(&Method::GET, "/ocd/export"));
        assert!(!is_impersonated_route_allowed(&Method::POST, "/ocd/moves"));
        assert!(!is_impersonated_route_allowed(&Method::POST, "/ocd/migrate"));
        assert!(!is_impersonated_route_allowed(&Method::GET, "/ocd/migrations"));
        assert!(!is_impersonated_route_allowed(&Method::GET, "/ocd/migrations/123"));
        assert!(!is_impersonated_route_allowed(&Method::PUT, "/ocd/instances/1/env"));
        assert!(!is_impersonated_route_allowed(&Method::POST, "/ocd/instances/1/databases/2/reset-password"));
        assert!(!is_impersonated_route_allowed(&Method::GET, "/ocd/instances/1/databases/2/password"));
        // A backup holds all data of the customer's app.
        assert!(!is_impersonated_route_allowed(&Method::POST, "/ocd/instances/1/backups/2/download-link"));
        assert!(is_impersonated_route_allowed(&Method::GET, "/ocd/instances/1/backups"));
        assert!(!is_impersonated_route_allowed(&Method::GET, "/ocd/instances/1/files"));
        assert!(!is_impersonated_route_allowed(&Method::GET, "/ocd/instances/1/variables"));
        assert!(!is_impersonated_route_allowed(&Method::PUT, "/api/storefront/ocd/instances/1/variables"));
        assert!(!is_impersonated_route_allowed(&Method::GET, "/api/storefront/ocd/instances/1/files/content"));
        assert!(!is_impersonated_route_allowed(&Method::POST, "/ocd/instances/1/command"));
        assert!(is_impersonated_route_allowed(&Method::GET, "/ocd/instances/1/stats"));
        assert!(!is_impersonated_route_allowed(&Method::POST, "/forum/threads"));
        assert!(!is_impersonated_route_allowed(&Method::DELETE, "/api/storefront/forum/posts/1"));
        assert!(is_impersonated_route_allowed(&Method::GET, "/forum/threads/a-question-1a2b3c"));
        assert!(!is_impersonated_route_allowed(&Method::GET, "/sessions"));
        assert!(!is_impersonated_route_allowed(&Method::PUT, "/first-steps/hidden"));
        assert!(!is_impersonated_route_allowed(&Method::DELETE, "/api/storefront/sessions/1"));
        assert!(!is_impersonated_route_allowed(&Method::POST, "/discord/link"));
        assert!(!is_impersonated_route_allowed(&Method::DELETE, "/discord"));
        assert!(is_impersonated_route_allowed(&Method::GET, "/discord"));
        assert!(!is_impersonated_route_allowed(&Method::POST, "/api-keys"));
        assert!(!is_impersonated_route_allowed(&Method::POST, "/profile/password"));
        assert!(!is_impersonated_route_allowed(&Method::DELETE, "/profile"));

        // ocd:read must not access /ocd/migrations* (which contain portable bundle .env secrets)
        let ocd_read = vec!["ocd:read".to_string()];
        let ocd_manage = vec!["ocd:manage".to_string()];
        assert!(!is_api_key_authorized(&Method::GET, "/ocd/migrations", &ocd_read));
        assert!(!is_api_key_authorized(&Method::GET, "/ocd/migrations/123", &ocd_read));
        assert!(is_api_key_authorized(&Method::GET, "/ocd/migrations", &ocd_manage));
    }
}
