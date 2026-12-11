//! Single sign-on into the OCD panel (ocd.vaultscope.de) with the VaultScope account.
//!
//! VaultScope acts as the panel's OAuth 2.0 login provider. The panel's built-in
//! Authentik login is pointed at `{API}/api/oauth/ocd` and calls the Authentik-style
//! paths below, so no panel code changes are needed:
//!
//! * `GET  /application/o/authorize/` sends the browser to the storefront page `/dashboard/ocd-login`.
//!   That page needs a normal VaultScope login (password and, if enabled, 2FA) and then
//!   calls `POST /api/storefront/sso/ocd/authorize`, which returns the redirect back to the
//!   panel with a one-time code.
//! * `POST /application/o/token/` (panel server to VaultScope) swaps the code for a short-lived
//!   access token. Client secret, redirect URI and (when sent) PKCE are checked.
//! * `GET  /application/o/userinfo/` returns the customer's id, email and username.
//!
//! Codes live 60 seconds and work once; access tokens live 5 minutes. Only SHA-256 hashes
//! are stored. Before a code is issued the customer's panel account is created or updated
//! (matched by our `external_id`, never by email alone) and must carry the customer's email,
//! so the panel's "link by email" step can only ever reach that customer's own account.

use axum::extract::{RawQuery, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::{Form, Json};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::auth::{is_api_key_session, is_impersonated_session, AuthCustomer};
use crate::config::OcdSsoConfig;
use crate::error::ApiError;
use crate::state::AppState;

/// customer_id, redirect_uri, code_challenge of a claimed code.
type ClaimedCode = (Uuid, Option<String>, Option<String>);

const CODE_TTL_SECONDS: i32 = 60;
const ACCESS_TTL_SECONDS: i32 = 300;

fn hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.trim().as_bytes()))
}

fn new_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn eq_ct(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn sso_config(state: &AppState) -> Result<&OcdSsoConfig, ApiError> {
    state
        .config
        .ocd_sso
        .as_ref()
        .ok_or_else(|| ApiError::NotFound("OCD single sign-on is not enabled".into()))
}

fn base64url_no_pad(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |acc, (i, b)| acc | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

/// PKCE S256: base64url(sha256(verifier)) without padding.
fn pkce_matches(challenge: &str, verifier: &str) -> bool {
    eq_ct(&base64url_no_pad(&Sha256::digest(verifier.as_bytes())), challenge)
}

/// Routes the panel calls (no CSRF: the token call is server to server and the others are GETs).
pub fn oauth_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .route("/application/o/authorize/", axum::routing::get(authorize_redirect))
        .route("/application/o/token/", axum::routing::post(token))
        .route("/application/o/userinfo/", axum::routing::get(userinfo))
}

/// Storefront route (JWT + CSRF) that the `/dashboard/ocd-login` page calls once the customer is signed in.
pub fn storefront_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(authorize))
}

async fn authorize_redirect(State(state): State<AppState>, RawQuery(query): RawQuery) -> Response {
    let base = state.config.storefront_url.trim_end_matches('/');
    let target = match query.filter(|q| !q.is_empty()) {
        Some(q) => format!("{base}/dashboard/ocd-login?{q}"),
        None => format!("{base}/dashboard/ocd-login"),
    };
    Redirect::to(&target).into_response()
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct AuthorizePayload {
    client_id: String,
    redirect_uri: String,
    #[serde(default)]
    response_type: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    code_challenge: Option<String>,
    #[serde(default)]
    code_challenge_method: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct AuthorizeResponse {
    /// Where the browser goes next: the panel's callback with `code` and `state`.
    redirect: String,
}

#[utoipa::path(
    post,
    path = "/authorize",
    tag = "OCD",
    request_body = AuthorizePayload,
    responses(
        (status = 200, description = "Signed-in customer approved; follow `redirect`", body = AuthorizeResponse),
        (status = 400, description = "Invalid client, redirect URI or unverified email"),
        (status = 403, description = "Impersonated sessions and API keys can't sign in to the OCD panel"),
        (status = 404, description = "Single sign-on is not enabled")
    )
)]
pub(crate) async fn authorize(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Json(payload): Json<AuthorizePayload>,
) -> Result<Json<AuthorizeResponse>, ApiError> {
    let cfg = sso_config(&state)?;
    if is_impersonated_session(&auth.0) || is_api_key_session(&auth.0) {
        return Err(ApiError::ForbiddenMsg(
            "Sign in to the OCD panel with your own VaultScope login, not an API key or a staff view.".into(),
        ));
    }
    if !eq_ct(payload.client_id.trim(), &cfg.client_id) || payload.redirect_uri.trim() != cfg.redirect_uri {
        return Err(ApiError::BadRequest("Unknown OCD panel login request.".into()));
    }
    if payload.response_type.as_deref().is_some_and(|t| t != "code") {
        return Err(ApiError::BadRequest("Unsupported response type.".into()));
    }
    let challenge = match (payload.code_challenge.as_deref().map(str::trim), payload.code_challenge_method.as_deref()) {
        (Some(c), Some("S256")) if !c.is_empty() && c.len() <= 128 => Some(c.to_string()),
        (Some(c), _) if !c.is_empty() => return Err(ApiError::BadRequest("Only S256 PKCE is supported.".into())),
        _ => None,
    };

    let (email, username, verified): (String, String, bool) = sqlx::query_as(
        "SELECT email, username, email_verified FROM customers WHERE id = $1",
    )
    .bind(auth.0.sub)
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::Unauthorized)?;
    if !verified {
        return Err(ApiError::BadRequest(
            "Please confirm your email address first. The OCD panel signs you in with it.".into(),
        ));
    }

    // The panel account must exist, carry this customer's email and belong to this customer.
    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    if !engine.is_live_pelican() {
        return Err(ApiError::BadRequest("The OCD panel is not available right now.".into()));
    }
    let cid = auth.0.sub.to_string();
    let user = if username.trim().is_empty() { email.split('@').next().unwrap_or("vsuser").to_string() } else { username };
    let synced = match engine.ensure_user(&cid, &email, &user, None, None).await {
        Ok(_) => engine.sync_user_credentials(&cid, &email, &user, None, None).await,
        Err(e) => Err(e),
    };
    let panel_user = synced.map_err(|e| {
        tracing::warn!(customer = %cid, error = %e, "OCD SSO: panel account sync failed");
        ApiError::BadRequest("Your OCD panel account could not be prepared. Please contact support.".into())
    })?;
    if let Err(e) = sync_panel_staff_role(&state, auth.0.sub, Some(panel_user.id)).await {
        tracing::warn!(customer = %cid, error = %e, "OCD SSO: panel staff role sync failed");
    }
    if panel_user.external_id.as_deref() != Some(cid.as_str())
        || !panel_user.email.eq_ignore_ascii_case(&email)
        || panel_user.root_admin
    {
        tracing::error!(customer = %cid, "OCD SSO: panel account does not match the customer; refusing");
        return Err(ApiError::BadRequest("Your OCD panel account could not be matched. Please contact support.".into()));
    }

    let code = new_token();
    sqlx::query("DELETE FROM ocd_sso_tokens WHERE expires_at < now() - interval '1 hour'")
        .execute(&state.db)
        .await?;
    sqlx::query(
        "INSERT INTO ocd_sso_tokens (token_hash, kind, customer_id, redirect_uri, code_challenge, expires_at)
         VALUES ($1, 'code', $2, $3, $4, now() + make_interval(secs => $5))",
    )
    .bind(hash(&code))
    .bind(auth.0.sub)
    .bind(&cfg.redirect_uri)
    .bind(challenge)
    .bind(CODE_TTL_SECONDS)
    .execute(&state.db)
    .await?;

    let mut url = reqwest::Url::parse(&cfg.redirect_uri)
        .map_err(|_| ApiError::Internal("OCD_SSO_REDIRECT_URI is not a valid URL".into()))?;
    {
        let mut q = url.query_pairs_mut();
        q.append_pair("code", &code);
        if let Some(s) = payload.state.as_deref().filter(|s| !s.is_empty()) {
            q.append_pair("state", s);
        }
    }
    Ok(Json(AuthorizeResponse { redirect: url.to_string() }))
}

/// CAMOS permission that gives a linked staff member the panel staff role.
pub const PANEL_STAFF_PERMISSION: &str = "ocd.panel_admin";

/// Whether this customer account should hold the panel staff role: linked to a CAMOS staff
/// account whose role grants [`PANEL_STAFF_PERMISSION`], 2FA on, and the account active.
pub async fn is_panel_staff(db: &sqlx::PgPool, customer_id: Uuid) -> Result<bool, sqlx::Error> {
    let row: Option<(Vec<String>, bool)> = sqlx::query_as(
        "SELECT r.permissions, c.two_factor_enabled
         FROM customers c
         JOIN staff s ON s.external_id = 'customer_' || c.id::text
         JOIN roles r ON r.id = s.role_id
         WHERE c.id = $1 AND c.status::text = 'active' AND c.lifecycle_state = 'active'",
    )
    .bind(customer_id)
    .fetch_optional(db)
    .await?;
    Ok(row.is_some_and(|(perms, two_factor)| {
        two_factor && crate::middleware::rbac::permission_satisfies(&perms, PANEL_STAFF_PERMISSION)
    }))
}

/// Gives or takes away the panel staff role for one customer. Does nothing without
/// `OCD_PANEL_STAFF_ROLE_ID`, or when the customer has no panel account yet.
pub async fn sync_panel_staff_role(state: &AppState, customer_id: Uuid, panel_user_id: Option<i64>) -> Result<(), String> {
    let Some(role_id) = state.config.ocd_sso.as_ref().and_then(|c| c.staff_role_id) else {
        return Ok(());
    };
    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    if !engine.is_live_pelican() {
        return Ok(());
    }
    let user_id = match panel_user_id {
        Some(id) => id,
        None => match engine.get_user_by_external_id(&customer_id.to_string()).await.map_err(|e| e.to_string())? {
            Some(u) if !u.root_admin => u.id,
            _ => return Ok(()),
        },
    };
    let staff = is_panel_staff(&state.db, customer_id).await.map_err(|e| e.to_string())?;
    let roles: &[i64] = if staff { &[role_id] } else { &[] };
    engine.set_user_roles(user_id, roles).await.map_err(|e| e.to_string())?;
    tracing::info!(customer = %customer_id, staff, "OCD panel staff role synced");
    Ok(())
}

/// Re-checks the panel staff role for staff accounts (by their `external_id`) in the background,
/// e.g. after a CAMOS role change or when a staff account is removed.
pub fn spawn_panel_staff_sync(state: AppState, staff_external_ids: Vec<String>) {
    let ids: Vec<Uuid> = staff_external_ids
        .iter()
        .filter_map(|e| e.strip_prefix("customer_").and_then(|u| Uuid::parse_str(u).ok()))
        .collect();
    if ids.is_empty() || state.config.ocd_sso.as_ref().and_then(|c| c.staff_role_id).is_none() {
        return;
    }
    tokio::spawn(async move {
        for id in ids {
            if let Err(e) = sync_panel_staff_role(&state, id, None).await {
                tracing::warn!(customer = %id, error = %e, "OCD panel staff role sync failed");
            }
        }
    });
}

#[derive(Deserialize)]
struct TokenForm {
    grant_type: String,
    code: Option<String>,
    redirect_uri: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    code_verifier: Option<String>,
}

fn oauth_error(status: StatusCode, error: &str) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store")], Json(json!({ "error": error }))).into_response()
}

async fn token(State(state): State<AppState>, Form(form): Form<TokenForm>) -> Response {
    let Some(cfg) = state.config.ocd_sso.as_ref() else {
        return oauth_error(StatusCode::NOT_FOUND, "not_enabled");
    };
    // The panel sends its client credentials in the form body (client_secret_post).
    let (Some(id), Some(secret)) = (form.client_id.as_deref(), form.client_secret.as_deref()) else {
        return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client");
    };
    if !eq_ct(id.trim(), &cfg.client_id) || !eq_ct(secret.trim(), &cfg.client_secret) {
        return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client");
    }
    if form.grant_type != "authorization_code" {
        return oauth_error(StatusCode::BAD_REQUEST, "unsupported_grant_type");
    }
    let Some(code) = form.code.as_deref().filter(|c| !c.is_empty()) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    };

    // Single use: the UPDATE claims the code, so a replay finds nothing.
    let claimed: Result<Option<ClaimedCode>, sqlx::Error> = sqlx::query_as(
        "UPDATE ocd_sso_tokens SET used_at = now()
         WHERE token_hash = $1 AND kind = 'code' AND used_at IS NULL AND expires_at > now()
         RETURNING customer_id, redirect_uri, code_challenge",
    )
    .bind(hash(code))
    .fetch_optional(&state.db)
    .await;
    let (customer_id, redirect_uri, challenge) = match claimed {
        Ok(Some(row)) => row,
        Ok(None) => return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant"),
        Err(e) => {
            tracing::error!(error = %e, "OCD SSO: token lookup failed");
            return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
        }
    };
    if form.redirect_uri.as_deref().map(str::trim) != redirect_uri.as_deref() {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
    }
    if let Some(challenge) = challenge {
        match form.code_verifier.as_deref() {
            Some(v) if pkce_matches(&challenge, v) => {}
            _ => return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant"),
        }
    }

    let access = new_token();
    let stored = sqlx::query(
        "INSERT INTO ocd_sso_tokens (token_hash, kind, customer_id, expires_at)
         VALUES ($1, 'access', $2, now() + make_interval(secs => $3))",
    )
    .bind(hash(&access))
    .bind(customer_id)
    .bind(ACCESS_TTL_SECONDS)
    .execute(&state.db)
    .await;
    if let Err(e) = stored {
        tracing::error!(error = %e, "OCD SSO: storing access token failed");
        return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    }
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({ "access_token": access, "token_type": "Bearer", "expires_in": ACCESS_TTL_SECONDS })),
    )
        .into_response()
}

async fn userinfo(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if state.config.ocd_sso.is_none() {
        return oauth_error(StatusCode::NOT_FOUND, "not_enabled");
    }
    let Some(tok) = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
    else {
        return oauth_error(StatusCode::UNAUTHORIZED, "invalid_token");
    };
    // Only active, non-deleted customers; a suspended account stops signing in at once.
    let row: Result<Option<(Uuid, String, String, bool)>, sqlx::Error> = sqlx::query_as(
        "SELECT c.id, c.email, c.username, c.email_verified
         FROM ocd_sso_tokens t JOIN customers c ON c.id = t.customer_id
         WHERE t.token_hash = $1 AND t.kind = 'access' AND t.expires_at > now()
           AND c.status::text = 'active' AND c.lifecycle_state = 'active'",
    )
    .bind(hash(tok))
    .fetch_optional(&state.db)
    .await;
    match row {
        Ok(Some((id, email, username, verified))) => (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({
                "sub": id.to_string(),
                "email": email,
                "email_verified": verified,
                "preferred_username": username,
                "nickname": username,
                "name": username,
            })),
        )
            .into_response(),
        Ok(None) => oauth_error(StatusCode::UNAUTHORIZED, "invalid_token"),
        Err(e) => {
            tracing::error!(error = %e, "OCD SSO: userinfo lookup failed");
            oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256_matches_rfc7636_example() {
        // RFC 7636 appendix B.
        assert!(pkce_matches(
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        ));
        assert!(!pkce_matches("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "wrong"));
    }

    #[test]
    fn base64url_matches_known_vectors() {
        assert_eq!(base64url_no_pad(b""), "");
        assert_eq!(base64url_no_pad(b"f"), "Zg");
        assert_eq!(base64url_no_pad(b"fo"), "Zm8");
        assert_eq!(base64url_no_pad(b"foo"), "Zm9v");
        assert_eq!(base64url_no_pad(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn tokens_are_random_and_hashed() {
        let a = new_token();
        assert_eq!(a.len(), 64);
        assert_ne!(a, new_token());
        assert_eq!(hash(&a).len(), 64);
        assert_ne!(hash(&a), a);
    }
}
