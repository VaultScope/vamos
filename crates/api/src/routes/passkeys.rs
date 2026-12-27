//! Passkeys (WebAuthn) for customer sign-in.
//!
//! - Account → Passkeys: add one (current password required), list, rename-free remove.
//! - Sign-in: `POST /api/auth/passkey/login/start` returns a challenge for any passkey of this
//!   site; `/login/finish` checks the signature, finds the account from the passkey and issues
//!   the same session as a password sign-in. The authenticator must verify the user (PIN,
//!   fingerprint, face), so a passkey counts as two factors and no 2FA code is asked.
//! - Ceremony state lives in `webauthn_challenges`, is used once and expires after 5 minutes.
//! - CAMOS: staff sign in with the passkey of their linked VaultScope account
//!   (`/staff/login/start` and `/finish`), from CAMOS's own addresses only.
//! - Only public keys are stored. The OCD Panel signs in through VaultScope, so passkeys work there too.

use axum::extract::{Path, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use webauthn_rs::prelude::{
    CredentialID, DiscoverableAuthentication, Passkey, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Url, Webauthn, WebauthnBuilder,
};
use webauthn_rs_proto::ResidentKeyRequirement;

use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::openapi::{ErrorResponse, OkResponse};
use crate::routes::auth::LoginSuccessResponse;
use crate::state::AppState;

/// Most passkeys one account may have.
const MAX_PASSKEYS: i64 = 10;
/// Wrong current-password attempts per hour before adding a passkey is paused.
const ADD_FAILURES_PER_HOUR: i64 = 10;
const CEREMONY_MINUTES: i64 = 5;

/// Sign-in endpoints, mounted under `/api/auth/passkey` with the strict auth rate limit.
pub fn auth_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(login_start))
        .routes(routes!(login_finish))
        .routes(routes!(staff_login_start))
        .routes(routes!(staff_login_finish))
}

/// Account endpoints, mounted under `/api/storefront/profile/passkeys`.
pub fn profile_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_passkeys))
        .routes(routes!(register_start))
        .routes(routes!(register_finish))
        .routes(routes!(delete_passkey))
}

/// The relying party is the storefront: its host is the passkey's domain and its origin the
/// only page allowed to use it.
fn webauthn(state: &AppState) -> Result<Webauthn, ApiError> {
    let origin = Url::parse(state.config.storefront_url.trim_end_matches('/'))
        .map_err(|_| ApiError::Internal("Passkeys are not configured.".into()))?;
    let rp_id = origin
        .host_str()
        .ok_or_else(|| ApiError::Internal("Passkeys are not configured.".into()))?
        .to_string();
    WebauthnBuilder::new(&rp_id, &origin)
        .and_then(|b| b.rp_name("VaultScope").build())
        .map_err(|e| ApiError::Internal(format!("Passkeys are not configured: {e}")))
}

/// The same passkeys, used on CAMOS. It runs on a subdomain of the storefront, so browsers offer
/// them there too; only its own addresses are let in, and only here.
fn webauthn_for_staff(storefront_url: &str) -> Result<Webauthn, ApiError> {
    let broken = |e: String| ApiError::Internal(format!("Passkeys are not configured: {e}"));
    let site = Url::parse(storefront_url.trim_end_matches('/')).map_err(|e| broken(e.to_string()))?;
    let rp_id = site.host_str().ok_or_else(|| broken("no host".into()))?.to_string();
    if rp_id == "localhost" {
        // On a developer's computer CAMOS differs from the site by its port only.
        return WebauthnBuilder::new(&rp_id, &site).and_then(|b| b.allow_any_port(true).build()).map_err(|e| broken(e.to_string()));
    }
    let [admin, camos] = ["admin", "camos"].map(|name| Url::parse(&format!("https://{name}.{rp_id}")));
    let (admin, camos) = (admin.map_err(|e| broken(e.to_string()))?, camos.map_err(|e| broken(e.to_string()))?);
    WebauthnBuilder::new(&rp_id, &admin)
        .and_then(|b| b.rp_name("VaultScope").append_allowed_origin(&camos).build())
        .map_err(|e| broken(e.to_string()))
}

fn verify_failed() -> ApiError {
    ApiError::BadRequest("The passkey could not be verified. Please try again.".into())
}

async fn store_ceremony(
    state: &AppState,
    customer: Option<Uuid>,
    kind: &str,
    ceremony: Value,
) -> Result<Uuid, ApiError> {
    sqlx::query("DELETE FROM webauthn_challenges WHERE expires_at < now()")
        .execute(&state.db)
        .await?;
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO webauthn_challenges (id, customer_id, kind, state, expires_at)
         VALUES ($1, $2, $3, $4, now() + make_interval(mins => $5))",
    )
    .bind(id)
    .bind(customer)
    .bind(kind)
    .bind(sqlx::types::Json(ceremony))
    .bind(CEREMONY_MINUTES as i32)
    .execute(&state.db)
    .await?;
    Ok(id)
}

/// Takes the ceremony out of the store (single use); `None` when unknown, expired or not this
/// customer's.
async fn take_ceremony(
    state: &AppState,
    id: Uuid,
    customer: Option<Uuid>,
    kind: &str,
) -> Result<Option<Value>, ApiError> {
    let row: Option<(sqlx::types::Json<Value>,)> = sqlx::query_as(
        "DELETE FROM webauthn_challenges
          WHERE id = $1 AND kind = $2 AND customer_id IS NOT DISTINCT FROM $3 AND expires_at > now()
          RETURNING state",
    )
    .bind(id)
    .bind(kind)
    .bind(customer)
    .fetch_optional(&state.db)
    .await?;
    Ok(row.map(|r| r.0 .0))
}

fn own_session(auth: &AuthCustomer) -> Result<Uuid, ApiError> {
    if crate::auth::is_impersonated_session(&auth.0) || crate::auth::is_api_key_session(&auth.0) {
        return Err(ApiError::ForbiddenMsg("Manage passkeys while signed in yourself.".into()));
    }
    Ok(auth.0.sub)
}

// ---------------------------------------------------------------------------------------------
// Account: list, add, remove
// ---------------------------------------------------------------------------------------------

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct PasskeyView {
    pub id: Uuid,
    pub name: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub last_used_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[utoipa::path(
    get,
    path = "/",
    tag = "Storefront Profile",
    security(("bearer_auth" = [])),
    responses((status = 200, description = "The account's passkeys", body = [PasskeyView]))
)]
pub(crate) async fn list_passkeys(
    auth: AuthCustomer,
    State(state): State<AppState>,
) -> Result<Json<Vec<PasskeyView>>, ApiError> {
    let rows = sqlx::query_as::<_, PasskeyView>(
        "SELECT id, name, created_at, last_used_at FROM customer_passkeys WHERE customer_id = $1 ORDER BY created_at",
    )
    .bind(auth.0.sub)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows))
}

#[derive(Deserialize, ToSchema)]
pub struct RegisterStartPayload {
    pub current_password: String,
}

#[derive(Serialize, ToSchema)]
pub struct CeremonyResponse {
    pub challenge_id: Uuid,
    /// WebAuthn options for `navigator.credentials.create/get` (`publicKey` member, base64url).
    #[schema(value_type = Object)]
    pub options: Value,
}

#[utoipa::path(
    post,
    path = "/register/start",
    tag = "Storefront Profile",
    request_body = RegisterStartPayload,
    security(("bearer_auth" = []), ("csrf_token" = [])),
    responses(
        (status = 200, description = "Options for the browser's passkey dialog", body = CeremonyResponse),
        (status = 400, description = "Wrong password, too many attempts or passkeys", body = ErrorResponse),
        (status = 403, description = "Not available for API keys or staff views", body = ErrorResponse)
    )
)]
pub(crate) async fn register_start(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Json(payload): Json<RegisterStartPayload>,
) -> Result<Json<CeremonyResponse>, ApiError> {
    let customer_id = own_session(&auth)?;
    let (email, username, name, stored_hash): (String, String, String, Option<String>) = sqlx::query_as(
        "SELECT email, COALESCE(username, ''), name, password_hash FROM customers
          WHERE id = $1 AND status = 'active'::customer_status",
    )
    .bind(customer_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::Unauthorized)?;

    // Wrong-password attempts are counted before the check, so a stolen session cannot be used
    // to guess the password.
    let failures: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM activity_log WHERE actor_id = $1 AND actor_type = 'customer'::actor_type
            AND action = 'security.passkey_failed' AND created_at > now() - interval '1 hour'",
    )
    .bind(customer_id)
    .fetch_one(&state.db)
    .await?;
    if failures >= ADD_FAILURES_PER_HOUR {
        return Err(ApiError::BadRequest("Too many attempts. Please try again in an hour.".into()));
    }
    let Some(hash) = stored_hash else {
        return Err(ApiError::BadRequest("Set a VaultScope password first.".into()));
    };
    if payload.current_password.len() > 256
        || !crate::routes::auth::verify_password_constant_time(&payload.current_password, Some(hash.as_str())).await?
    {
        crate::activity::record(
            &state.db,
            Some(customer_id),
            vaultscope_db::models::ActorType::Customer,
            &email,
            "security",
            "security.passkey_failed",
            &customer_id.to_string(),
            "Add passkey: wrong account password",
        )
        .await?;
        return Err(ApiError::BadRequest("Current password is incorrect".into()));
    }

    let existing: Vec<(Vec<u8>,)> =
        sqlx::query_as("SELECT credential_id FROM customer_passkeys WHERE customer_id = $1")
            .bind(customer_id)
            .fetch_all(&state.db)
            .await?;
    if existing.len() as i64 >= MAX_PASSKEYS {
        return Err(ApiError::BadRequest(format!("You can have up to {MAX_PASSKEYS} passkeys. Remove one first.")));
    }
    let exclude: Vec<CredentialID> = existing.into_iter().map(|(c,)| CredentialID::from(c)).collect();

    let wa = webauthn(&state)?;
    let user_name = if username.trim().is_empty() { email.clone() } else { username };
    let display = if name.trim().is_empty() { user_name.clone() } else { name };
    let (mut ccr, reg): (_, PasskeyRegistration) = wa
        .start_passkey_registration(customer_id, &user_name, &display, Some(exclude))
        .map_err(|e| ApiError::Internal(format!("Passkey registration failed: {e}")))?;
    // Keep the passkey on the device so sign-in works without typing an email first.
    if let Some(sel) = ccr.public_key.authenticator_selection.as_mut() {
        sel.resident_key = Some(ResidentKeyRequirement::Required);
        sel.require_resident_key = true;
    }

    let ceremony = serde_json::to_value(&reg).map_err(|e| ApiError::Internal(e.to_string()))?;
    let challenge_id = store_ceremony(&state, Some(customer_id), "register", ceremony).await?;
    let options = serde_json::to_value(&ccr.public_key).map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(CeremonyResponse { challenge_id, options }))
}

#[derive(Deserialize, ToSchema)]
pub struct RegisterFinishPayload {
    pub challenge_id: Uuid,
    pub name: Option<String>,
    /// The browser's `RegistrationResponseJSON`.
    #[schema(value_type = Object)]
    pub credential: Value,
}

#[utoipa::path(
    post,
    path = "/register/finish",
    tag = "Storefront Profile",
    request_body = RegisterFinishPayload,
    security(("bearer_auth" = []), ("csrf_token" = [])),
    responses(
        (status = 200, description = "Passkey added", body = PasskeyView),
        (status = 400, description = "Expired, invalid or already registered", body = ErrorResponse),
        (status = 403, description = "Not available for API keys or staff views", body = ErrorResponse)
    )
)]
pub(crate) async fn register_finish(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Json(payload): Json<RegisterFinishPayload>,
) -> Result<Json<PasskeyView>, ApiError> {
    let customer_id = own_session(&auth)?;
    let ceremony = take_ceremony(&state, payload.challenge_id, Some(customer_id), "register")
        .await?
        .ok_or_else(|| ApiError::BadRequest("This request expired. Please start again.".into()))?;
    let reg: PasskeyRegistration = serde_json::from_value(ceremony).map_err(|_| verify_failed())?;
    let cred: RegisterPublicKeyCredential =
        serde_json::from_value(payload.credential).map_err(|_| verify_failed())?;
    let passkey = webauthn(&state)?
        .finish_passkey_registration(&cred, &reg)
        .map_err(|e| {
            tracing::info!(customer = %customer_id, error = %e, "passkey registration rejected");
            verify_failed()
        })?;

    let name = payload
        .name
        .as_deref()
        .map(|n| n.trim().chars().filter(|c| !c.is_control()).take(64).collect::<String>())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "Passkey".to_string());
    let email: String = sqlx::query_scalar("SELECT email FROM customers WHERE id = $1")
        .bind(customer_id)
        .fetch_one(&state.db)
        .await?;

    let mut tx = state.db.begin().await?;
    // Serialise adds per customer so the limit holds under parallel requests.
    sqlx::query("SELECT id FROM customers WHERE id = $1 FOR UPDATE")
        .bind(customer_id)
        .execute(&mut *tx)
        .await?;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM customer_passkeys WHERE customer_id = $1")
        .bind(customer_id)
        .fetch_one(&mut *tx)
        .await?;
    if count >= MAX_PASSKEYS {
        return Err(ApiError::BadRequest(format!("You can have up to {MAX_PASSKEYS} passkeys. Remove one first.")));
    }
    let id = Uuid::now_v7();
    let inserted = sqlx::query_as::<_, PasskeyView>(
        "INSERT INTO customer_passkeys (id, customer_id, credential_id, passkey, name)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (credential_id) DO NOTHING
         RETURNING id, name, created_at, last_used_at",
    )
    .bind(id)
    .bind(customer_id)
    .bind(AsRef::<[u8]>::as_ref(passkey.cred_id()).to_vec())
    .bind(sqlx::types::Json(&passkey))
    .bind(&name)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::BadRequest("This passkey is already registered.".into()))?;
    tx.commit().await?;

    crate::activity::spawn_record(
        state.db.clone(),
        Some(customer_id),
        vaultscope_db::models::ActorType::Customer,
        email,
        "security".to_string(),
        "security.passkey_added".to_string(),
        id.to_string(),
        format!("Passkey added: {name}"),
    );
    Ok(Json(inserted))
}

#[utoipa::path(
    delete,
    path = "/{id}",
    tag = "Storefront Profile",
    params(("id" = Uuid, Path, description = "Passkey id")),
    security(("bearer_auth" = []), ("csrf_token" = [])),
    responses(
        (status = 200, description = "Passkey removed", body = OkResponse),
        (status = 404, description = "Not found", body = ErrorResponse)
    )
)]
pub(crate) async fn delete_passkey(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let customer_id = own_session(&auth)?;
    let name: Option<String> =
        sqlx::query_scalar("DELETE FROM customer_passkeys WHERE id = $1 AND customer_id = $2 RETURNING name")
            .bind(id)
            .bind(customer_id)
            .fetch_optional(&state.db)
            .await?;
    let name = name.ok_or_else(|| ApiError::NotFound("Passkey not found".into()))?;
    crate::activity::spawn_record(
        state.db.clone(),
        Some(customer_id),
        vaultscope_db::models::ActorType::Customer,
        auth.0.email.clone(),
        "security".to_string(),
        "security.passkey_removed".to_string(),
        id.to_string(),
        format!("Passkey removed: {name}"),
    );
    Ok(Json(serde_json::json!({ "ok": true })))
}

// ---------------------------------------------------------------------------------------------
// Sign-in
// ---------------------------------------------------------------------------------------------

#[utoipa::path(
    post,
    path = "/login/start",
    tag = "Auth",
    responses((status = 200, description = "Options for the browser's passkey dialog", body = CeremonyResponse))
)]
pub(crate) async fn login_start(State(state): State<AppState>) -> Result<Json<CeremonyResponse>, ApiError> {
    begin_login(&state, webauthn(&state)?, "login").await
}

async fn begin_login(state: &AppState, wa: Webauthn, kind: &str) -> Result<Json<CeremonyResponse>, ApiError> {
    let (rcr, auth_state): (_, DiscoverableAuthentication) = wa
        .start_discoverable_authentication()
        .map_err(|e| ApiError::Internal(format!("Passkey sign-in failed: {e}")))?;
    let ceremony = serde_json::to_value(&auth_state).map_err(|e| ApiError::Internal(e.to_string()))?;
    let challenge_id = store_ceremony(state, None, kind, ceremony).await?;
    let options = serde_json::to_value(&rcr.public_key).map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(CeremonyResponse { challenge_id, options }))
}

#[derive(Deserialize, ToSchema)]
pub struct LoginFinishPayload {
    pub challenge_id: Uuid,
    /// The browser's `AuthenticationResponseJSON`.
    #[schema(value_type = Object)]
    pub credential: Value,
}

#[utoipa::path(
    post,
    path = "/login/finish",
    tag = "Auth",
    request_body = LoginFinishPayload,
    responses(
        (status = 200, description = "Signed in", body = LoginSuccessResponse),
        (status = 400, description = "Expired or invalid passkey response", body = ErrorResponse),
        (status = 401, description = "Unknown passkey or account not active", body = ErrorResponse)
    )
)]
pub(crate) async fn login_finish(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    crate::routes::auth::OptionalPeerIp(peer): crate::routes::auth::OptionalPeerIp,
    Json(payload): Json<LoginFinishPayload>,
) -> Result<(axum::http::HeaderMap, Json<Value>), ApiError> {
    let user_id = whose(&state, webauthn(&state)?, "login", payload).await?;

    let customer: Option<(String, String, String, bool, String, String, i64)> = sqlx::query_as(
        "SELECT COALESCE(username, ''), name, email, email_verified, status::text, lifecycle_state, auth_version
           FROM customers WHERE id = $1",
    )
    .bind(user_id)
    .fetch_optional(&state.db)
    .await?;
    let (username, name, email, email_verified, status, lifecycle_state, auth_version) =
        customer.ok_or(ApiError::Unauthorized)?;
    if status != "active" || lifecycle_state != "active" {
        return Err(ApiError::Unauthorized);
    }
    if !email_verified {
        return Err(ApiError::BadRequest("Please verify your email address before signing in.".into()));
    }
    crate::routes::auth::finish_customer_login(
        &state,
        &headers,
        peer,
        user_id,
        username,
        name,
        email,
        email_verified,
        auth_version,
        "passkey",
    )
    .await
}

/// Checks the answer of a passkey and says whose it is.
async fn whose(state: &AppState, wa: Webauthn, kind: &str, payload: LoginFinishPayload) -> Result<Uuid, ApiError> {
    let ceremony = take_ceremony(state, payload.challenge_id, None, kind)
        .await?
        .ok_or_else(|| ApiError::BadRequest("This sign-in expired. Please try again.".into()))?;
    let auth_state: DiscoverableAuthentication = serde_json::from_value(ceremony).map_err(|_| verify_failed())?;
    let cred: PublicKeyCredential = serde_json::from_value(payload.credential).map_err(|_| verify_failed())?;
    let (user_id, cred_id) = wa.identify_discoverable_authentication(&cred).map_err(|_| verify_failed())?;

    let row: Option<(Uuid, sqlx::types::Json<Passkey>)> = sqlx::query_as(
        "SELECT id, passkey FROM customer_passkeys WHERE credential_id = $1 AND customer_id = $2",
    )
    .bind(cred_id)
    .bind(user_id)
    .fetch_optional(&state.db)
    .await?;
    let Some((passkey_id, sqlx::types::Json(mut passkey))) = row else {
        return Err(ApiError::Unauthorized);
    };
    let result = wa
        .finish_discoverable_authentication_v2(&cred, auth_state, &passkey)
        .map_err(|e| {
            tracing::info!(customer = %user_id, error = %e, "passkey sign-in rejected");
            verify_failed()
        })?;
    if !result.user_verified() {
        return Err(verify_failed());
    }
    // Store the new signature counter / backup state.
    let changed = passkey.update_credential(&result).unwrap_or(false);
    sqlx::query(
        "UPDATE customer_passkeys SET last_used_at = now(), passkey = CASE WHEN $2 THEN $3 ELSE passkey END WHERE id = $1",
    )
    .bind(passkey_id)
    .bind(changed)
    .bind(sqlx::types::Json(&passkey))
    .execute(&state.db)
    .await?;
    Ok(user_id)
}

#[utoipa::path(
    post,
    path = "/staff/login/start",
    tag = "Auth",
    responses((status = 200, description = "Options for `navigator.credentials.get()` on CAMOS", body = CeremonyResponse))
)]
pub(crate) async fn staff_login_start(State(state): State<AppState>) -> Result<Json<CeremonyResponse>, ApiError> {
    begin_login(&state, webauthn_for_staff(&state.config.storefront_url)?, "staff_login").await
}

#[utoipa::path(
    post,
    path = "/staff/login/finish",
    tag = "Auth",
    request_body = LoginFinishPayload,
    responses(
        (status = 200, description = "Signed in to CAMOS", body = LoginSuccessResponse),
        (status = 400, description = "Expired or invalid passkey response", body = ErrorResponse),
        (status = 401, description = "Unknown passkey or account not active", body = ErrorResponse),
        (status = 403, description = "The account behind the passkey has no access to CAMOS, or needs two-factor authentication first", body = ErrorResponse)
    )
)]
pub(crate) async fn staff_login_finish(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    crate::routes::auth::OptionalPeerIp(peer): crate::routes::auth::OptionalPeerIp,
    Json(payload): Json<LoginFinishPayload>,
) -> Result<(axum::http::HeaderMap, Json<Value>), ApiError> {
    let customer = whose(&state, webauthn_for_staff(&state.config.storefront_url)?, "staff_login", payload).await?;
    #[derive(sqlx::FromRow)]
    struct Found {
        id: Uuid,
        email: String,
        role: String,
        permissions: Vec<String>,
        email_verified: bool,
        auth_version: i64,
        staff_mfa: bool,
        own_mfa: bool,
        active: bool,
    }
    let found: Option<Found> = sqlx::query_as(
        "SELECT s.id, s.email, r.name AS role, r.permissions, s.email_verified, s.auth_version, s.mfa_enabled AS staff_mfa,
                c.two_factor_enabled AS own_mfa, (c.status::text = 'active' AND c.lifecycle_state = 'active') AS active
           FROM staff s JOIN roles r ON r.id = s.role_id JOIN customers c ON ('customer_' || c.id::text) = s.external_id
          WHERE c.id = $1",
    )
    .bind(customer)
    .fetch_optional(&state.db)
    .await?;
    let Some(staff) = found else {
        return Err(ApiError::ForbiddenMsg("This passkey belongs to an account without access to CAMOS.".into()));
    };
    if !staff.active {
        return Err(ApiError::Unauthorized);
    }
    // Adding a passkey takes what signing in to the site takes. If that is the password alone while
    // CAMOS asks for a code, a stolen password must not become a way around the code.
    if staff.staff_mfa && !staff.own_mfa {
        return Err(ApiError::ForbiddenMsg("Sign in with your password and code. Passkeys work here once two-factor authentication is on for your VaultScope account too.".into()));
    }
    let staff = crate::routes::auth::StaffLogin {
        id: staff.id,
        email: staff.email,
        role: staff.role,
        permissions: staff.permissions,
        email_verified: staff.email_verified,
        auth_version: staff.auth_version,
    };
    crate::routes::auth::finish_staff_login(&state, &headers, peer, staff, "passkey").await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staff_passkeys_count_on_camos_only() {
        let wa = webauthn_for_staff("https://vaultscope.de/").unwrap();
        let let_in: Vec<&str> = wa.get_allowed_origins().iter().map(Url::as_str).collect();
        assert_eq!(let_in, ["https://admin.vaultscope.de/", "https://camos.vaultscope.de/"]);
        assert!(webauthn_for_staff("").is_err());
    }
}
