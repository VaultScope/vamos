//! Changing the account's own email address.
//!
//! * `POST /storefront/profile/email` asks for the password and sends a link to the new address.
//! * Opening it (`POST /api/auth/verify-email`) changes the address and signs out every device.
//!
//! The link is a signed note of who, from where and to where, valid for an hour. It names the
//! `auth_version` it was made for, and using it raises that, so it works once, and a changed
//! password or a sign-out everywhere ends it too.

use axum::extract::State;
use axum::Json;
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::openapi::{ErrorResponse, OkMessageResponse};
use crate::state::AppState;

/// Links per account and hour, so that nobody can be flooded with them.
const MOST_PER_HOUR: i64 = 5;

#[derive(Serialize, Deserialize)]
struct Change {
    customer: Uuid,
    to: String,
    auth_version: i64,
    exp: i64,
}

/// Not the key of the sign-in tokens, so neither can pass for the other.
fn key(state: &AppState) -> Vec<u8> {
    format!("email-change:{}", state.config.jwt_secret).into_bytes()
}

/// What stands in the link.
pub fn link_token(state: &AppState, customer: Uuid, to: &str, auth_version: i64) -> Result<String, ApiError> {
    let change = Change { customer, to: to.into(), auth_version, exp: chrono::Utc::now().timestamp() + 3600 };
    encode(&Header::default(), &change, &EncodingKey::from_secret(&key(state)))
        .map_err(|e| ApiError::Internal(format!("email change token: {e}")))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct ChangeEmailPayload {
    email: String,
    current_password: String,
}

const STAFF: &str = "This account belongs to a staff member. Its email address is changed in CAMOS.";
const TAKEN: &str = "This email address already belongs to an account.";

async fn is_staff(state: &AppState, customer: Uuid) -> Result<bool, ApiError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM staff s JOIN customers c ON c.id = $1
                        WHERE s.external_id = 'customer_' || c.id::text OR LOWER(s.email) = LOWER(c.email))",
    )
    .bind(customer)
    .fetch_one(&state.db)
    .await?)
}

async fn is_taken(state: &AppState, email: &str) -> Result<bool, ApiError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM customers WHERE LOWER(email) = $1) OR EXISTS (SELECT 1 FROM staff WHERE LOWER(email) = $1)",
    )
    .bind(email)
    .fetch_one(&state.db)
    .await?)
}

#[utoipa::path(
    post,
    path = "/email",
    tag = "Storefront Profile",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = ChangeEmailPayload,
    responses(
        (status = 200, description = "A link was sent to the new address. The old one stays until it is opened.", body = OkMessageResponse),
        (status = 400, description = "Wrong password, an address that can't be used, or too many links in the last hour", body = ErrorResponse)
    )
)]
pub(crate) async fn change_email(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Json(payload): Json<ChangeEmailPayload>,
) -> Result<Json<Value>, ApiError> {
    let to = payload.email.trim().to_lowercase();
    crate::validation::validate_email(&to)?;
    if crate::validation::is_disposable_email(&to) {
        return Err(ApiError::BadRequest("Temporary or disposable email domains are not allowed".into()));
    }

    let (email, name, hash, auth_version): (String, String, Option<String>, i64) =
        sqlx::query_as("SELECT email, name, password_hash, auth_version FROM customers WHERE id = $1")
            .bind(auth.0.sub)
            .fetch_optional(&state.db)
            .await?
            .ok_or_else(|| ApiError::NotFound("Customer not found".into()))?;
    if !crate::routes::auth::is_their_password(auth.0.sub, &payload.current_password, hash.as_deref()).await? {
        return Err(ApiError::BadRequest("Current password is incorrect".into()));
    }
    if to == email.to_lowercase() {
        return Err(ApiError::BadRequest("This is already your email address.".into()));
    }
    if is_staff(&state, auth.0.sub).await? {
        return Err(ApiError::BadRequest(STAFF.into()));
    }
    if is_taken(&state, &to).await? {
        return Err(ApiError::BadRequest(TAKEN.into()));
    }
    let sent: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM activity_log WHERE actor_id = $1 AND action = 'email_change_requested' AND created_at > now() - interval '1 hour'",
    )
    .bind(auth.0.sub)
    .fetch_one(&state.db)
    .await?;
    if sent >= MOST_PER_HOUR {
        return Err(ApiError::BadRequest("You have asked for several links already. Try again in an hour.".into()));
    }

    let token = link_token(&state, auth.0.sub, &to, auth_version)?;
    let link = format!("{}/verify-email?token={token}&type=change", state.config.storefront_url.trim_end_matches('/'));
    crate::activity::by_customer(&state, &auth.0, "security", "email_change_requested", &to, format!("Asked to change the email address to {to}"));
    crate::routes::auth::dispatch_plain_email(
        &state.config,
        Some(state.db.clone()),
        to,
        "Confirm your new email address".into(),
        format!(
            "Hello {},\n\nopen this link to use this address for your VaultScope account from now on. It is valid for 1 hour:\n{link}\n\nYou will be signed out everywhere and sign in with the new address afterwards.\n\nIf you did not ask for this, ignore this email. Nothing changes then.\n\nBest regards,\nThe VaultScope Team",
            greeting(&name)
        ),
    );
    Ok(Json(json!({ "ok": true, "message": "We sent a link to the new address. Open it to finish the change." })))
}

fn greeting(name: &str) -> &str {
    if name.trim().is_empty() { "there" } else { name.trim() }
}

/// Changes the address if `token` is such a link. `None` means it is something else, or no longer valid.
pub(crate) async fn confirm(state: &AppState, token: &str) -> Result<Option<String>, ApiError> {
    let Ok(change) = decode::<Change>(token, &DecodingKey::from_secret(&key(state)), &Validation::default()) else {
        return Ok(None);
    };
    let Change { customer, to, auth_version, .. } = change.claims;
    // Both may have changed since the link was sent.
    if is_staff(state, customer).await? {
        return Err(ApiError::BadRequest(STAFF.into()));
    }
    if is_taken(state, &to).await? {
        return Err(ApiError::BadRequest(TAKEN.into()));
    }
    let changed: Option<(String, String)> = sqlx::query_as(
        "UPDATE customers c
         SET email = $2, email_verified = true, auth_version = c.auth_version + 1, updated_at = now(),
             verification_token = NULL, verification_token_expires_at = NULL,
             password_reset_token_hash = NULL, password_reset_expires_at = NULL
         FROM (SELECT id, email FROM customers WHERE id = $1 FOR UPDATE) before
         WHERE c.id = before.id AND c.auth_version = $3 AND c.status = 'active'::customer_status AND c.lifecycle_state = 'active'
         RETURNING before.email, c.name",
    )
    .bind(customer)
    .bind(&to)
    .bind(auth_version)
    .fetch_optional(&state.db)
    .await?;
    let Some((before, name)) = changed else { return Ok(None) };

    // An address that gets invoice copies doesn't need them twice.
    sqlx::query("DELETE FROM customer_billing_emails WHERE customer_id = $1 AND LOWER(email) = $2")
        .bind(customer)
        .bind(&to)
        .execute(&state.db)
        .await?;
    crate::activity::spawn_record(
        state.db.clone(),
        Some(customer),
        vaultscope_db::models::ActorType::Customer,
        name.clone(),
        "security".into(),
        "email_changed".into(),
        to.clone(),
        format!("Changed the email address from {before} to {to}"),
    );
    crate::routes::auth::dispatch_plain_email(
        &state.config,
        Some(state.db.clone()),
        before,
        "Your VaultScope email address was changed".into(),
        format!(
            "Hello {},\n\nyour VaultScope account now uses the address {to}. All devices were signed out.\n\nIf this was not you, contact support immediately at support@vaultscope.de.\n\nBest regards,\nThe VaultScope Team",
            greeting(&name)
        ),
    );
    Ok(Some(to))
}
