//! Self-service password reset for customers.
//!
//! * `POST /api/auth/forgot-password` emails a one-time link (valid 1 hour). The answer is the
//!   same whether or not the address exists, so it cannot be used to discover accounts.
//! * `POST /api/auth/reset-password` sets the new password. The token works once; only its
//!   SHA-256 hash is stored. All existing sessions are signed out (auth_version bump).
//!
//! Customer accounts linked to a CAMOS staff account are excluded (same neutral answer, no
//! email): CAMOS accepts the linked customer password, so inbox access alone must never be
//! enough to reach staff tools. Staff passwords are reset by an administrator. Two-factor
//! authentication still applies at the next login.

use axum::extract::State;
use axum::Json;
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::ApiError;
use crate::openapi::{ErrorResponse, OkMessageResponse};
use crate::state::AppState;
use crate::validation::{validate_email, validate_required_string};

/// Minutes between two reset emails for the same account.
const RESEND_COOLDOWN_MINUTES: i32 = 2;

pub fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.trim().as_bytes()))
}

pub fn validate_new_password(password: &str) -> Result<(), ApiError> {
    if password.len() < 8 {
        return Err(ApiError::BadRequest("Password must be at least 8 characters".into()));
    }
    if password.len() > 72 {
        return Err(ApiError::BadRequest("Password must be at most 72 bytes".into()));
    }
    Ok(())
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct ForgotPasswordPayload {
    email: String,
}

const FORGOT_MESSAGE: &str =
    "If an account exists for this email address, we have sent a link to reset the password. It is valid for 1 hour. Please also check your spam folder.";

#[utoipa::path(
    post,
    path = "/forgot-password",
    tag = "Auth",
    request_body = ForgotPasswordPayload,
    responses(
        (status = 200, description = "Reset link sent if the account exists (same answer either way)", body = OkMessageResponse),
        (status = 400, description = "Invalid email format", body = ErrorResponse)
    )
)]
pub(crate) async fn forgot_password(
    State(state): State<AppState>,
    Json(payload): Json<ForgotPasswordPayload>,
) -> Result<Json<Value>, ApiError> {
    validate_required_string(&payload.email, "Email")?;
    validate_email(&payload.email)?;

    let mut token_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut token_bytes);
    let token = hex::encode(token_bytes);

    // One statement: picks an active account outside the cooldown and stores the new token,
    // replacing any earlier one. Nothing is returned for unknown or blocked accounts.
    let target: Option<(Uuid, String, String)> = sqlx::query_as(
        "UPDATE customers
         SET password_reset_token_hash = $2,
             password_reset_expires_at = now() + interval '1 hour',
             password_reset_sent_at = now()
         WHERE id = (
             SELECT id FROM customers
             WHERE LOWER(email) = LOWER($1) AND status = 'active'::customer_status
               AND NOT EXISTS (
                   SELECT 1 FROM staff s
                   WHERE s.external_id = 'customer_' || customers.id::text
                      OR LOWER(s.email) = LOWER(customers.email)
               )
             LIMIT 1)
           AND (password_reset_sent_at IS NULL OR password_reset_sent_at < now() - make_interval(mins => $3))
         RETURNING id, name, email",
    )
    .bind(payload.email.trim())
    .bind(hash_token(&token))
    .bind(RESEND_COOLDOWN_MINUTES)
    .fetch_optional(&state.db)
    .await?;

    if let Some((customer_id, name, email)) = target {
        let link = format!("{}/reset-password?token={}", state.config.storefront_url.trim_end_matches('/'), token);
        let body = format!(
            "Hello {},\n\nSomeone asked to reset the password of your VaultScope account. To choose a new password, open this link within 1 hour:\n{}\n\nIf you did not ask for this, you can ignore this email: your password stays the same.\n\nBest regards,\nThe VaultScope Team",
            if name.trim().is_empty() { "there" } else { name.trim() },
            link
        );
        crate::routes::auth::dispatch_plain_email(
            &state.config,
            Some(state.db.clone()),
            email,
            "Reset your VaultScope password".to_string(),
            body,
        );
        tracing::info!(%customer_id, "password reset link sent");
    }

    Ok(Json(json!({ "ok": true, "message": FORGOT_MESSAGE })))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct ResetPasswordPayload {
    token: String,
    new_password: String,
}

#[utoipa::path(
    post,
    path = "/reset-password",
    tag = "Auth",
    request_body = ResetPasswordPayload,
    responses(
        (status = 200, description = "Password changed; all sessions signed out", body = OkMessageResponse),
        (status = 400, description = "Invalid or expired link, or password rejected", body = ErrorResponse)
    )
)]
pub(crate) async fn reset_password(
    State(state): State<AppState>,
    Json(payload): Json<ResetPasswordPayload>,
) -> Result<Json<Value>, ApiError> {
    let token = payload.token.trim();
    let invalid = || ApiError::BadRequest("This reset link is invalid or has expired. Please request a new one.".into());
    if token.len() != 64 || !token.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    validate_new_password(&payload.new_password)?;

    let pw = payload.new_password.clone();
    let new_hash = tokio::task::spawn_blocking(move || bcrypt::hash(&pw, bcrypt::DEFAULT_COST))
        .await
        .map_err(|e| ApiError::Internal(format!("Password hashing task failed: {e}")))?
        .map_err(|_| ApiError::Internal("Failed to hash password".into()))?;

    // Single use: the token is cleared in the same statement that changes the password.
    // Opening the link proves control of the inbox, so the address counts as verified.
    let updated: Option<(Uuid, String, String, String)> = sqlx::query_as(
        "UPDATE customers
         SET password_hash = $2,
             auth_version = auth_version + 1,
             email_verified = true,
             password_reset_token_hash = NULL,
             password_reset_expires_at = NULL,
             updated_at = now()
         WHERE password_reset_token_hash = $1
           AND password_reset_expires_at > now()
           AND status = 'active'::customer_status
           AND NOT EXISTS (
               SELECT 1 FROM staff s
               WHERE s.external_id = 'customer_' || customers.id::text
                  OR LOWER(s.email) = LOWER(customers.email)
           )
         RETURNING id, name, email, COALESCE(username, '')",
    )
    .bind(hash_token(token))
    .bind(&new_hash)
    .fetch_optional(&state.db)
    .await?;
    let Some((customer_id, name, email, _username)) = updated else {
        return Err(invalid());
    };

    crate::activity::spawn_record(
        state.db.clone(),
        Some(customer_id),
        vaultscope_db::models::ActorType::Customer,
        name.clone(),
        "security".to_string(),
        "password_reset".to_string(),
        "Password reset".to_string(),
        format!("Password reset via emailed link for {email}"),
    );
    crate::routes::auth::dispatch_plain_email(
        &state.config,
        Some(state.db.clone()),
        email,
        "Your VaultScope password was changed".to_string(),
        format!(
            "Hello {},\n\nThe password of your VaultScope account was just changed using a reset link, and all devices were signed out.\n\nIf this was not you, contact support immediately at support@vaultscope.de.\n\nBest regards,\nThe VaultScope Team",
            if name.trim().is_empty() { "there" } else { name.trim() }
        ),
    );

    Ok(Json(json!({ "ok": true, "message": "Your password has been changed. You can now sign in." })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_hash_is_stable_hex_sha256() {
        let h = hash_token("abc");
        assert_eq!(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(hash_token(" abc "), h);
    }

    #[test]
    fn password_length_rules_match_change_password() {
        assert!(validate_new_password("short").is_err());
        assert!(validate_new_password(&"x".repeat(73)).is_err());
        assert!(validate_new_password("long enough").is_ok());
    }
}
