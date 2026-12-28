//! Asks whether it is really the customer who is sitting there, before something with consequences.
//! Being signed in isn't enough for that: a session can be left open, or stolen.

use serde::Deserialize;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::ApiError;
use crate::routes::auth::{check_and_mark_totp_used, decrypt_totp_secret, is_their_password, one_more_code, that_code_was_right, verify_totp_code};
use crate::state::AppState;

/// What proves it: a code while two-factor sign-in is on, otherwise the password.
#[derive(Deserialize, Default, ToSchema)]
pub struct Proof {
    #[serde(default)]
    password: Option<String>,
    /// From the authenticator app, or an unused recovery code.
    #[serde(default)]
    code: Option<String>,
}

/// Permissions that can delete something, or cost money.
pub const RISKY: [&str; 3] = ["services:manage", "orders:create", "billing:pay"];

pub fn is_risky(scopes: &[String]) -> bool {
    let all = super::permissions::expand_grants(scopes);
    RISKY.iter().any(|risky| all.iter().any(|one| one == risky))
}

pub async fn customer_is_there(state: &AppState, customer: Uuid, proof: &Proof) -> Result<(), ApiError> {
    let given = |value: &Option<String>| value.as_deref().map(str::trim).filter(|v| !v.is_empty()).map(str::to_string);
    let (email, hash, second, secret): (String, Option<String>, bool, Option<String>) =
        sqlx::query_as("SELECT email, password_hash, two_factor_enabled, totp_secret FROM customers WHERE id = $1")
            .bind(customer)
            .fetch_one(&state.db)
            .await?;

    if !second {
        let password = given(&proof.password).ok_or_else(|| ApiError::BadRequest("Confirm this with your password.".into()))?;
        return match is_their_password(customer, &password, hash.as_deref()).await? {
            true => Ok(()),
            false => Err(ApiError::BadRequest("Current password is incorrect".into())),
        };
    }

    let code = given(&proof.code).ok_or_else(|| ApiError::BadRequest("Confirm this with a code from your authenticator app.".into()))?;
    one_more_code(customer)?;
    if let Some(secret) = secret.and_then(|s| decrypt_totp_secret(&state.config.encryption_key_bytes(), &s).ok()) {
        if let Ok(Some(clean)) = verify_totp_code(&secret, &email, &code) {
            if check_and_mark_totp_used(state, customer, &clean).await {
                that_code_was_right(customer);
                return Ok(());
            }
        }
    }
    let used = sqlx::query("UPDATE customer_mfa_recovery_codes SET used_at = now() WHERE customer_id = $1 AND code_hash = $2 AND used_at IS NULL")
        .bind(customer)
        .bind(crate::routes::storefront::profile::recovery_code_hash(&code))
        .execute(&state.db)
        .await?;
    if used.rows_affected() == 0 {
        return Err(ApiError::BadRequest("That code is wrong or was already used.".into()));
    }
    that_code_was_right(customer);
    Ok(())
}
