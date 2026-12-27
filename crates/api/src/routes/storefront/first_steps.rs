//! What someone new does first: with the account, and with the first service of each kind.

use axum::extract::{Path, State};
use axum::Json;
use serde::Serialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::auth::AuthCustomer;
use crate::discord_roles::DiscordConfig;
use crate::error::ApiError;
use crate::openapi::{ErrorResponse, OkResponse};
use crate::state::AppState;

/// For so many days after signing up, and after ordering a service.
const DAYS: i32 = 30;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(show)).routes(routes!(hide)).routes(routes!(hide_service))
}

/// Which steps are done.
#[derive(Debug, Serialize, sqlx::FromRow, ToSchema)]
pub(crate) struct AccountSteps {
    /// Has ordered something.
    service: bool,
    /// Has a passkey or two-factor authentication.
    secured: bool,
    /// Has let an app into the account, such as Vi or Claude Code.
    app: bool,
    /// Has linked Discord. Missing if that can't be done right now.
    #[serde(skip_serializing_if = "Option::is_none")]
    discord: Option<bool>,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct FirstSteps {
    /// Missing if they are hidden, or the account is no longer new.
    #[serde(skip_serializing_if = "Option::is_none")]
    account: Option<AccountSteps>,
    /// Running services that the customer may need a hand with: new, and the first of their kind.
    services: Vec<Uuid>,
}

#[utoipa::path(
    get,
    path = "/",
    tag = "First steps",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "What to show someone who is new", body = FirstSteps),
        (status = 401, description = "Unauthorized", body = ErrorResponse)
    )
)]
pub(crate) async fn show(auth: AuthCustomer, State(state): State<AppState>) -> Result<Json<FirstSteps>, ApiError> {
    let mut account: Option<AccountSteps> = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM services s WHERE s.customer_id = c.id) AS service,
                c.two_factor_enabled OR EXISTS (SELECT 1 FROM customer_passkeys p WHERE p.customer_id = c.id) AS secured,
                EXISTS (SELECT 1 FROM customer_api_keys k WHERE k.customer_id = c.id AND k.app IS NOT NULL AND k.revoked_at IS NULL) AS app,
                EXISTS (SELECT 1 FROM discord_links d WHERE d.customer_id = c.id) AS discord
         FROM customers c
         WHERE c.id = $1 AND c.first_steps_hidden_at IS NULL AND c.created_at > now() - make_interval(days => $2)",
    )
    .bind(auth.0.sub)
    .bind(DAYS)
    .fetch_optional(&state.db)
    .await?;
    if let Some(steps) = account.as_mut().filter(|steps| steps.discord == Some(false)) {
        if !DiscordConfig::load(&state).await.oauth_ready() {
            steps.discord = None;
        }
    }
    let services = sqlx::query_scalar(
        "WITH mine AS (
             SELECT s.id, s.status, s.created_at, s.first_steps_hidden_at,
                    row_number() OVER (PARTITION BY COALESCE(t.kind, p.category) ORDER BY s.created_at, s.id) AS nth
             FROM services s
             JOIN products p ON p.id = s.product_id
             LEFT JOIN ocd_app_templates t ON t.slug = s.ocd_template_slug
             WHERE s.customer_id = $1
         )
         SELECT id FROM mine
         WHERE nth = 1 AND status = 'running' AND first_steps_hidden_at IS NULL AND created_at > now() - make_interval(days => $2)",
    )
    .bind(auth.0.sub)
    .bind(DAYS)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(FirstSteps { account, services }))
}

#[utoipa::path(
    put,
    path = "/hidden",
    tag = "First steps",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    responses((status = 200, description = "The steps of the account are not shown any more", body = OkResponse))
)]
pub(crate) async fn hide(auth: AuthCustomer, State(state): State<AppState>) -> Result<Json<serde_json::Value>, ApiError> {
    sqlx::query("UPDATE customers SET first_steps_hidden_at = COALESCE(first_steps_hidden_at, now()) WHERE id = $1")
        .bind(auth.0.sub)
        .execute(&state.db)
        .await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[utoipa::path(
    put,
    path = "/services/{id}/hidden",
    tag = "First steps",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "The steps of this service are not shown any more", body = OkResponse),
        (status = 404, description = "There is no such service in this account", body = ErrorResponse)
    )
)]
pub(crate) async fn hide_service(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<serde_json::Value>, ApiError> {
    let done = sqlx::query("UPDATE services SET first_steps_hidden_at = COALESCE(first_steps_hidden_at, now()) WHERE id = $1 AND customer_id = $2")
        .bind(id)
        .bind(auth.0.sub)
        .execute(&state.db)
        .await?;
    if done.rows_affected() == 0 {
        return Err(ApiError::NotFound("service not found".into()));
    }
    Ok(Json(serde_json::json!({ "ok": true })))
}
