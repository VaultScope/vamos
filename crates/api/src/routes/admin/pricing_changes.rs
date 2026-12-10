//! Recent price changes for the CAMOS dashboard ("Pricing updates").

use axum::extract::{Query, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::auth::AuthAdmin;
use crate::error::ApiError;
use crate::openapi::ErrorResponse;
use crate::state::AppState;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(list))
}

#[derive(Deserialize, IntoParams)]
pub(crate) struct ListParams {
    /// Only events from the last N days (default 30, at most 365).
    days: Option<i64>,
    /// At most this many events (default 10, at most 100).
    limit: Option<i64>,
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct PriceChangeEvent {
    pub id: Uuid,
    pub source: String,
    pub title: String,
    pub actor_email: Option<String>,
    /// `[{ kind, id, name, field, old, new }]`
    pub changes: serde_json::Value,
    /// `[{ id, name, price, cost, provider_cost, margin, at_or_below_cost }]`
    pub affected_products: serde_json::Value,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[utoipa::path(
    get,
    path = "/",
    tag = "Admin Pricing",
    security(("bearer_auth" = [])),
    params(ListParams),
    responses(
        (status = 200, description = "Recent price changes, newest first, with old/new values and affected products", body = Vec<PriceChangeEvent>),
        (status = 403, description = "Forbidden", body = ErrorResponse)
    )
)]
pub(crate) async fn list(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Query(params): Query<ListParams>,
) -> Result<Json<Vec<PriceChangeEvent>>, ApiError> {
    crate::require_permission!(auth, state, "products.view");
    let days = params.days.unwrap_or(30).clamp(1, 365);
    let limit = params.limit.unwrap_or(10).clamp(1, 100);
    let rows = sqlx::query_as(
        "SELECT id, source, title, actor_email, changes, affected_products, created_at
         FROM price_change_events
         WHERE created_at > now() - make_interval(days => $1::int)
         ORDER BY created_at DESC LIMIT $2",
    )
    .bind(days as i32)
    .bind(limit)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows))
}
