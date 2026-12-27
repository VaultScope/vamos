//! Where the customer is signed in. Only for the customer in person: neither API keys nor our
//! support get here.

use axum::extract::{Path, State};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::Serialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::openapi::{ErrorResponse, OkResponse};
use crate::sessions;
use crate::state::AppState;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(list, end_others)).routes(routes!(end_one))
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct SessionView {
    id: Uuid,
    /// The one that asks.
    current: bool,
    /// `password`, `passkey` or `support` (our team looks at the account). `null` for older sessions.
    method: Option<String>,
    browser: Option<String>,
    system: Option<String>,
    /// From where it was used last.
    ip: Option<String>,
    /// Two letters (ISO 3166), if known.
    country: Option<String>,
    created_at: DateTime<Utc>,
    /// Exact to five minutes. `null` if it was not used yet.
    used_at: Option<DateTime<Utc>>,
}

#[utoipa::path(
    get,
    path = "/",
    tag = "Storefront Profile",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Where the account is signed in, the last used first", body = Vec<SessionView>),
        (status = 403, description = "Not with an API key", body = ErrorResponse)
    )
)]
pub(crate) async fn list(auth: AuthCustomer, State(state): State<AppState>) -> Result<Json<Vec<SessionView>>, ApiError> {
    let all = sessions::active(&state.db, auth.0.sub).await?;
    Ok(Json(
        all.into_iter()
            .map(|s| SessionView {
                current: auth.0.jti.as_ref() == Some(&s.jti),
                id: s.id,
                method: s.method,
                browser: s.browser,
                system: s.system,
                ip: s.ip,
                country: s.country,
                created_at: s.created_at,
                used_at: s.used_at,
            })
            .collect(),
    ))
}

#[utoipa::path(
    delete,
    path = "/{id}",
    tag = "Storefront Profile",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Session ID")),
    responses(
        (status = 200, description = "Signed out there", body = OkResponse),
        (status = 404, description = "There is no such session", body = ErrorResponse)
    )
)]
pub(crate) async fn end_one(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<serde_json::Value>, ApiError> {
    if !sessions::end(&state.db, auth.0.sub, id).await? {
        return Err(ApiError::NotFound("This session has already ended.".into()));
    }
    crate::activity::by_customer(&state, &auth.0, "security", "session_ended", "Session", "Ended a session");
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[utoipa::path(
    delete,
    path = "/",
    tag = "Storefront Profile",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    responses((status = 200, description = "Signed out everywhere but here. API keys and connected apps are not affected", body = OkResponse))
)]
pub(crate) async fn end_others(auth: AuthCustomer, State(state): State<AppState>) -> Result<Json<serde_json::Value>, ApiError> {
    sessions::end_others(&state.db, &auth.0).await?;
    crate::activity::by_customer(&state, &auth.0, "security", "sessions_ended", "Sessions", "Signed out everywhere else");
    Ok(Json(serde_json::json!({ "ok": true })))
}
