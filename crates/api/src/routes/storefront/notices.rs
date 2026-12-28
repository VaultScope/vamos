//! What the dashboard has to tell a customer: notices written in CAMOS.

use axum::extract::{Path, State};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::Serialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::notices::{down_since, targets, Notice, KEPT_DAYS};
use crate::openapi::{ErrorResponse, OkResponse};
use crate::state::AppState;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(list)).routes(routes!(hide, show)).routes(routes!(affected))
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct NoticeView {
    id: Uuid,
    title_en: String,
    title_de: String,
    /// May be empty.
    text_en: String,
    text_de: String,
    /// A path of the website, or an https address.
    link: Option<String>,
    link_en: Option<String>,
    link_de: Option<String>,
    icon: String,
    /// `violet`, `gray`, `green`, `amber` or `red`.
    color: String,
    starts_at: DateTime<Utc>,
    ends_at: Option<DateTime<Utc>>,
    /// Applies now. The others are over.
    current: bool,
    /// The customer doesn't want to see it above every page any more.
    hidden: bool,
}

#[utoipa::path(
    get,
    path = "/",
    tag = "Notices",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Notices for this account, the newest first: those that apply now, and those that ended in the last 90 days", body = Vec<NoticeView>),
        (status = 401, description = "Unauthorized", body = ErrorResponse)
    )
)]
pub(crate) async fn list(auth: AuthCustomer, State(state): State<AppState>) -> Result<Json<Vec<NoticeView>>, ApiError> {
    // What was over before the account existed is of no use to anybody.
    let notices: Vec<Notice> = sqlx::query_as(
        "SELECT n.* FROM notices n JOIN customers c ON c.id = $1
         WHERE n.starts_at <= now()
           AND (n.ends_at IS NULL OR n.ends_at > GREATEST(c.created_at, now() - make_interval(days => $2)))
         ORDER BY n.starts_at DESC, n.id DESC",
    )
    .bind(auth.0.sub)
    .bind(KEPT_DAYS as i32)
    .fetch_all(&state.db)
    .await?;
    if notices.is_empty() {
        return Ok(Json(vec![]));
    }
    let services = targets(&state.db, Some(auth.0.sub)).await?;
    let hidden: Vec<Uuid> = sqlx::query_scalar("SELECT notice_id FROM notice_dismissals WHERE customer_id = $1")
        .bind(auth.0.sub)
        .fetch_all(&state.db)
        .await?;
    let now = Utc::now();
    Ok(Json(
        notices
            .into_iter()
            .filter(|n| n.is_for(&services))
            .map(|n| NoticeView {
                current: n.is_on(now),
                hidden: hidden.contains(&n.id),
                id: n.id,
                title_en: n.title_en,
                title_de: n.title_de,
                text_en: n.text_en,
                text_de: n.text_de,
                link: n.link,
                link_en: n.link_en,
                link_de: n.link_de,
                icon: n.icon,
                color: n.color,
                starts_at: n.starts_at,
                ends_at: n.ends_at,
            })
            .collect(),
    ))
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct Affected {
    service_id: Uuid,
    /// The notices that apply now and are about this service. Those for everybody are left out.
    notices: Vec<Uuid>,
    /// The machine that it runs on hasn't answered since then.
    down_since: Option<DateTime<Utc>>,
}

/// Services with maintenance or an outage right now.
#[utoipa::path(
    get,
    path = "/services",
    tag = "Notices",
    security(("bearer_auth" = [])),
    responses((status = 200, description = "One entry per affected service, none if everything is fine", body = [Affected]))
)]
pub(crate) async fn affected(
    auth: AuthCustomer,
    State(state): State<AppState>,
    api_key: Option<axum::Extension<crate::auth::AuthenticatedApiKey>>,
) -> Result<Json<Vec<Affected>>, ApiError> {
    let notices: Vec<Notice> = sqlx::query_as(
        "SELECT * FROM notices WHERE starts_at <= now() AND (ends_at IS NULL OR ends_at > now()) ORDER BY starts_at DESC, id DESC",
    )
    .fetch_all(&state.db)
    .await?;
    let now = Utc::now();
    let mut list: Vec<Affected> = targets(&state.db, Some(auth.0.sub))
        .await?
        .iter()
        .map(|t| Affected {
            service_id: t.service_id,
            notices: notices.iter().filter(|n| !n.is_for_everybody() && n.is_about(t)).map(|n| n.id).collect(),
            down_since: down_since(&t.nodes, now),
        })
        .filter(|a| !a.notices.is_empty() || a.down_since.is_some())
        .collect();
    list.retain(|a| api_key.as_deref().is_none_or(|key| key.sees(a.service_id)));
    Ok(Json(list))
}

#[utoipa::path(
    put,
    path = "/{id}/hidden",
    tag = "Notices",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Notice ID")),
    responses(
        (status = 200, description = "The notice only stands on the page with all notices from now on", body = OkResponse),
        (status = 404, description = "There is no such notice", body = ErrorResponse)
    )
)]
pub(crate) async fn hide(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<serde_json::Value>, ApiError> {
    let known: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM notices WHERE id = $1 AND starts_at <= now())")
        .bind(id)
        .fetch_one(&state.db)
        .await?;
    if !known {
        return Err(ApiError::NotFound("This notification no longer exists.".into()));
    }
    sqlx::query("INSERT INTO notice_dismissals (customer_id, notice_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(auth.0.sub)
        .bind(id)
        .execute(&state.db)
        .await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[utoipa::path(
    delete,
    path = "/{id}/hidden",
    tag = "Notices",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Notice ID")),
    responses((status = 200, description = "The notice stands above every page again while it applies", body = OkResponse))
)]
pub(crate) async fn show(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<serde_json::Value>, ApiError> {
    sqlx::query("DELETE FROM notice_dismissals WHERE customer_id = $1 AND notice_id = $2")
        .bind(auth.0.sub)
        .bind(id)
        .execute(&state.db)
        .await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}
