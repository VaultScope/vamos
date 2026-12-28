//! Writing notices for the customers' dashboard. Everything here takes `notices.manage`.

use std::collections::{BTreeMap, BTreeSet};

use axum::extract::{Path, State};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use vaultscope_db::models::ActorType;

use crate::auth::AuthAdmin;
use crate::coupons::CATEGORIES;
use crate::error::ApiError;
use crate::notices::{fits, place, targets, Notice, COLORS, ICONS};
use crate::openapi::{ErrorResponse, OkResponse};
use crate::state::AppState;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list, create))
        .routes(routes!(audience))
        .routes(routes!(reach))
        .routes(routes!(update, delete))
        .routes(routes!(end))
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct NoticeEntry {
    id: Uuid,
    title_en: String,
    title_de: String,
    text_en: String,
    text_de: String,
    link: Option<String>,
    link_en: Option<String>,
    link_de: Option<String>,
    icon: String,
    color: String,
    categories: Vec<String>,
    places: Vec<String>,
    nodes: Vec<i64>,
    starts_at: DateTime<Utc>,
    ends_at: Option<DateTime<Utc>>,
    /// `planned`, `on` or `over`.
    state: String,
    /// Customers who chose never to see it again.
    hidden_by: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl NoticeEntry {
    fn new(n: Notice, hidden_by: i64) -> Self {
        let now = Utc::now();
        let state = if n.is_on(now) { "on" } else if n.starts_at > now { "planned" } else { "over" };
        Self {
            state: state.into(),
            hidden_by,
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
            categories: n.categories,
            places: n.places,
            nodes: n.nodes,
            starts_at: n.starts_at,
            ends_at: n.ends_at,
            created_at: n.created_at,
            updated_at: n.updated_at,
        }
    }
}

#[utoipa::path(
    get,
    path = "/",
    tag = "Admin Notices",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "All notices, the latest start first", body = Vec<NoticeEntry>),
        (status = 403, description = "Forbidden", body = ErrorResponse)
    )
)]
pub(crate) async fn list(auth: AuthAdmin, State(state): State<AppState>) -> Result<Json<Vec<NoticeEntry>>, ApiError> {
    crate::require_permission!(auth, state, "notices.manage");
    let notices: Vec<Notice> = sqlx::query_as("SELECT * FROM notices ORDER BY starts_at DESC, id DESC LIMIT 500").fetch_all(&state.db).await?;
    let hidden: BTreeMap<Uuid, i64> = sqlx::query_as("SELECT notice_id, COUNT(*) FROM notice_dismissals GROUP BY notice_id")
        .fetch_all(&state.db)
        .await?
        .into_iter()
        .collect();
    Ok(Json(
        notices
            .into_iter()
            .map(|n| {
                let by = hidden.get(&n.id).copied().unwrap_or(0);
                NoticeEntry::new(n, by)
            })
            .collect(),
    ))
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct NodeOption {
    id: i64,
    name: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct AudienceOptions {
    categories: Vec<String>,
    places: Vec<String>,
    nodes: Vec<NodeOption>,
    icons: Vec<String>,
    colors: Vec<String>,
}

#[utoipa::path(
    get,
    path = "/audience",
    tag = "Admin Notices",
    security(("bearer_auth" = [])),
    responses((status = 200, description = "What a notice can be aimed at, and how it can look", body = AudienceOptions))
)]
pub(crate) async fn audience(auth: AuthAdmin, State(state): State<AppState>) -> Result<Json<AudienceOptions>, ApiError> {
    crate::require_permission!(auth, state, "notices.manage");
    let on_sale: Vec<Option<String>> =
        sqlx::query_scalar("SELECT DISTINCT COALESCE(NULLIF(specs->>'location', ''), specs->>'datacenter') FROM products WHERE NOT hidden")
            .fetch_all(&state.db)
            .await?;
    let in_use = targets(&state.db, None).await?.into_iter().map(|t| t.location);
    let places: BTreeSet<String> = on_sale.into_iter().chain(in_use).flatten().map(|l| place(&l)).filter(|p| !p.is_empty()).collect();

    let known: Vec<i64> = sqlx::query_scalar("SELECT node_id::bigint FROM service_ports UNION SELECT node_id::bigint FROM ocd_port_pools")
        .fetch_all(&state.db)
        .await?;
    let mut nodes: BTreeMap<i64, String> = known.into_iter().map(|id| (id, format!("Node {id}"))).collect();
    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    if engine.is_live_pelican() {
        // Without an answer from the panel the numbers have to do.
        for node in engine.list_nodes().await.unwrap_or_default() {
            let node = node.get("attributes").unwrap_or(&node);
            if let (Some(id), Some(name)) = (node["id"].as_i64(), node["name"].as_str()) {
                nodes.insert(id, name.to_string());
            }
        }
    }
    let owned = |list: &[&str]| list.iter().map(|s| s.to_string()).collect();
    Ok(Json(AudienceOptions {
        categories: owned(CATEGORIES),
        places: places.into_iter().collect(),
        nodes: nodes.into_iter().map(|(id, name)| NodeOption { id, name }).collect(),
        icons: owned(ICONS),
        colors: owned(COLORS),
    }))
}

#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(default)]
#[schema(as = NoticeAudience)]
pub(crate) struct Audience {
    /// Kinds of service. Empty: all.
    categories: Vec<String>,
    places: Vec<String>,
    nodes: Vec<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
#[schema(as = NoticeReach)]
pub(crate) struct Reach {
    customers: i64,
}

#[utoipa::path(
    post,
    path = "/reach",
    tag = "Admin Notices",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = Audience,
    responses((status = 200, description = "How many customers would see such a notice right now", body = Reach))
)]
pub(crate) async fn reach(auth: AuthAdmin, State(state): State<AppState>, Json(a): Json<Audience>) -> Result<Json<Reach>, ApiError> {
    crate::require_permission!(auth, state, "notices.manage");
    let customers = if a.categories.is_empty() && a.places.is_empty() && a.nodes.is_empty() {
        sqlx::query_scalar("SELECT COUNT(*) FROM customers WHERE status::text = 'active' AND lifecycle_state = 'active'")
            .fetch_one(&state.db)
            .await?
    } else {
        let who: BTreeSet<Uuid> = targets(&state.db, None)
            .await?
            .into_iter()
            .filter(|t| fits(&a.categories, &a.places, &a.nodes, t))
            .map(|t| t.customer_id)
            .collect();
        who.len() as i64
    };
    Ok(Json(Reach { customers }))
}

/// All of a notice, as CAMOS sends it on create and on update.
#[derive(Debug, Deserialize, ToSchema)]
pub(crate) struct NoticeInput {
    title_en: String,
    title_de: String,
    #[serde(default)]
    text_en: String,
    #[serde(default)]
    text_de: String,
    /// A path of the website (`/dashboard/billing`) or an https address.
    #[serde(default)]
    link: Option<String>,
    #[serde(default)]
    link_en: Option<String>,
    #[serde(default)]
    link_de: Option<String>,
    icon: String,
    color: String,
    #[serde(default)]
    categories: Vec<String>,
    #[serde(default)]
    places: Vec<String>,
    #[serde(default)]
    nodes: Vec<i64>,
    /// Now, if left out.
    #[serde(default)]
    starts_at: Option<DateTime<Utc>>,
    #[serde(default)]
    ends_at: Option<DateTime<Utc>>,
}

fn bad(text: &str) -> ApiError {
    ApiError::BadRequest(text.into())
}

fn is_link(link: &str) -> bool {
    if link.chars().any(|c| c.is_control() || c.is_whitespace() || c == '\\') {
        return false;
    }
    (link.starts_with('/') && !link.starts_with("//")) || reqwest::Url::parse(link).is_ok_and(|u| u.scheme() == "https" && u.host_str().is_some())
}

fn checked(mut n: NoticeInput) -> Result<NoticeInput, ApiError> {
    for text in [&mut n.title_en, &mut n.title_de, &mut n.text_en, &mut n.text_de] {
        *text = text.trim().to_string();
    }
    for text in [&mut n.link, &mut n.link_en, &mut n.link_de] {
        *text = text.take().map(|t| t.trim().to_string()).filter(|t| !t.is_empty());
    }
    let longer = |text: &str, than: usize| text.chars().count() > than;
    if n.title_en.is_empty() || n.title_de.is_empty() {
        return Err(bad("A notification needs a title in English and in German"));
    }
    if longer(&n.title_en, 120) || longer(&n.title_de, 120) {
        return Err(bad("A title can have up to 120 characters"));
    }
    if n.text_en.is_empty() != n.text_de.is_empty() {
        return Err(bad("The text is missing in one of the two languages"));
    }
    if longer(&n.text_en, 1000) || longer(&n.text_de, 1000) {
        return Err(bad("A text can have up to 1000 characters"));
    }
    match &n.link {
        None => (n.link_en, n.link_de) = (None, None),
        Some(link) => {
            if longer(link, 500) || !is_link(link) {
                return Err(bad("The link must be an https address, or a path such as /dashboard/billing"));
            }
            let (Some(en), Some(de)) = (&n.link_en, &n.link_de) else {
                return Err(bad("The link needs a label in English and in German"));
            };
            if longer(en, 40) || longer(de, 40) {
                return Err(bad("The label of a link can have up to 40 characters"));
            }
        }
    }
    if !ICONS.contains(&n.icon.as_str()) {
        return Err(bad("Unknown icon"));
    }
    if !COLORS.contains(&n.color.as_str()) {
        return Err(bad("Unknown color"));
    }
    if n.categories.iter().any(|c| !CATEGORIES.contains(&c.as_str())) {
        return Err(bad("Unknown product type"));
    }
    if n.places.len() > 50 || n.nodes.len() > 200 || n.places.iter().any(|p| p.is_empty() || longer(p, 80)) {
        return Err(bad("Too many places or nodes"));
    }
    if let (Some(start), Some(end)) = (n.starts_at, n.ends_at) {
        if end <= start {
            return Err(bad("The end must be after the start"));
        }
    }
    Ok(n)
}

fn note(state: &AppState, auth: &AuthAdmin, action: &str, id: Uuid, text: String) {
    crate::activity::spawn_record(
        state.db.clone(),
        Some(auth.0.sub),
        ActorType::Staff,
        auth.0.email.clone(),
        "notices".to_string(),
        action.to_string(),
        id.to_string(),
        text,
    );
}

/// Writes the notice; `id` is new or that of the one to change.
async fn store(state: &AppState, auth: &AuthAdmin, id: Uuid, n: NoticeInput) -> Result<NoticeEntry, ApiError> {
    let row: Notice = sqlx::query_as(
        "INSERT INTO notices (id, title_en, title_de, text_en, text_de, link, link_en, link_de, icon, color,
                              categories, places, nodes, starts_at, ends_at, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
         ON CONFLICT (id) DO UPDATE SET
             title_en = $2, title_de = $3, text_en = $4, text_de = $5, link = $6, link_en = $7, link_de = $8,
             icon = $9, color = $10, categories = $11, places = $12, nodes = $13, starts_at = $14, ends_at = $15,
             updated_at = now()
         RETURNING *",
    )
    .bind(id)
    .bind(n.title_en)
    .bind(n.title_de)
    .bind(n.text_en)
    .bind(n.text_de)
    .bind(n.link)
    .bind(n.link_en)
    .bind(n.link_de)
    .bind(n.icon)
    .bind(n.color)
    .bind(n.categories)
    .bind(n.places)
    .bind(n.nodes)
    .bind(n.starts_at)
    .bind(n.ends_at)
    .bind(auth.0.sub)
    .fetch_one(&state.db)
    .await?;
    let hidden_by = sqlx::query_scalar("SELECT COUNT(*) FROM notice_dismissals WHERE notice_id = $1").bind(id).fetch_one(&state.db).await?;
    Ok(NoticeEntry::new(row, hidden_by))
}

#[utoipa::path(
    post,
    path = "/",
    tag = "Admin Notices",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = NoticeInput,
    responses(
        (status = 200, description = "The new notice", body = NoticeEntry),
        (status = 400, description = "Something is missing or not possible", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse)
    )
)]
pub(crate) async fn create(auth: AuthAdmin, State(state): State<AppState>, Json(n): Json<NoticeInput>) -> Result<Json<NoticeEntry>, ApiError> {
    crate::require_permission!(auth, state, "notices.manage");
    let mut n = checked(n)?;
    let start = *n.starts_at.get_or_insert_with(Utc::now);
    if n.ends_at.is_some_and(|end| end <= start) {
        return Err(bad("The end must be after the start"));
    }
    let entry = store(&state, &auth, Uuid::now_v7(), n).await?;
    note(&state, &auth, "created", entry.id, format!("Wrote the notification “{}”", entry.title_en));
    Ok(Json(entry))
}

#[utoipa::path(
    put,
    path = "/{id}",
    tag = "Admin Notices",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Notice ID")),
    request_body = NoticeInput,
    responses(
        (status = 200, description = "The changed notice. Whoever hid it still doesn't see it", body = NoticeEntry),
        (status = 400, description = "Something is missing or not possible", body = ErrorResponse),
        (status = 404, description = "There is no such notice", body = ErrorResponse)
    )
)]
pub(crate) async fn update(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(n): Json<NoticeInput>,
) -> Result<Json<NoticeEntry>, ApiError> {
    crate::require_permission!(auth, state, "notices.manage");
    let mut n = checked(n)?;
    let started: DateTime<Utc> =
        sqlx::query_scalar("SELECT starts_at FROM notices WHERE id = $1").bind(id).fetch_optional(&state.db).await?.ok_or_else(gone)?;
    let start = *n.starts_at.get_or_insert(started);
    if n.ends_at.is_some_and(|end| end <= start) {
        return Err(bad("The end must be after the start"));
    }
    let entry = store(&state, &auth, id, n).await?;
    note(&state, &auth, "updated", id, format!("Changed the notification “{}”", entry.title_en));
    Ok(Json(entry))
}

#[utoipa::path(
    post,
    path = "/{id}/end",
    tag = "Admin Notices",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Notice ID")),
    responses(
        (status = 200, description = "It no longer stands above the pages, and stays in the list for 90 days", body = OkResponse),
        (status = 404, description = "There is no such notice, or it isn't on", body = ErrorResponse)
    )
)]
pub(crate) async fn end(auth: AuthAdmin, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<serde_json::Value>, ApiError> {
    crate::require_permission!(auth, state, "notices.manage");
    let title: String = sqlx::query_scalar(
        "UPDATE notices SET ends_at = now(), updated_at = now()
         WHERE id = $1 AND starts_at <= now() AND (ends_at IS NULL OR ends_at > now()) RETURNING title_en",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(gone)?;
    note(&state, &auth, "ended", id, format!("Ended the notification “{title}”"));
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[utoipa::path(
    delete,
    path = "/{id}",
    tag = "Admin Notices",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Notice ID")),
    responses(
        (status = 200, description = "The notice is gone, also from the customers' list", body = OkResponse),
        (status = 404, description = "There is no such notice", body = ErrorResponse)
    )
)]
pub(crate) async fn delete(auth: AuthAdmin, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<serde_json::Value>, ApiError> {
    crate::require_permission!(auth, state, "notices.manage");
    let title: String =
        sqlx::query_scalar("DELETE FROM notices WHERE id = $1 RETURNING title_en").bind(id).fetch_optional(&state.db).await?.ok_or_else(gone)?;
    note(&state, &auth, "deleted", id, format!("Deleted the notification “{title}”"));
    Ok(Json(serde_json::json!({ "ok": true })))
}

fn gone() -> ApiError {
    ApiError::NotFound("This notification does not exist.".into())
}

#[cfg(test)]
mod tests {
    use super::is_link;

    #[test]
    fn links_lead_to_the_website_or_to_https() {
        for good in ["/dashboard/billing", "/de/resources/blog", "https://status.vaultscope.de/status/vs"] {
            assert!(is_link(good), "{good}");
        }
        for bad in ["//evil.example", "/\\evil.example", "http://vaultscope.de", "javascript:alert(1)", "dashboard", "https://", "/a b"] {
            assert!(!is_link(bad), "{bad}");
        }
    }
}
