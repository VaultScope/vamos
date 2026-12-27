//! Looking after the forum in CAMOS. Everything here takes the permission `forum.moderate`.
//!
//! What staff removes is gone from the website at once. Staff still sees it for 90 days and can
//! bring it back; whoever wrote it is told why by e-mail.

use axum::extract::{Path, Query, State};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use vaultscope_db::models::ActorType;
use vaultscope_db::webhooks::{Severity, WebhookMessage};

use crate::auth::AuthAdmin;
use crate::error::ApiError;
use crate::forum::{self, ThreadRow, CATEGORIES, TEAM};
use crate::openapi::{ErrorResponse, OkResponse};
use crate::state::AppState;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_threads))
        .routes(routes!(get_thread, update_thread))
        .routes(routes!(remove_thread))
        .routes(routes!(restore_thread))
        .routes(routes!(remove_post))
        .routes(routes!(restore_post))
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ModeratedThread {
    id: Uuid,
    slug: String,
    category: String,
    title: String,
    /// Where it stands on the website.
    url: String,
    /// `null` once the account is closed.
    customer_id: Option<Uuid>,
    username: Option<String>,
    team: bool,
    replies: i64,
    solved: bool,
    locked: bool,
    created_at: DateTime<Utc>,
    last_activity_at: DateTime<Utc>,
    removed_at: Option<DateTime<Utc>>,
}

fn moderated(state: &AppState, t: ThreadRow) -> ModeratedThread {
    ModeratedThread {
        url: forum::link(state, &t.category, &t.slug, None),
        id: t.id,
        slug: t.slug,
        category: t.category,
        title: t.title,
        customer_id: t.customer_id,
        username: t.username,
        team: t.team,
        replies: t.replies,
        solved: t.solution_post_id.is_some(),
        locked: t.locked,
        created_at: t.created_at,
        last_activity_at: t.last_activity_at,
        removed_at: t.deleted_at,
    }
}

#[derive(Debug, Deserialize, IntoParams)]
pub(crate) struct ListParams {
    category: Option<String>,
    /// Text in the title or in a post, or the username of whoever opened the discussion.
    q: Option<String>,
    /// `open`, `solved`, `closed` or `removed` (also discussions with a removed post). Everything
    /// that is on the website if left out.
    state: Option<String>,
    page: Option<i64>,
    /// 25 unless asked otherwise, at most 100.
    per_page: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ModeratedThreadPage {
    items: Vec<ModeratedThread>,
    total: i64,
    page: i64,
    pages: i64,
    categories: Vec<String>,
}

#[utoipa::path(
    get,
    path = "/threads",
    tag = "Admin Forum",
    security(("bearer_auth" = [])),
    params(ListParams),
    responses(
        (status = 200, description = "Discussions, the ones with the newest posts first", body = ModeratedThreadPage),
        (status = 403, description = "Forbidden", body = ErrorResponse)
    )
)]
pub(crate) async fn list_threads(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Query(params): Query<ListParams>,
) -> Result<Json<ModeratedThreadPage>, ApiError> {
    crate::require_permission!(auth, state, "forum.moderate");
    let category = params.category.as_deref().filter(|c| !c.is_empty()).map(forum::check_category).transpose()?;
    let q = forum::like(params.q.as_deref());
    let per_page = params.per_page.unwrap_or(25).clamp(1, 100);
    let kind = match params.state.as_deref().unwrap_or("") {
        "" | "all" => "t.deleted_at IS NULL",
        "open" => "t.deleted_at IS NULL AND NOT t.locked AND t.solution_post_id IS NULL",
        "solved" => "t.deleted_at IS NULL AND t.solution_post_id IS NOT NULL",
        "closed" => "t.deleted_at IS NULL AND t.locked",
        "removed" => "(t.deleted_at IS NOT NULL OR EXISTS
            (SELECT 1 FROM forum_posts r WHERE r.thread_id = t.id AND r.deleted_at IS NOT NULL))",
        _ => return Err(ApiError::BadRequest("Unknown state".into())),
    };
    let wanted = format!(
        "WHERE {kind} AND ($1::text IS NULL OR t.category = $1) AND ({} OR EXISTS
            (SELECT 1 FROM customers w WHERE w.id = t.customer_id AND w.username ILIKE $2))",
        forum::matches_sql(2)
    );
    let total: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM forum_threads t {wanted}"))
        .bind(category)
        .bind(&q)
        .fetch_one(&state.db)
        .await?;
    let (page, pages) = forum::page_of(params.page, total, per_page);
    let rows: Vec<ThreadRow> = sqlx::query_as(&format!(
        "{} {wanted} ORDER BY t.last_activity_at DESC, t.id DESC LIMIT $3 OFFSET $4",
        forum::threads_sql()
    ))
    .bind(category)
    .bind(&q)
    .bind(per_page)
    .bind((page - 1) * per_page)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(ModeratedThreadPage {
        items: rows.into_iter().map(|t| moderated(&state, t)).collect(),
        total,
        page,
        pages,
        categories: CATEGORIES.iter().map(|c| c.to_string()).collect(),
    }))
}

#[derive(Debug, Serialize, FromRow, ToSchema)]
pub(crate) struct ModeratedPost {
    id: Uuid,
    customer_id: Option<Uuid>,
    username: Option<String>,
    team: bool,
    body: String,
    /// The post that opened the discussion. Removing it removes the discussion.
    opening: bool,
    created_at: DateTime<Utc>,
    edited_at: Option<DateTime<Utc>>,
    removed_at: Option<DateTime<Utc>>,
    /// Username of the staff member; `null` if whoever wrote it removed it.
    removed_by: Option<String>,
    removed_reason: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ModeratedThreadDetail {
    #[serde(flatten)]
    thread: ModeratedThread,
    solution_post_id: Option<Uuid>,
    removed_by: Option<String>,
    removed_reason: Option<String>,
    /// All of them, also the removed ones.
    posts: Vec<ModeratedPost>,
}

#[utoipa::path(
    get,
    path = "/threads/{id}",
    tag = "Admin Forum",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Discussion ID")),
    responses(
        (status = 200, description = "A discussion with all of its posts, also the removed ones", body = ModeratedThreadDetail),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "There is no such discussion", body = ErrorResponse)
    )
)]
pub(crate) async fn get_thread(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<ModeratedThreadDetail>, ApiError> {
    crate::require_permission!(auth, state, "forum.moderate");
    let thread: ThreadRow = sqlx::query_as(&format!("{} WHERE t.id = $1", forum::threads_sql()))
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(gone)?;
    let (removed_by, removed_reason): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT s.username, t.deleted_reason FROM forum_threads t LEFT JOIN staff s ON s.id = t.deleted_by WHERE t.id = $1",
    )
    .bind(id)
    .fetch_one(&state.db)
    .await?;
    let posts: Vec<ModeratedPost> = sqlx::query_as(&format!(
        "SELECT p.id, p.customer_id, NULLIF(c.username, '') AS username, COALESCE({TEAM}, false) AS team,
                p.body, p.opening, p.created_at, p.edited_at,
                p.deleted_at AS removed_at, s.username AS removed_by, p.deleted_reason AS removed_reason
         FROM forum_posts p
         LEFT JOIN customers c ON c.id = p.customer_id
         LEFT JOIN staff s ON s.id = p.deleted_by
         WHERE p.thread_id = $1
         ORDER BY p.opening DESC, p.created_at, p.id"
    ))
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    let solution_post_id = thread.solution_post_id;
    Ok(Json(ModeratedThreadDetail { thread: moderated(&state, thread), solution_post_id, removed_by, removed_reason, posts }))
}

fn gone() -> ApiError {
    ApiError::NotFound("This discussion does not exist, or was removed more than 90 days ago.".into())
}

#[derive(Debug, Deserialize, ToSchema)]
pub(crate) struct UpdateThreadPayload {
    /// Nobody can write in a locked discussion any more; it stays readable.
    locked: Option<bool>,
    /// Moves it. Links to its old address lead to the new one.
    category: Option<String>,
}

#[utoipa::path(
    patch,
    path = "/threads/{id}",
    tag = "Admin Forum",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Discussion ID")),
    request_body = UpdateThreadPayload,
    responses(
        (status = 200, description = "Locked, opened again or moved", body = OkResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "There is no such discussion", body = ErrorResponse)
    )
)]
pub(crate) async fn update_thread(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<UpdateThreadPayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    crate::require_permission!(auth, state, "forum.moderate");
    let category = payload.category.as_deref().map(forum::check_category).transpose()?;
    let title: String = sqlx::query_scalar(
        "UPDATE forum_threads SET locked = COALESCE($2, locked), category = COALESCE($3, category) WHERE id = $1 RETURNING title",
    )
    .bind(id)
    .bind(payload.locked)
    .bind(category)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(gone)?;
    if let Some(locked) = payload.locked {
        note(&state, &auth, if locked { "thread_locked" } else { "thread_unlocked" }, None, &title);
    }
    if let Some(category) = category {
        note(&state, &auth, "thread_moved", None, &format!("{title} to {category}"));
    }
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[derive(Debug, Deserialize, ToSchema)]
pub(crate) struct RemovePayload {
    /// Why. Whoever wrote it reads this in an e-mail, so write it for them. 3 to 500 characters.
    reason: String,
}

fn reason(raw: &str) -> Result<String, ApiError> {
    let reason = raw.trim();
    if !(3..=500).contains(&reason.chars().count()) {
        return Err(ApiError::BadRequest("Give a reason of 3 to 500 characters. Whoever wrote the post is told.".into()));
    }
    Ok(reason.to_string())
}

/// Something that was removed, and who has to know.
#[derive(FromRow)]
struct Removed {
    thread_id: Uuid,
    title: String,
    opening: bool,
    body: String,
    customer_id: Option<Uuid>,
    username: Option<String>,
    email: Option<String>,
}

#[utoipa::path(
    post,
    path = "/posts/{id}/remove",
    tag = "Admin Forum",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Post ID")),
    request_body = RemovePayload,
    responses(
        (status = 200, description = "The post is no longer on the website, and whoever wrote it is told why. Removing the one that opened the discussion removes the discussion.", body = OkResponse),
        (status = 400, description = "No reason was given", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "There is no such post, or it is already removed", body = ErrorResponse)
    )
)]
pub(crate) async fn remove_post(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<RemovePayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    crate::require_permission!(auth, state, "forum.moderate");
    let reason = reason(&payload.reason)?;
    remove(&state, &auth, "p.id = $1", id, &reason).await
}

#[utoipa::path(
    post,
    path = "/threads/{id}/remove",
    tag = "Admin Forum",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Discussion ID")),
    request_body = RemovePayload,
    responses(
        (status = 200, description = "The discussion is no longer on the website, and whoever opened it is told why", body = OkResponse),
        (status = 400, description = "No reason was given", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "There is no such discussion, or it is already removed", body = ErrorResponse)
    )
)]
pub(crate) async fn remove_thread(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<RemovePayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    crate::require_permission!(auth, state, "forum.moderate");
    let reason = reason(&payload.reason)?;
    remove(&state, &auth, "p.thread_id = $1 AND p.opening", id, &reason).await
}

/// Removes the post that `which` finds, or the whole discussion if that post opened it.
async fn remove(state: &AppState, auth: &AuthAdmin, which: &str, id: Uuid, reason: &str) -> Result<Json<serde_json::Value>, ApiError> {
    let mut tx = state.db.begin().await?;
    let post: Removed = sqlx::query_as(&format!(
        "SELECT p.thread_id, t.title, p.opening, p.body, p.customer_id, NULLIF(c.username, '') AS username, c.email
         FROM forum_posts p
         JOIN forum_threads t ON t.id = p.thread_id
         LEFT JOIN customers c ON c.id = p.customer_id
         WHERE {which} AND p.deleted_at IS NULL AND t.deleted_at IS NULL
         FOR UPDATE OF p, t"
    ))
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::NotFound("This post does not exist or is already removed.".into()))?;
    let (table, target) = if post.opening { ("forum_threads", post.thread_id) } else { ("forum_posts", id) };
    sqlx::query(&format!("UPDATE {table} SET deleted_at = now(), deleted_by = $2, deleted_reason = $3 WHERE id = $1"))
        .bind(target)
        .bind(auth.0.sub)
        .bind(reason)
        .execute(&mut *tx)
        .await?;
    if !post.opening {
        forum::settle(&mut tx, post.thread_id).await?;
    }
    tx.commit().await?;

    let what = if post.opening { "discussion" } else { "post" };
    note(
        state,
        auth,
        if post.opening { "thread_removed" } else { "post_removed" },
        post.customer_id,
        &format!("Removed a {what} in the forum: {} ({reason})", post.title),
    );
    crate::outbound_webhooks::emit(
        state,
        "forum.post_removed",
        WebhookMessage::new(format!("Forum {what} removed: {}", post.title), forum::excerpt(&post.body))
            .field("Author", post.username.clone().unwrap_or_default())
            .field("Reason", reason)
            .link(format!("/forum/{}", post.thread_id))
            .severity(Severity::Warning),
    );
    if let Some(email) = post.email {
        let (state, reason) = (state.clone(), reason.to_string());
        let greeting = post.username.map(|u| format!("Hello {u},")).unwrap_or_else(|| "Hello,".into());
        tokio::spawn(async move {
            let subject = format!("Your forum {what} was removed");
            let body = format!(
                "{greeting}\n\nWe removed your {what} from the VaultScope forum.\n\nDiscussion: {}\nReason: {reason}\n\nYour text:\n{}\n\nA member of our team made this decision. If you think it is wrong, reply to this e-mail or open a support ticket and we will look at it again.\n\nVaultScope",
                post.title,
                post.body.chars().take(2000).collect::<String>(),
            );
            crate::mailer::send_email(&state, &email, &subject, &body, None).await;
        });
    }
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[utoipa::path(
    post,
    path = "/posts/{id}/restore",
    tag = "Admin Forum",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Post ID")),
    responses(
        (status = 200, description = "The post is on the website again", body = OkResponse),
        (status = 403, description = "Forbidden, or whoever wrote the post removed it", body = ErrorResponse),
        (status = 404, description = "There is no such removed post", body = ErrorResponse)
    )
)]
pub(crate) async fn restore_post(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    crate::require_permission!(auth, state, "forum.moderate");
    restore(&state, &auth, "forum_posts", id).await
}

#[utoipa::path(
    post,
    path = "/threads/{id}/restore",
    tag = "Admin Forum",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Discussion ID")),
    responses(
        (status = 200, description = "The discussion is on the website again", body = OkResponse),
        (status = 403, description = "Forbidden, or whoever opened the discussion removed it", body = ErrorResponse),
        (status = 404, description = "There is no such removed discussion", body = ErrorResponse)
    )
)]
pub(crate) async fn restore_thread(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    crate::require_permission!(auth, state, "forum.moderate");
    restore(&state, &auth, "forum_threads", id).await
}

/// Only what staff removed comes back. What people took down themselves stays down.
async fn restore(state: &AppState, auth: &AuthAdmin, table: &'static str, id: Uuid) -> Result<Json<serde_json::Value>, ApiError> {
    let mut tx = state.db.begin().await?;
    let reason: Option<Option<String>> =
        sqlx::query_scalar(&format!("SELECT deleted_reason FROM {table} WHERE id = $1 AND deleted_at IS NOT NULL FOR UPDATE"))
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    match reason {
        None => return Err(ApiError::NotFound("There is nothing removed with this id.".into())),
        Some(None) => return Err(ApiError::ForbiddenMsg("Whoever wrote this removed it, so it can't be restored.".into())),
        Some(Some(_)) => {}
    }
    sqlx::query(&format!("UPDATE {table} SET deleted_at = NULL, deleted_by = NULL, deleted_reason = NULL WHERE id = $1"))
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let (thread, title): (Uuid, String) = if table == "forum_posts" {
        sqlx::query_as("SELECT t.id, t.title FROM forum_threads t JOIN forum_posts p ON p.thread_id = t.id WHERE p.id = $1")
    } else {
        sqlx::query_as("SELECT id, title FROM forum_threads WHERE id = $1")
    }
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    forum::settle(&mut tx, thread).await?;
    tx.commit().await?;
    note(state, auth, if table == "forum_posts" { "post_restored" } else { "thread_restored" }, None, &title);
    Ok(Json(serde_json::json!({ "ok": true })))
}

/// `customer` sees the entry in their own activity as well, which is why it never names staff.
fn note(state: &AppState, auth: &AuthAdmin, action: &str, customer: Option<Uuid>, detail: &str) {
    crate::activity::spawn_record(
        state.db.clone(),
        Some(auth.0.sub),
        ActorType::Staff,
        auth.0.email.clone(),
        "forum".to_string(),
        action.to_string(),
        customer.map(|c| c.to_string()).unwrap_or_else(|| "forum".to_string()),
        detail.to_string(),
    );
}
