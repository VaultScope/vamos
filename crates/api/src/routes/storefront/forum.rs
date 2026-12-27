//! The forum on the website. Reading is public. Writing takes a customer who signed in on the
//! website: no API key, and nobody from support in a customer's name.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use vaultscope_db::webhooks::{Severity, WebhookMessage};

use crate::auth::{is_api_key_session, is_impersonated_session, AuthCustomer};
use crate::error::ApiError;
use crate::forum::{self, ForumAuthor, ThreadRow, CATEGORIES, POSTS_PER_PAGE, TEAM};
use crate::openapi::{ErrorResponse, OkResponse};
use crate::state::AppState;

const DISCUSSIONS_PER_HOUR: i64 = 5;
const POSTS_PER_TEN_MINUTES: i64 = 10;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_overview))
        .routes(routes!(list_threads, create_thread))
        .routes(routes!(get_thread))
        .routes(routes!(create_reply))
        .routes(routes!(set_solution))
        .routes(routes!(edit_post, delete_post))
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ForumThreadSummary {
    slug: String,
    category: String,
    title: String,
    author: ForumAuthor,
    replies: i64,
    solved: bool,
    locked: bool,
    created_at: DateTime<Utc>,
    last_activity_at: DateTime<Utc>,
}

impl From<ThreadRow> for ForumThreadSummary {
    fn from(t: ThreadRow) -> Self {
        Self {
            slug: t.slug,
            category: t.category,
            title: t.title,
            author: ForumAuthor { username: t.username, team: t.team },
            replies: t.replies,
            solved: t.solution_post_id.is_some(),
            locked: t.locked,
            created_at: t.created_at,
            last_activity_at: t.last_activity_at,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ForumCategoryCount {
    category: String,
    threads: i64,
    replies: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ForumOverview {
    /// Every category, also those nobody has written in yet.
    categories: Vec<ForumCategoryCount>,
    /// The discussions with the newest posts.
    latest: Vec<ForumThreadSummary>,
}

#[utoipa::path(
    get,
    path = "/",
    tag = "Storefront Forum",
    responses((status = 200, description = "How much is written in each category, and the discussions with the newest posts", body = ForumOverview))
)]
pub(crate) async fn get_overview(State(state): State<AppState>) -> Result<Json<ForumOverview>, ApiError> {
    let counts: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT t.category, COUNT(DISTINCT t.id), COUNT(p.id)
         FROM forum_threads t
         LEFT JOIN forum_posts p ON p.thread_id = t.id AND NOT p.opening AND p.deleted_at IS NULL
         WHERE t.deleted_at IS NULL
         GROUP BY t.category",
    )
    .fetch_all(&state.db)
    .await?;
    let latest: Vec<ThreadRow> = sqlx::query_as(&format!(
        "{} WHERE t.deleted_at IS NULL ORDER BY t.last_activity_at DESC, t.id DESC LIMIT 6",
        forum::threads_sql()
    ))
    .fetch_all(&state.db)
    .await?;
    let categories = CATEGORIES
        .iter()
        .map(|c| {
            let (threads, replies) = counts.iter().find(|n| n.0 == *c).map_or((0, 0), |n| (n.1, n.2));
            ForumCategoryCount { category: c.to_string(), threads, replies }
        })
        .collect();
    Ok(Json(ForumOverview { categories, latest: latest.into_iter().map(Into::into).collect() }))
}

#[derive(Debug, Deserialize, IntoParams)]
pub(crate) struct ListThreadsParams {
    /// Only this category.
    category: Option<String>,
    /// Only discussions with this text in the title or in a post.
    q: Option<String>,
    page: Option<i64>,
    /// 25 unless asked otherwise, at most 50.
    per_page: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ForumThreadPage {
    items: Vec<ForumThreadSummary>,
    total: i64,
    page: i64,
    pages: i64,
}

#[utoipa::path(
    get,
    path = "/threads",
    tag = "Storefront Forum",
    params(ListThreadsParams),
    responses(
        (status = 200, description = "Discussions, the ones with the newest posts first", body = ForumThreadPage),
        (status = 400, description = "Unknown category", body = ErrorResponse)
    )
)]
pub(crate) async fn list_threads(
    State(state): State<AppState>,
    Query(params): Query<ListThreadsParams>,
) -> Result<Json<ForumThreadPage>, ApiError> {
    let category = params.category.as_deref().filter(|c| !c.is_empty()).map(forum::check_category).transpose()?;
    let q = forum::like(params.q.as_deref());
    let per_page = params.per_page.unwrap_or(25).clamp(1, 50);
    let wanted = format!(
        "WHERE t.deleted_at IS NULL AND ($1::text IS NULL OR t.category = $1) AND {}",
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
    Ok(Json(ForumThreadPage { items: rows.into_iter().map(Into::into).collect(), total, page, pages }))
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ForumPost {
    id: Uuid,
    author: ForumAuthor,
    body: String,
    /// The post that opened the discussion.
    opening: bool,
    solution: bool,
    /// Written by whoever asks, who may change and remove it.
    mine: bool,
    created_at: DateTime<Utc>,
    edited_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ForumThread {
    slug: String,
    category: String,
    title: String,
    author: ForumAuthor,
    locked: bool,
    /// Opened by whoever asks, who may choose the solution.
    mine: bool,
    solution_post_id: Option<Uuid>,
    replies: i64,
    /// How many different people wrote in it.
    people: i64,
    created_at: DateTime<Utc>,
    last_activity_at: DateTime<Utc>,
    /// The post that opened the discussion comes first, the others by age.
    posts: Vec<ForumPost>,
    page: i64,
    pages: i64,
}

#[derive(Debug, Deserialize, IntoParams)]
pub(crate) struct GetThreadParams {
    page: Option<i64>,
    /// The page with this post.
    post: Option<Uuid>,
}

#[derive(FromRow)]
struct PostRow {
    id: Uuid,
    customer_id: Option<Uuid>,
    username: Option<String>,
    team: bool,
    body: String,
    opening: bool,
    created_at: DateTime<Utc>,
    edited_at: Option<DateTime<Utc>>,
}

#[utoipa::path(
    get,
    path = "/threads/{slug}",
    tag = "Storefront Forum",
    params(("slug" = String, Path, description = "The last part of the discussion's address"), GetThreadParams),
    responses(
        (status = 200, description = "A discussion with 50 posts per page. `mine` is only ever true for a signed-in customer.", body = ForumThread),
        (status = 404, description = "There is no such discussion, or it was removed", body = ErrorResponse)
    )
)]
pub(crate) async fn get_thread(
    viewer: Result<AuthCustomer, ApiError>,
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(params): Query<GetThreadParams>,
) -> Result<Json<ForumThread>, ApiError> {
    let viewer = viewer.ok().map(|v| v.0.sub);
    let thread = find(&state, &slug).await?;
    let (total, people): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COUNT(DISTINCT customer_id) FROM forum_posts WHERE thread_id = $1 AND deleted_at IS NULL",
    )
    .bind(thread.id)
    .fetch_one(&state.db)
    .await?;
    let asked = match params.post {
        // Its place among the posts, counted from 1.
        Some(post) => sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM forum_posts p, forum_posts here
             WHERE here.id = $2 AND here.thread_id = $1 AND here.deleted_at IS NULL
               AND p.thread_id = $1 AND p.deleted_at IS NULL
               AND (NOT p.opening, p.created_at, p.id) <= (NOT here.opening, here.created_at, here.id)",
        )
        .bind(thread.id)
        .bind(post)
        .fetch_one(&state.db)
        .await
        .map(|place| Some((place + POSTS_PER_PAGE - 1) / POSTS_PER_PAGE))?,
        None => params.page,
    };
    let (page, pages) = forum::page_of(asked, total, POSTS_PER_PAGE);
    let posts: Vec<PostRow> = sqlx::query_as(&format!(
        "SELECT p.id, p.customer_id, NULLIF(c.username, '') AS username, COALESCE({TEAM}, false) AS team,
                p.body, p.opening, p.created_at, p.edited_at
         FROM forum_posts p LEFT JOIN customers c ON c.id = p.customer_id
         WHERE p.thread_id = $1 AND p.deleted_at IS NULL
         ORDER BY p.opening DESC, p.created_at, p.id LIMIT $2 OFFSET $3"
    ))
    .bind(thread.id)
    .bind(POSTS_PER_PAGE)
    .bind((page - 1) * POSTS_PER_PAGE)
    .fetch_all(&state.db)
    .await?;
    let solution = thread.solution_post_id;
    Ok(Json(ForumThread {
        slug: thread.slug,
        category: thread.category,
        title: thread.title,
        author: ForumAuthor { username: thread.username, team: thread.team },
        locked: thread.locked,
        mine: viewer.is_some() && viewer == thread.customer_id,
        solution_post_id: solution,
        replies: thread.replies,
        people,
        created_at: thread.created_at,
        last_activity_at: thread.last_activity_at,
        posts: posts
            .into_iter()
            .map(|p| ForumPost {
                id: p.id,
                author: ForumAuthor { username: p.username, team: p.team },
                body: p.body,
                opening: p.opening,
                solution: solution == Some(p.id),
                mine: viewer.is_some() && viewer == p.customer_id,
                created_at: p.created_at,
                edited_at: p.edited_at,
            })
            .collect(),
        page,
        pages,
    }))
}

async fn find(state: &AppState, slug: &str) -> Result<ThreadRow, ApiError> {
    sqlx::query_as(&format!("{} WHERE t.slug = $1 AND t.deleted_at IS NULL", forum::threads_sql()))
        .bind(slug)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("This discussion does not exist or was removed.".into()))
}

/// Who may write: the customer in person.
fn in_person(auth: &AuthCustomer) -> Result<Uuid, ApiError> {
    if is_api_key_session(&auth.0) || is_impersonated_session(&auth.0) {
        return Err(ApiError::ForbiddenMsg("Forum posts can only be written by a customer who signed in on the website.".into()));
    }
    Ok(auth.0.sub)
}

/// Whoever writes, by the username they are known by. Their account stays locked until the post
/// is stored, so that several at once can't get around the limits.
async fn writer(tx: &mut PgConnection, customer: Uuid) -> Result<ForumAuthor, ApiError> {
    let (username, team): (String, bool) = sqlx::query_as(&format!(
        "SELECT c.username, {TEAM} FROM customers c WHERE c.id = $1 FOR NO KEY UPDATE OF c"
    ))
    .bind(customer)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::Unauthorized)?;
    if username.trim().is_empty() {
        return Err(ApiError::BadRequest("Choose a username in your account first. Your posts show it instead of your name.".into()));
    }
    if !team && username.to_lowercase().replace([' ', '-', '_', '.'], "").contains("vaultscope") {
        return Err(ApiError::BadRequest("Only the VaultScope team can write under a username with “VaultScope” in it. Change yours in your account.".into()));
    }
    Ok(ForumAuthor { username: Some(username), team })
}

async fn check_pace(tx: &mut PgConnection, customer: Uuid, opens: bool) -> Result<(), ApiError> {
    let (posts, discussions): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*) FILTER (WHERE created_at > now() - interval '10 minutes'), COUNT(*) FILTER (WHERE opening)
         FROM forum_posts WHERE customer_id = $1 AND created_at > now() - interval '1 hour'",
    )
    .bind(customer)
    .fetch_one(tx)
    .await?;
    if posts >= POSTS_PER_TEN_MINUTES || (opens && discussions >= DISCUSSIONS_PER_HOUR) {
        return Err(ApiError::BadRequest("That was a lot of posts in a short time. Please wait a few minutes.".into()));
    }
    Ok(())
}

#[derive(Debug, Deserialize, ToSchema)]
pub(crate) struct CreateThreadPayload {
    category: String,
    /// 5 to 140 characters.
    title: String,
    /// At most 10,000 characters.
    body: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ForumThreadCreated {
    category: String,
    slug: String,
}

#[utoipa::path(
    post,
    path = "/threads",
    tag = "Storefront Forum",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = CreateThreadPayload,
    responses(
        (status = 201, description = "The discussion is public", body = ForumThreadCreated),
        (status = 400, description = "Title or text is missing or too long, no username is chosen, or too many posts", body = ErrorResponse),
        (status = 401, description = "Not signed in", body = ErrorResponse)
    )
)]
pub(crate) async fn create_thread(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Json(payload): Json<CreateThreadPayload>,
) -> Result<(StatusCode, Json<ForumThreadCreated>), ApiError> {
    let customer = in_person(&auth)?;
    let category = forum::check_category(&payload.category)?;
    let title = forum::clean_title(&payload.title)?;
    let body = forum::clean_body(&payload.body)?;

    let mut tx = state.db.begin().await?;
    let author = writer(&mut tx, customer).await?;
    check_pace(&mut tx, customer, true).await?;
    let (id, slug) = (Uuid::now_v7(), forum::slug_of(&title));
    sqlx::query("INSERT INTO forum_threads (id, slug, category, title, customer_id) VALUES ($1, $2, $3, $4, $5)")
        .bind(id)
        .bind(&slug)
        .bind(category)
        .bind(&title)
        .bind(customer)
        .execute(&mut *tx)
        .await?;
    insert_post(&mut tx, id, customer, &body, true).await?;
    tx.commit().await?;

    announce(&state, "forum.thread_created", &title, &body, category, &slug, None, author);
    Ok((StatusCode::CREATED, Json(ForumThreadCreated { category: category.to_string(), slug })))
}

async fn insert_post(tx: &mut PgConnection, thread: Uuid, customer: Uuid, body: &str, opening: bool) -> Result<ForumPostRef, ApiError> {
    Ok(sqlx::query_as(
        "INSERT INTO forum_posts (id, thread_id, customer_id, body, opening) VALUES ($1, $2, $3, $4, $5)
         RETURNING id, created_at",
    )
    .bind(Uuid::now_v7())
    .bind(thread)
    .bind(customer)
    .bind(body)
    .bind(opening)
    .fetch_one(tx)
    .await?)
}

#[derive(FromRow)]
struct ForumPostRef {
    id: Uuid,
    created_at: DateTime<Utc>,
}

/// Tells the webhooks. Whoever listens gets what the website shows, so the username and no more.
#[allow(clippy::too_many_arguments)]
fn announce(state: &AppState, event: &'static str, title: &str, text: &str, category: &str, slug: &str, post: Option<Uuid>, author: ForumAuthor) {
    let url = forum::link(state, category, slug, post);
    let username = author.username.unwrap_or_default();
    let title = match event {
        "forum.reply_created" => format!("Reply in: {title}"),
        "forum.thread_solved" => format!("Solved: {title}"),
        _ => title.to_string(),
    };
    let message = WebhookMessage::new(title, forum::excerpt(text))
        .field("Author", &username)
        .field("Category", category)
        .severity(if event == "forum.thread_solved" { Severity::Success } else { Severity::Info })
        .public_link(&url)
        .details(serde_json::json!({
            "category": category, "thread": slug, "post_id": post, "username": username, "team": author.team, "url": url,
        }));
    crate::outbound_webhooks::emit(state, event, message);
}

#[derive(Debug, Deserialize, ToSchema)]
pub(crate) struct CreateReplyPayload {
    /// At most 10,000 characters.
    body: String,
}

#[utoipa::path(
    post,
    path = "/threads/{slug}/posts",
    tag = "Storefront Forum",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("slug" = String, Path, description = "The last part of the discussion's address")),
    request_body = CreateReplyPayload,
    responses(
        (status = 201, description = "The reply is public", body = ForumPost),
        (status = 400, description = "The text is missing or too long, the discussion is closed, no username is chosen, or too many posts", body = ErrorResponse),
        (status = 401, description = "Not signed in", body = ErrorResponse),
        (status = 404, description = "There is no such discussion, or it was removed", body = ErrorResponse)
    )
)]
pub(crate) async fn create_reply(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Json(payload): Json<CreateReplyPayload>,
) -> Result<(StatusCode, Json<ForumPost>), ApiError> {
    let customer = in_person(&auth)?;
    let body = forum::clean_body(&payload.body)?;

    let mut tx = state.db.begin().await?;
    let author = writer(&mut tx, customer).await?;
    let (thread, category, title) = open_thread(&mut tx, &slug).await?;
    check_pace(&mut tx, customer, false).await?;
    let post = insert_post(&mut tx, thread, customer, &body, false).await?;
    forum::settle(&mut tx, thread).await?;
    tx.commit().await?;

    announce(&state, "forum.reply_created", &title, &body, &category, &slug, Some(post.id), author.clone());
    Ok((
        StatusCode::CREATED,
        Json(ForumPost { id: post.id, author, body, opening: false, solution: false, mine: true, created_at: post.created_at, edited_at: None }),
    ))
}

/// `(id, category, title)` of a discussion people may still write in.
async fn open_thread(tx: &mut PgConnection, slug: &str) -> Result<(Uuid, String, String), ApiError> {
    let row: Option<(Uuid, String, String, bool)> =
        sqlx::query_as("SELECT id, category, title, locked FROM forum_threads WHERE slug = $1 AND deleted_at IS NULL FOR UPDATE")
            .bind(slug)
            .fetch_optional(tx)
            .await?;
    match row {
        None => Err(ApiError::NotFound("This discussion does not exist or was removed.".into())),
        Some((.., true)) => Err(closed()),
        Some((id, category, title, false)) => Ok((id, category, title)),
    }
}

fn closed() -> ApiError {
    ApiError::BadRequest("This discussion is closed.".into())
}

#[derive(Debug, Deserialize, ToSchema)]
pub(crate) struct SetSolutionPayload {
    /// The reply that solved it, or `null` to take the choice back.
    post_id: Option<Uuid>,
}

#[utoipa::path(
    put,
    path = "/threads/{slug}/solution",
    tag = "Storefront Forum",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("slug" = String, Path, description = "The last part of the discussion's address")),
    request_body = SetSolutionPayload,
    responses(
        (status = 200, description = "The solution is chosen or taken back", body = OkResponse),
        (status = 403, description = "Only whoever opened the discussion can choose its solution", body = ErrorResponse),
        (status = 404, description = "There is no such discussion or reply", body = ErrorResponse)
    )
)]
pub(crate) async fn set_solution(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Json(payload): Json<SetSolutionPayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let customer = in_person(&auth)?;
    let mut tx = state.db.begin().await?;
    let (thread, category, title) = open_thread(&mut tx, &slug).await?;
    let (owner, before): (Option<Uuid>, Option<Uuid>) =
        sqlx::query_as("SELECT customer_id, solution_post_id FROM forum_threads WHERE id = $1")
            .bind(thread)
            .fetch_one(&mut *tx)
            .await?;
    if owner != Some(customer) {
        return Err(ApiError::ForbiddenMsg("Only whoever opened a discussion can choose its solution.".into()));
    }
    let reply: Option<(String, Option<String>, bool)> = match payload.post_id {
        None => None,
        Some(post) => Some(
            sqlx::query_as(&format!(
                "SELECT p.body, NULLIF(c.username, ''), COALESCE({TEAM}, false)
                 FROM forum_posts p LEFT JOIN customers c ON c.id = p.customer_id
                 WHERE p.id = $1 AND p.thread_id = $2 AND NOT p.opening AND p.deleted_at IS NULL"
            ))
            .bind(post)
            .bind(thread)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| ApiError::NotFound("This reply does not exist or was removed.".into()))?,
        ),
    };
    sqlx::query("UPDATE forum_threads SET solution_post_id = $2 WHERE id = $1")
        .bind(thread)
        .bind(payload.post_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    if let (Some((body, username, team)), true) = (reply, before != payload.post_id) {
        announce(&state, "forum.thread_solved", &title, &body, &category, &slug, payload.post_id, ForumAuthor { username, team });
    }
    Ok(Json(serde_json::json!({ "ok": true })))
}

/// A post of the customer in a discussion people may still write in: `(thread, opening)`.
async fn own_post(tx: &mut PgConnection, customer: Uuid, id: Uuid) -> Result<(Uuid, bool), ApiError> {
    let row: Option<(Uuid, bool, Option<Uuid>, bool)> = sqlx::query_as(
        "SELECT p.thread_id, p.opening, p.customer_id, t.locked
         FROM forum_posts p JOIN forum_threads t ON t.id = p.thread_id
         WHERE p.id = $1 AND p.deleted_at IS NULL AND t.deleted_at IS NULL
         FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(tx)
    .await?;
    match row {
        None => Err(ApiError::NotFound("This post does not exist or was removed.".into())),
        Some((_, _, owner, _)) if owner != Some(customer) => Err(ApiError::ForbiddenMsg("This post was written by someone else.".into())),
        Some((_, _, _, true)) => Err(closed()),
        Some((thread, opening, _, false)) => Ok((thread, opening)),
    }
}

#[derive(Debug, Deserialize, ToSchema)]
pub(crate) struct EditPostPayload {
    body: String,
    /// A new title; only together with the post that opened the discussion.
    title: Option<String>,
}

#[utoipa::path(
    patch,
    path = "/posts/{id}",
    tag = "Storefront Forum",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Post ID")),
    request_body = EditPostPayload,
    responses(
        (status = 200, description = "The post is changed and marked as edited", body = OkResponse),
        (status = 400, description = "The text is missing or too long, or the discussion is closed", body = ErrorResponse),
        (status = 403, description = "Written by someone else", body = ErrorResponse),
        (status = 404, description = "There is no such post, or it was removed", body = ErrorResponse)
    )
)]
pub(crate) async fn edit_post(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<EditPostPayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let customer = in_person(&auth)?;
    let body = forum::clean_body(&payload.body)?;
    let title = payload.title.as_deref().map(forum::clean_title).transpose()?;

    let mut tx = state.db.begin().await?;
    let (thread, opening) = own_post(&mut tx, customer, id).await?;
    // The address keeps its old words, so that links stay good.
    let renamed = match title {
        Some(title) if opening => {
            sqlx::query("UPDATE forum_threads SET title = $2 WHERE id = $1 AND title <> $2")
                .bind(thread)
                .bind(title)
                .execute(&mut *tx)
                .await?
                .rows_affected()
                > 0
        }
        _ => false,
    };
    sqlx::query("UPDATE forum_posts SET body = $2, edited_at = now() WHERE id = $1 AND (body <> $2 OR $3)")
        .bind(id)
        .bind(body)
        .bind(renamed)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ForumPostRemoved {
    /// The post had opened the discussion, which is gone with it.
    thread_removed: bool,
}

#[utoipa::path(
    delete,
    path = "/posts/{id}",
    tag = "Storefront Forum",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Post ID")),
    responses(
        (status = 200, description = "The post is no longer shown. Removing the one that opened the discussion removes the discussion.", body = ForumPostRemoved),
        (status = 400, description = "Others have replied to the discussion this post opened, or it is closed", body = ErrorResponse),
        (status = 403, description = "Written by someone else", body = ErrorResponse),
        (status = 404, description = "There is no such post, or it was removed", body = ErrorResponse)
    )
)]
pub(crate) async fn delete_post(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<ForumPostRemoved>, ApiError> {
    let customer = in_person(&auth)?;
    let mut tx = state.db.begin().await?;
    let (thread, opening) = own_post(&mut tx, customer, id).await?;
    if opening {
        let others: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM forum_posts
             WHERE thread_id = $1 AND deleted_at IS NULL AND customer_id IS DISTINCT FROM $2)",
        )
        .bind(thread)
        .bind(customer)
        .fetch_one(&mut *tx)
        .await?;
        if others {
            return Err(ApiError::BadRequest(
                "Others have replied, so the discussion stays. You can change your post, or ask support to remove it.".into(),
            ));
        }
        sqlx::query("UPDATE forum_threads SET deleted_at = now() WHERE id = $1").bind(thread).execute(&mut *tx).await?;
    } else {
        sqlx::query("UPDATE forum_posts SET deleted_at = now() WHERE id = $1").bind(id).execute(&mut *tx).await?;
        forum::settle(&mut tx, thread).await?;
    }
    tx.commit().await?;
    Ok(Json(ForumPostRemoved { thread_removed: opening }))
}
