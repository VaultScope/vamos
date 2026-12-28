//! Public links to files in an SFTP storage. The file server keeps the share, and the link goes
//! through here: under our own address, with the right type, so that a video plays wherever its link is pasted.

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use vaultscope_connectors::ConnectorError;

use super::storage::{explain, not_now, own_storage};
use crate::activity::by_customer;
use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::openapi::{ErrorResponse, OkResponse};
use crate::servers;
use crate::state::AppState;

const MOST_LINKS: i64 = 200;
const LONGEST_PATH: usize = 1024;
/// How long a link that ran out stays in the list.
const KEPT_DAYS: i32 = 30;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_storage_files))
        .routes(routes!(list_storage_links, add_storage_link))
        .routes(routes!(delete_storage_link))
}

/// `/api/s/{token}/{name}`, for everybody.
pub fn public_routes() -> Router<AppState> {
    Router::new().route("/{token}/{name}", axum::routing::get(open_storage_link))
}

/// An absolute path without `..`, as the file server writes it.
fn clean_path(path: &str) -> Result<String, ApiError> {
    let wrong = || ApiError::BadRequest("This path doesn't work. It has to start with a slash, for example /videos/clip.mp4.".into());
    if !path.starts_with('/') || path.len() > LONGEST_PATH || path.chars().any(char::is_control) {
        return Err(wrong());
    }
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
    if parts.contains(&"..") {
        return Err(wrong());
    }
    Ok(format!("/{}", parts.join("/")))
}

fn missing(e: ConnectorError) -> ApiError {
    match e {
        ConnectorError::NotFound(_) => ApiError::NotFound("There is no file or folder with this path.".into()),
        other => explain(other),
    }
}

#[derive(Debug, Deserialize, IntoParams)]
pub(crate) struct Folder {
    /// The folder to look into. The storage's top folder without it.
    path: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct StorageFile {
    name: String,
    folder: bool,
    /// In bytes. 0 for folders.
    size: i64,
    modified_at: Option<DateTime<Utc>>,
}

/// What is in one folder of a storage, folders first.
#[utoipa::path(
    get,
    path = "/{id}/storage/files",
    tag = "Storefront Storage",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID"), Folder),
    responses(
        (status = 200, description = "Files and folders", body = Vec<StorageFile>),
        (status = 400, description = "Not active, or not a path", body = ErrorResponse),
        (status = 404, description = "Service or folder not found", body = ErrorResponse)
    )
)]
pub(crate) async fn list_storage_files(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(folder): Query<Folder>,
) -> Result<Json<Vec<StorageFile>>, ApiError> {
    let path = clean_path(folder.path.as_deref().unwrap_or("/"))?;
    let (service, server) = own_storage(&state, auth.0.sub, id).await?;
    let api = server.ok_or_else(not_now)?;
    let entries = api.list(service.provider_resource_id.trim(), &path).await.map_err(missing)?;
    Ok(Json(entries.into_iter().map(|e| StorageFile { name: e.name, folder: e.folder, size: e.size, modified_at: e.modified }).collect()))
}

#[derive(Debug, FromRow)]
struct Row {
    id: Uuid,
    token: String,
    path: String,
    folder: bool,
    expires_at: Option<DateTime<Utc>>,
    opened: i32,
    last_opened_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct StorageLink {
    id: Uuid,
    /// Opens the file for everybody. Videos, music and pictures show right there and in chats.
    url: String,
    path: String,
    /// A folder is downloaded as one zip file.
    folder: bool,
    /// `null` = until it is deleted.
    expires_at: Option<DateTime<Utc>>,
    /// Can't be opened any more.
    expired: bool,
    /// How often it was opened.
    opened: i32,
    last_opened_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

fn name_of(path: &str, folder: bool) -> String {
    let name = path.rsplit('/').next().unwrap_or_default();
    if folder { format!("{name}.zip") } else { name.to_string() }
}

/// As it stands in an address or a `filename*`.
fn encoded(text: &str) -> String {
    text.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

fn link(state: &AppState, row: Row) -> StorageLink {
    let base = state.config.storefront_url.trim_end_matches('/');
    StorageLink {
        url: format!("{base}/api/s/{}/{}", row.token, encoded(&name_of(&row.path, row.folder))),
        id: row.id,
        path: row.path,
        folder: row.folder,
        expired: row.expires_at.is_some_and(|t| t <= Utc::now()),
        expires_at: row.expires_at,
        opened: row.opened,
        last_opened_at: row.last_opened_at,
        created_at: row.created_at,
    }
}

const COLUMNS: &str = "id, token, path, folder, expires_at, opened, last_opened_at, created_at";

/// The public links to files of a storage, the newest first. A link that ran out is listed for 30 more days.
#[utoipa::path(
    get,
    path = "/{id}/storage/shares",
    tag = "Storefront Storage",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "The links", body = Vec<StorageLink>),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn list_storage_links(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<StorageLink>>, ApiError> {
    own_storage(&state, auth.0.sub, id).await?;
    let rows: Vec<Row> = sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM storage_shares
         WHERE service_id = $1 AND (expires_at IS NULL OR expires_at > now() - make_interval(days => $2))
         ORDER BY created_at DESC, id DESC"
    ))
    .bind(id)
    .bind(KEPT_DAYS)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows.into_iter().map(|r| link(&state, r)).collect()))
}

#[derive(Debug, Deserialize, ToSchema)]
pub(crate) struct NewStorageLink {
    /// The file or folder, for example `/videos/clip.mp4`.
    path: String,
    /// When the link stops working. Without it, or with `null`, it works until it is deleted.
    expires_at: Option<DateTime<Utc>>,
}

/// Makes a public link to a file or folder. Everybody who has the link can open it, without an account.
#[utoipa::path(
    post,
    path = "/{id}/storage/shares",
    tag = "Storefront Storage",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = NewStorageLink,
    responses(
        (status = 200, description = "The link", body = StorageLink),
        (status = 400, description = "Not active, not a path, a time in the past, or too many links", body = ErrorResponse),
        (status = 404, description = "Service or file not found", body = ErrorResponse)
    )
)]
pub(crate) async fn add_storage_link(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<NewStorageLink>,
) -> Result<Json<StorageLink>, ApiError> {
    let path = clean_path(&payload.path)?;
    if path == "/" {
        return Err(ApiError::BadRequest("Choose a file or a folder.".into()));
    }
    let now = Utc::now();
    if payload.expires_at.is_some_and(|t| t <= now || t > now + Duration::days(3660)) {
        return Err(ApiError::BadRequest("The link has to end in the future, within ten years.".into()));
    }
    let (service, server) = own_storage(&state, auth.0.sub, id).await?;
    let api = server.ok_or_else(not_now)?;
    sqlx::query("DELETE FROM storage_shares WHERE service_id = $1 AND expires_at < now() - make_interval(days => $2)")
        .bind(id)
        .bind(KEPT_DAYS)
        .execute(&state.db)
        .await?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM storage_shares WHERE service_id = $1").bind(id).fetch_one(&state.db).await?;
    if count >= MOST_LINKS {
        return Err(ApiError::BadRequest("A storage can have 200 links at most. Delete one first.".into()));
    }
    let user = service.provider_resource_id.trim();
    let (remote, entry) = api.share(user, &path, payload.expires_at).await.map_err(missing)?;
    let saved: Result<Row, sqlx::Error> = sqlx::query_as(&format!(
        "INSERT INTO storage_shares (id, service_id, token, remote_id, path, folder, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING {COLUMNS}"
    ))
    .bind(Uuid::now_v7())
    .bind(id)
    .bind(vaultscope_common::crypto::generate_random_secret(22))
    .bind(&remote)
    .bind(&path)
    .bind(entry.folder)
    .bind(payload.expires_at)
    .fetch_one(&state.db)
    .await;
    let row = match saved {
        Ok(row) => row,
        Err(e) => {
            // Nobody would know of the share on the file server.
            let _ = api.unshare(user, &remote).await;
            return Err(e.into());
        }
    };
    by_customer(&state, &auth.0, "services", "storage_link_added", id, format!("Shared {path} of \"{}\" with a public link", service.name));
    Ok(Json(link(&state, row)))
}

/// Deletes a public link. The file stays.
#[utoipa::path(
    delete,
    path = "/{id}/storage/shares/{share}",
    tag = "Storefront Storage",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID"), ("share" = Uuid, Path, description = "Link ID")),
    responses(
        (status = 200, description = "The link no longer works", body = OkResponse),
        (status = 404, description = "Service or link not found", body = ErrorResponse)
    )
)]
pub(crate) async fn delete_storage_link(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path((id, share)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (service, server) = own_storage(&state, auth.0.sub, id).await?;
    let gone: Option<(String, String)> = sqlx::query_as("DELETE FROM storage_shares WHERE id = $1 AND service_id = $2 RETURNING remote_id, path")
        .bind(share)
        .bind(id)
        .fetch_optional(&state.db)
        .await?;
    let (remote, path) = gone.ok_or_else(|| ApiError::NotFound("This link no longer exists.".into()))?;
    // From here on nobody gets in: the link only works through this table.
    if let Some(api) = server {
        if let Err(e) = api.unshare(service.provider_resource_id.trim(), &remote).await {
            tracing::warn!("share {remote} is still on the file server: {e}");
        }
    }
    by_customer(&state, &auth.0, "services", "storage_link_removed", id, format!("Deleted the public link to {path} of \"{}\"", service.name));
    Ok(Json(serde_json::json!({ "ok": true })))
}

/// What a browser may show itself. Everything else, above all pages and drawings that can hold scripts, is only downloaded.
fn shows(kind: &str) -> bool {
    let kind = kind.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    kind == "text/plain" || kind.starts_with("video/") || kind.starts_with("audio/") || (kind.starts_with("image/") && !kind.contains("svg") && !kind.contains("xml"))
}

fn gone(status: StatusCode, headers: &HeaderMap) -> Response {
    let german = headers.get(header::ACCEPT_LANGUAGE).and_then(|v| v.to_str().ok()).is_some_and(|l| l.to_ascii_lowercase().starts_with("de"));
    let text = match (status == StatusCode::NOT_FOUND, german) {
        (true, true) => "Dieser Link ist abgelaufen oder wurde gelöscht.",
        (true, false) => "This link has expired or was deleted.",
        (false, true) => "Die Datei ist gerade nicht erreichbar. Bitte versuchen Sie es gleich noch einmal.",
        (false, false) => "The file can't be reached right now. Please try again in a moment.",
    };
    (status, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], text).into_response()
}

async fn open_storage_link(State(state): State<AppState>, method: Method, Path((token, _)): Path<(String, String)>, headers: HeaderMap) -> Response {
    let found: Result<Option<(Uuid, String, String, bool)>, sqlx::Error> = sqlx::query_as(
        "SELECT l.id, l.remote_id, l.path, l.folder
         FROM storage_shares l JOIN services s ON s.id = l.service_id JOIN customers c ON c.id = s.customer_id
         WHERE l.token = $1 AND (l.expires_at IS NULL OR l.expires_at > now())
           AND s.status = 'running' AND c.lifecycle_state = 'active'",
    )
    .bind(&token)
    .fetch_optional(&state.db)
    .await;
    let (id, remote, path, folder) = match found {
        Ok(Some(row)) => row,
        Ok(None) => return gone(StatusCode::NOT_FOUND, &headers),
        Err(e) => {
            tracing::error!("a shared file can't be looked up: {e}");
            return gone(StatusCode::BAD_GATEWAY, &headers);
        }
    };
    let Some(api) = servers::sftpgo(&state.config) else { return gone(StatusCode::BAD_GATEWAY, &headers) };
    let range = headers.get(header::RANGE).and_then(|v| v.to_str().ok());
    let file = match api.open_share(&remote, folder, method.clone(), range).await {
        Ok(file) => file,
        // The file was moved or deleted.
        Err(ConnectorError::NotFound(_)) => return gone(StatusCode::NOT_FOUND, &headers),
        Err(e) => {
            tracing::warn!("a shared file can't be read: {e}");
            return gone(StatusCode::BAD_GATEWAY, &headers);
        }
    };

    // A player asks for many parts of a video. Only the first one counts.
    if method == Method::GET && range.is_none_or(|r| r.trim().starts_with("bytes=0-")) {
        let counted = sqlx::query("UPDATE storage_shares SET opened = opened + 1, last_opened_at = now() WHERE id = $1").bind(id).execute(&state.db).await;
        if let Err(e) = counted {
            tracing::warn!("a shared file was not counted: {e}");
        }
    }

    let mut answer = HeaderMap::new();
    for name in [header::CONTENT_TYPE, header::CONTENT_LENGTH, header::CONTENT_RANGE, header::ACCEPT_RANGES, header::LAST_MODIFIED] {
        if let Some(value) = file.headers().get(&name) {
            answer.insert(name, value.clone());
        }
    }
    let kind = answer.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let how = if !folder && shows(&kind) { "inline" } else { "attachment" };
    let name = name_of(&path, folder);
    let plain: String = name.chars().map(|c| if c.is_ascii_graphic() && !matches!(c, '"' | '\\') || c == ' ' { c } else { '_' }).collect();
    if let Ok(value) = HeaderValue::from_str(&format!("{how}; filename=\"{plain}\"; filename*=UTF-8''{}", encoded(&name))) {
        answer.insert(header::CONTENT_DISPOSITION, value);
    }
    answer.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, max-age=300"));
    // A file of a customer must not be able to act as a page of ours. What is shown can hold no script,
    // and Chrome plays no video in a sandbox.
    let policy = if how == "inline" { "default-src 'none'; img-src 'self'; media-src 'self'; style-src 'unsafe-inline'" } else { "default-src 'none'; sandbox" };
    answer.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(policy));
    answer.insert("x-robots-tag", HeaderValue::from_static("noindex"));
    let status = file.status();
    let body = if method == Method::HEAD { Body::empty() } else { Body::from_stream(file.bytes_stream()) };
    (status, answer, body).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_stay_inside_the_storage() {
        assert_eq!(clean_path("/a//b/./c.mp4/").unwrap(), "/a/b/c.mp4");
        assert_eq!(clean_path("/").unwrap(), "/");
        for wrong in ["", "a.mp4", "/../etc", "/a/../b", "/a\n"] {
            assert!(clean_path(wrong).is_err(), "{wrong}");
        }
        assert!(clean_path(&format!("/{}", "a".repeat(LONGEST_PATH))).is_err());
    }

    #[test]
    fn only_what_holds_no_script_is_shown() {
        for shown in ["video/mp4", "audio/mpeg", "image/png", "text/plain; charset=utf-8"] {
            assert!(shows(shown), "{shown}");
        }
        for hidden in ["text/html", "image/svg+xml", "application/pdf", "application/xhtml+xml", ""] {
            assert!(!shows(hidden), "{hidden}");
        }
    }

    #[test]
    fn a_link_ends_with_the_name_of_the_file() {
        assert_eq!(encoded(&name_of("/a dir/clip ä.mp4", false)), "clip%20%C3%A4.mp4");
        assert_eq!(name_of("/holiday", true), "holiday.zip");
    }
}
