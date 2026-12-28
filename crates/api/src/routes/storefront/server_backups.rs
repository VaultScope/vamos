//! Backups of a VPS or dedicated server to an SFTP storage of the same customer. The server makes
//! them itself with restic: one command sets it up, and the key that opens the storage is made on
//! the server and handed over by the command.

use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::{Json, Router};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::FromRow;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use vaultscope_common::crypto::{decrypt_secret_string, encrypt_secret_string, generate_random_secret};
use vaultscope_db::models::{ActorType, Service, ServiceStatus};

use super::backup_copies::folder;
use super::services::get_service_provider;
use super::storage::{explain, host, not_now, own_storage, within_reach, MOST_KEYS, PORT};
use crate::activity::by_customer;
use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::openapi::{ErrorResponse, OkResponse};
use super::ssh_keys;
use crate::state::AppState;

const SCRIPT: &str = include_str!("server_backup.sh");
/// How long the setup command works.
const VALID_HOURS: i64 = 1;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_server_backup, set_up_server_backup, end_server_backup))
        .routes(routes!(show_server_backup_password))
}

/// What the server itself asks for: `/api/b/{number}`.
pub fn public_routes() -> Router<AppState> {
    use axum::routing::{get, post};
    Router::new().route("/{number}", get(setup_script).post(connect_server)).route("/{number}/report", post(report))
}

#[derive(FromRow)]
struct Row {
    service_id: Uuid,
    storage_id: Uuid,
    folder: String,
    encrypted_password: String,
    public_key: Option<String>,
    connected_at: Option<DateTime<Utc>>,
    last_ok_at: Option<DateTime<Utc>>,
    last_failed_at: Option<DateTime<Utc>>,
}

const ROW: &str = "SELECT service_id, storage_id, folder, encrypted_password, public_key, connected_at, last_ok_at, last_failed_at FROM server_backups";

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ServerBackup {
    storage_id: Uuid,
    /// The folder in the storage.
    folder: String,
    /// When the server was connected. Empty until the setup command was run on it, and after it was disconnected.
    connected_at: Option<DateTime<Utc>>,
    /// When the last backup was finished.
    last_ok_at: Option<DateTime<Utc>>,
    /// When a backup last failed.
    last_failed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ServerBackupState {
    backup: Option<ServerBackup>,
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct SetUpServerBackup {
    /// An SFTP storage of the same account.
    storage_id: Uuid,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct SetupCommand {
    /// To be run on the server as root. It works once.
    command: String,
    expires_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct BackupPassword {
    password: String,
}

fn hash(number: &str) -> String {
    Sha256::digest(number.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// A server of the customer that runs.
async fn own_server(state: &AppState, customer: Uuid, id: Uuid) -> Result<Service, ApiError> {
    let service: Service = sqlx::query_as("SELECT * FROM services WHERE id = $1 AND customer_id = $2")
        .bind(id)
        .bind(customer)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("service not found".into()))?;
    let category: Option<String> = sqlx::query_scalar("SELECT lower(category) FROM products WHERE id = $1").bind(service.product_id).fetch_optional(&state.db).await?;
    let provider = get_service_provider(&state.db, &service).await;
    let known = matches!(provider.as_str(), "hetzner_cloud" | "hetzner_robot" | "reliablesite");
    if !known && !category.is_some_and(|c| c.contains("vps") || c.contains("dedicated") || c == "ds" || c == "cloud") {
        return Err(ApiError::BadRequest("This only works for VPS and dedicated servers.".into()));
    }
    Ok(service)
}

async fn row_of(state: &AppState, service: Uuid) -> Result<Option<Row>, sqlx::Error> {
    sqlx::query_as(&format!("{ROW} WHERE service_id = $1")).bind(service).fetch_optional(&state.db).await
}

/// Whether and when a server backs itself up to an SFTP storage.
#[utoipa::path(
    get,
    path = "/{id}/server-backup",
    tag = "Storefront Services",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses((status = 200, description = "`backup` is empty if it was not set up", body = ServerBackupState), (status = 400, description = "Not a server", body = ErrorResponse))
)]
pub(crate) async fn get_server_backup(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<ServerBackupState>, ApiError> {
    own_server(&state, auth.0.sub, id).await?;
    let backup = row_of(&state, id).await?.map(|r| ServerBackup {
        storage_id: r.storage_id,
        folder: r.folder,
        connected_at: r.connected_at,
        last_ok_at: r.last_ok_at,
        last_failed_at: r.last_failed_at,
    });
    Ok(Json(ServerBackupState { backup }))
}

/// Makes a command that sets up nightly backups on the server. Running it a second time, for
/// example after a reinstallation, goes on with the same backup.
#[utoipa::path(
    post,
    path = "/{id}/server-backup",
    tag = "Storefront Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = SetUpServerBackup,
    responses((status = 200, description = "The command", body = SetupCommand), (status = 400, description = "Not a server, or the storage isn't active", body = ErrorResponse))
)]
pub(crate) async fn set_up_server_backup(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    api_key: Option<axum::Extension<crate::auth::AuthenticatedApiKey>>,
    Json(body): Json<SetUpServerBackup>,
) -> Result<impl IntoResponse, ApiError> {
    within_reach(&api_key, body.storage_id)?;
    let service = own_server(&state, auth.0.sub, id).await?;
    if service.status != ServiceStatus::Running {
        return Err(ApiError::BadRequest("The server isn't active right now.".into()));
    }
    let (storage, files) = own_storage(&state, auth.0.sub, body.storage_id).await?;
    files.ok_or_else(not_now)?;
    let number = generate_random_secret(32);
    let expires_at = Utc::now() + Duration::hours(VALID_HOURS);
    let sealed = encrypt_secret_string(&state.config.encryption_key_bytes(), &generate_random_secret(32))
        .map_err(|e| ApiError::Internal(format!("the password of a backup can't be sealed: {e}")))?;
    // The password and the folder stay, or what is there already could no longer be read.
    sqlx::query(
        "INSERT INTO server_backups (service_id, storage_id, folder, encrypted_password, setup_hash, setup_expires_at, report_hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (service_id) DO UPDATE SET storage_id = EXCLUDED.storage_id, setup_hash = EXCLUDED.setup_hash, setup_expires_at = EXCLUDED.setup_expires_at",
    )
    .bind(id)
    .bind(storage.id)
    .bind(format!("/servers/{}", folder(&service)))
    .bind(sealed)
    .bind(hash(&number))
    .bind(expires_at)
    // Replaced once the script is fetched.
    .bind(hash(&generate_random_secret(32)))
    .execute(&state.db)
    .await?;
    let detail = format!("Made a command that backs up \"{}\" to the storage \"{}\"", service.name, storage.name);
    by_customer(&state, &auth.0, "services", "server_backup_command", id, detail);
    let command = format!("curl -fsSL {}/api/b/{number} | sh", state.config.storefront_url.trim_end_matches('/'));
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(SetupCommand { command, expires_at })))
}

/// The server can no longer open the storage. The backups in it stay, and so does their password here:
/// they could not be read without it, and setting the server up again goes on with them.
#[utoipa::path(
    delete,
    path = "/{id}/server-backup",
    tag = "Storefront Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses((status = 200, description = "Disconnected", body = OkResponse), (status = 404, description = "Was not set up", body = ErrorResponse))
)]
pub(crate) async fn end_server_backup(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<serde_json::Value>, ApiError> {
    let service = own_server(&state, auth.0.sub, id).await?;
    let row = row_of(&state, id).await?.filter(|r| r.connected_at.is_some()).ok_or_else(|| ApiError::NotFound("Backups of this server were not set up.".into()))?;
    if let Some(key) = &row.public_key {
        let (storage, files) = own_storage(&state, auth.0.sub, row.storage_id).await?;
        let files = files.ok_or_else(not_now)?;
        let user = storage.provider_resource_id.trim();
        let mut keys = files.storage(user).await.map_err(explain)?.keys;
        if keys.iter().any(|k| same(k, key)) {
            keys.retain(|k| !same(k, key));
            files.set_keys(user, &keys).await.map_err(explain)?;
        }
    }
    sqlx::query("UPDATE server_backups SET public_key = NULL, connected_at = NULL, setup_hash = NULL WHERE service_id = $1").bind(id).execute(&state.db).await?;
    by_customer(&state, &auth.0, "services", "server_backup_ended", id, format!("Disconnected \"{}\" from its backup storage", service.name));
    Ok(Json(serde_json::json!({ "ok": true })))
}

/// The password the backups of a server are encrypted with. It is needed to restore them on another server.
#[utoipa::path(
    post,
    path = "/{id}/server-backup/password",
    tag = "Storefront Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses((status = 200, description = "The password", body = BackupPassword), (status = 404, description = "Was not set up", body = ErrorResponse))
)]
pub(crate) async fn show_server_backup_password(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<impl IntoResponse, ApiError> {
    let service = own_server(&state, auth.0.sub, id).await?;
    let row = row_of(&state, id).await?.ok_or_else(|| ApiError::NotFound("Backups of this server were not set up.".into()))?;
    let password = open(&state, &row)?;
    by_customer(&state, &auth.0, "services", "server_backup_password", id, format!("Looked at the backup password of \"{}\"", service.name));
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(BackupPassword { password })))
}

fn open(state: &AppState, row: &Row) -> Result<String, ApiError> {
    decrypt_secret_string(&state.config.encryption_key_bytes(), &row.encrypted_password)
        .map_err(|e| ApiError::Internal(format!("the backup password of {} can't be opened: {e}", row.service_id)))
}

/// The same key, whatever name stands behind it.
fn same(a: &str, b: &str) -> bool {
    let key = |line: &str| line.split_whitespace().take(2).map(str::to_string).collect::<Vec<_>>();
    key(a) == key(b)
}

fn used_up() -> (StatusCode, &'static str) {
    (StatusCode::NOT_FOUND, "This command no longer works. Get a new one from your dashboard.\n")
}

fn broken(e: impl std::fmt::Debug) -> (StatusCode, &'static str) {
    tracing::error!("Setting up the backup of a server failed: {e:?}");
    (StatusCode::BAD_GATEWAY, "That did not work. Try again in a moment.\n")
}

/// The backup whose setup command holds `number`, with its server and storage. Both have to run.
async fn waiting(state: &AppState, number: &str) -> Result<Option<(Row, Service, Service)>, sqlx::Error> {
    let row: Option<Row> = sqlx::query_as(&format!("{ROW} WHERE setup_hash = $1 AND setup_expires_at > now()")).bind(hash(number)).fetch_optional(&state.db).await?;
    let Some(row) = row else { return Ok(None) };
    let get = |id: Uuid| sqlx::query_as::<_, Service>("SELECT * FROM services WHERE id = $1 AND status = 'running'").bind(id).fetch_optional(&state.db);
    let (server, storage) = (get(row.service_id).await?, get(row.storage_id).await?);
    Ok(server.zip(storage).filter(|(a, b)| a.customer_id == b.customer_id).map(|(a, b)| (row, a, b)))
}

/// Only what can stand between quotes in a shell without a meaning of its own.
fn plain(value: &str) -> bool {
    !value.is_empty() && value.chars().all(|c| c.is_ascii_alphanumeric() || "-_./:".contains(c))
}

async fn setup_script(State(state): State<AppState>, Path(number): Path<String>) -> Result<impl IntoResponse, (StatusCode, &'static str)> {
    let (row, _, storage) = waiting(&state, &number).await.map_err(broken)?.ok_or_else(used_up)?;
    let password = open(&state, &row).map_err(broken)?;
    let report = generate_random_secret(32);
    sqlx::query("UPDATE server_backups SET report_hash = $1 WHERE service_id = $2").bind(hash(&report)).bind(row.service_id).execute(&state.db).await.map_err(broken)?;
    let base = state.config.storefront_url.trim_end_matches('/');
    let (host, user, port) = (host(), storage.provider_resource_id.trim().to_string(), PORT.to_string());
    let (setup, report) = (format!("{base}/api/b/{number}"), format!("{base}/api/b/{report}/report"));
    let comment = format!("backup-of-{}", row.folder.rsplit('/').next().unwrap_or_default());
    let mut script = SCRIPT.replace("\r\n", "\n");
    for (name, value) in [
        ("@COMMENT@", &comment),
        ("@PASSWORD@", &password),
        ("@USER@", &user),
        ("@HOST@", &host),
        ("@PORT@", &port),
        ("@FOLDER@", &row.folder),
        ("@SETUP@", &setup),
        ("@REPORT@", &report),
    ] {
        if !plain(value) {
            return Err(broken(format!("{name} can't stand in a script")));
        }
        script = script.replace(name, value);
    }
    Ok(([(header::CONTENT_TYPE, "text/x-shellscript; charset=utf-8"), (header::CACHE_CONTROL, "no-store")], script))
}

/// The server hands over its public key, which opens the storage from then on.
async fn connect_server(State(state): State<AppState>, Path(number): Path<String>, body: String) -> Result<&'static str, (StatusCode, &'static str)> {
    let (row, server, storage) = waiting(&state, &number).await.map_err(broken)?.ok_or_else(used_up)?;
    let key = ssh_keys::pasted_key(&body).map_err(|_| (StatusCode::BAD_REQUEST, "This is not a public SSH key.\n"))?.line;
    let files = crate::servers::sftpgo(&state.config).ok_or_else(|| broken("no file server"))?;
    let user = storage.provider_resource_id.trim();
    let mut keys = files.storage(user).await.map_err(broken)?.keys;
    // Of this server before it was reinstalled.
    keys.retain(|k| !same(k, &key) && !row.public_key.as_ref().is_some_and(|old| same(k, old)));
    if keys.len() >= MOST_KEYS {
        return Err((StatusCode::CONFLICT, "The storage has 10 SSH keys already. Remove one in your dashboard first.\n"));
    }
    keys.push(key.clone());
    // Only the first of two that come at once.
    let used = sqlx::query("UPDATE server_backups SET public_key = $1, connected_at = now(), setup_hash = NULL WHERE service_id = $2 AND setup_hash = $3")
        .bind(&key)
        .bind(row.service_id)
        .bind(hash(&number))
        .execute(&state.db)
        .await
        .map_err(broken)?;
    if used.rows_affected() == 0 {
        return Err(used_up());
    }
    files.set_keys(user, &keys).await.map_err(broken)?;
    let detail = format!("\"{}\" was connected to the storage \"{}\"", server.name, storage.name);
    let owner = (Some(server.customer_id), ActorType::Customer, server.name.as_str());
    let noted = crate::activity::record(&state.db, owner.0, owner.1, owner.2, "services", "server_backup_connected", &server.id.to_string(), &detail).await;
    if let Err(e) = noted {
        tracing::warn!("Failed to write activity_log: {e}");
    }
    Ok("ok\n")
}

/// After every backup the server says how it went: `ok` or `failed`.
async fn report(State(state): State<AppState>, Path(number): Path<String>, body: String) -> Result<&'static str, (StatusCode, &'static str)> {
    let column = match body.trim() {
        "ok" => "last_ok_at",
        "failed" => "last_failed_at",
        _ => return Err((StatusCode::BAD_REQUEST, "ok or failed\n")),
    };
    let known = sqlx::query(&format!("UPDATE server_backups SET {column} = now() WHERE report_hash = $1 AND connected_at IS NOT NULL"))
        .bind(hash(&number))
        .execute(&state.db)
        .await
        .map_err(broken)?;
    if known.rows_affected() == 0 { Err((StatusCode::NOT_FOUND, "unknown\n")) } else { Ok("ok\n") }
}
