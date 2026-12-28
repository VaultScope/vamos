//! Copies of backups in an SFTP storage of the same customer, by hand or of every new one.
//! They stay there when the app is gone.

use std::collections::HashMap;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use vaultscope_connectors::ocd_engine::OcdEngine;
use vaultscope_connectors::ocd_live::ServerBackup;
use vaultscope_connectors::sftpgo::SftpGo;
use vaultscope_db::models::Service;

use super::ocd_backups::{explain, managed_server};
use super::storage::{not_now, own_storage, within_reach};
use crate::activity::by_customer;
use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::openapi::{ErrorResponse, OkResponse};
use crate::state::AppState;

/// How often it looks for new backups.
const EVERY: Duration = Duration::from_secs(600);
/// An automatic copy that failed is tried this often in all.
pub(crate) const ATTEMPTS: i32 = 3;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(copy_backup_to_storage)).routes(routes!(set_backup_storage))
}

/// The copy of a backup in an SFTP storage.
#[derive(Debug, Clone, Serialize, ToSchema, FromRow)]
pub(crate) struct BackupCopy {
    #[serde(skip)]
    backup_id: Uuid,
    /// The storage it is in.
    storage_id: Uuid,
    path: String,
    /// `running`, `done` or `failed`
    state: String,
    /// Why it failed: `full` (no room in the storage) or `failed`.
    problem: Option<String>,
}

/// Where new backups are copied to.
#[derive(Debug, Serialize, ToSchema, FromRow)]
pub(crate) struct BackupTarget {
    storage_id: Uuid,
    /// How many automatic copies stay.
    keep: i32,
}

pub(super) async fn copies_of(state: &AppState, service: Uuid) -> Result<HashMap<Uuid, BackupCopy>, sqlx::Error> {
    let all: Vec<BackupCopy> = sqlx::query_as("SELECT backup_id, storage_id, path, state, problem FROM backup_copies WHERE service_id = $1 AND problem IS DISTINCT FROM 'replaced'")
        .bind(service)
        .fetch_all(&state.db)
        .await?;
    Ok(all.into_iter().map(|c| (c.backup_id, c)).collect())
}

pub(super) async fn target_of(state: &AppState, service: Uuid) -> Result<Option<BackupTarget>, sqlx::Error> {
    sqlx::query_as("SELECT storage_id, keep FROM backup_targets WHERE service_id = $1").bind(service).fetch_optional(&state.db).await
}

/// A folder name that works everywhere. The number keeps two services of one name apart.
pub(super) fn folder(service: &Service) -> String {
    let plain = service.name.replace('ä', "ae").replace('ö', "oe").replace('ü', "ue").replace('ß', "ss");
    let words: Vec<String> = plain
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect();
    let name: String = words.join("-").chars().take(40).collect();
    let number: String = service.id.simple().to_string().chars().rev().take(6).collect::<Vec<_>>().into_iter().rev().collect();
    format!("{}-{number}", if name.is_empty() { "server" } else { &name })
}

/// One backup on its way into one storage.
struct Job {
    service: Uuid,
    identifier: String,
    backup: Uuid,
    bytes: i64,
    storage: Service,
    path: String,
}

/// Notes the copy down, unless this backup is being copied already.
async fn begin(state: &AppState, service: &Service, identifier: &str, backup: &ServerBackup, storage: Service, automatic: bool) -> Result<Option<Job>, sqlx::Error> {
    let made: DateTime<Utc> = backup.created_at.parse().unwrap_or_else(|_| Utc::now());
    let path: Option<String> = sqlx::query_scalar(
        "INSERT INTO backup_copies (service_id, backup_id, storage_id, path, automatic, state)
         VALUES ($1, $2, $3, '/backups/' || $4 || '/' || to_char($5 AT TIME ZONE 'Europe/Berlin', 'YYYY-MM-DD_HH24-MI-SS') || '.tar.gz', $6, 'running')
         ON CONFLICT (service_id, backup_id) DO UPDATE SET
             attempts = CASE WHEN EXCLUDED.automatic THEN backup_copies.attempts + 1 ELSE 1 END,
             storage_id = EXCLUDED.storage_id, path = EXCLUDED.path, automatic = EXCLUDED.automatic, state = 'running',
             problem = NULL, started_at = now(), finished_at = NULL
         WHERE backup_copies.state <> 'running'
         RETURNING path",
    )
    .bind(service.id)
    .bind(backup.uuid)
    .bind(storage.id)
    .bind(folder(service))
    .bind(made)
    .bind(automatic)
    .fetch_optional(&state.db)
    .await?;
    Ok(path.map(|path| Job { service: service.id, identifier: identifier.to_string(), backup: backup.uuid, bytes: backup.bytes, storage, path }))
}

/// Copies it and notes how it went.
async fn carry(state: &AppState, engine: &OcdEngine, files: &SftpGo, job: Job) -> bool {
    let user = job.storage.provider_resource_id.trim();
    let problem = match files.storage(user).await {
        Ok(usage) if usage.quota_bytes > 0 && usage.used_bytes + job.bytes > usage.quota_bytes => Some("full"),
        Err(e) => {
            tracing::warn!("The storage {} can't take a backup: {e}", job.storage.id);
            Some("failed")
        }
        Ok(_) => match engine.backup_download_url(&job.identifier, job.backup).await {
            Err(e) => {
                tracing::warn!("The backup {} can't be fetched: {e}", job.backup);
                Some("failed")
            }
            Ok(url) => match files.fetch_into(user, &job.path, &url).await {
                Ok(()) => None,
                Err(e) => {
                    // The address holds a key that opens the backup.
                    tracing::warn!("The backup {} was not copied: {}", job.backup, e.to_string().replace(&url, "(address)"));
                    Some("failed")
                }
            },
        },
    };
    let noted = sqlx::query("UPDATE backup_copies SET state = $3, problem = $4, finished_at = now() WHERE service_id = $1 AND backup_id = $2")
        .bind(job.service)
        .bind(job.backup)
        .bind(if problem.is_none() { "done" } else { "failed" })
        .bind(problem)
        .execute(&state.db)
        .await;
    if let Err(e) = noted {
        tracing::error!("How the copy of {} went was not saved: {e}", job.backup);
    }
    problem.is_none()
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct CopyBackup {
    /// An SFTP storage of the same account.
    storage_id: Uuid,
}

/// Copies a finished backup into an SFTP storage. It goes on by itself, the list of backups says when it is done.
#[utoipa::path(
    post,
    path = "/instances/{id}/backups/{backup}/copy",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID"), ("backup" = Uuid, Path, description = "Backup ID")),
    request_body = CopyBackup,
    responses(
        (status = 200, description = "It is being copied", body = OkResponse),
        (status = 400, description = "Not finished, or the storage isn't active", body = ErrorResponse)
    )
)]
pub(crate) async fn copy_backup_to_storage(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path((id, backup)): Path<(Uuid, Uuid)>,
    api_key: Option<axum::Extension<crate::auth::AuthenticatedApiKey>>,
    Json(body): Json<CopyBackup>,
) -> Result<Json<serde_json::Value>, ApiError> {
    within_reach(&api_key, body.storage_id)?;
    let (engine, srv, _, identifier) = managed_server(&state, auth.0.sub, id).await?;
    let (storage, files) = own_storage(&state, auth.0.sub, body.storage_id).await?;
    let files = files.ok_or_else(not_now)?;
    let all = engine.list_backups(&identifier).await.map_err(|e| explain(e, "copy"))?;
    let found = all.iter().find(|b| b.uuid == backup).ok_or_else(|| ApiError::NotFound("This backup doesn't exist any more.".into()))?;
    if found.completed_at.is_none() || !found.is_successful {
        return Err(ApiError::BadRequest("Only a finished backup can be copied.".into()));
    }
    let detail = format!("Copied a backup of \"{}\" to the storage \"{}\"", srv.name, storage.name);
    let job = begin(&state, &srv, &identifier, found, storage, false)
        .await?
        .ok_or_else(|| ApiError::BadRequest("This backup is being copied already.".into()))?;
    by_customer(&state, &auth.0, "services", "backup_copied", srv.id, detail);
    tokio::spawn(async move { carry(&state, &engine, &files, job).await });
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct SetBackupStorage {
    /// Left out: new backups are no longer copied. Copies that exist stay.
    storage_id: Option<Uuid>,
    /// How many automatic copies stay, 1 to 365. Older ones are deleted. Default: 14.
    keep: Option<i32>,
}

/// Copies every new backup into an SFTP storage from now on, or no longer.
#[utoipa::path(
    put,
    path = "/instances/{id}/backups/storage",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = SetBackupStorage,
    responses((status = 200, description = "Saved", body = OkResponse), (status = 400, description = "The storage isn't active", body = ErrorResponse))
)]
pub(crate) async fn set_backup_storage(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    api_key: Option<axum::Extension<crate::auth::AuthenticatedApiKey>>,
    Json(body): Json<SetBackupStorage>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if let Some(storage) = body.storage_id {
        within_reach(&api_key, storage)?;
    }
    let (_, srv, _, _) = managed_server(&state, auth.0.sub, id).await?;
    let Some(storage) = body.storage_id else {
        sqlx::query("DELETE FROM backup_targets WHERE service_id = $1").bind(id).execute(&state.db).await?;
        by_customer(&state, &auth.0, "services", "backup_storage_off", id, format!("Stopped copying new backups of \"{}\"", srv.name));
        return Ok(Json(serde_json::json!({ "ok": true })));
    };
    let keep = body.keep.unwrap_or(14);
    if !(1..=365).contains(&keep) {
        return Err(ApiError::BadRequest("Between 1 and 365 copies can be kept.".into()));
    }
    let (storage, files) = own_storage(&state, auth.0.sub, storage).await?;
    files.ok_or_else(not_now)?;
    sqlx::query(
        "INSERT INTO backup_targets (service_id, storage_id, keep) VALUES ($1, $2, $3)
         ON CONFLICT (service_id) DO UPDATE SET storage_id = EXCLUDED.storage_id, keep = EXCLUDED.keep",
    )
    .bind(id)
    .bind(storage.id)
    .bind(keep)
    .execute(&state.db)
    .await?;
    let detail = format!("New backups of \"{}\" are copied to the storage \"{}\"", srv.name, storage.name);
    by_customer(&state, &auth.0, "services", "backup_storage_on", id, detail);
    Ok(Json(serde_json::json!({ "ok": true })))
}

/// Copies what is new for every server that wants it, and deletes copies there are too many of.
/// Returns how many were copied.
pub async fn copy_new_backups(state: &AppState) -> Result<usize, ApiError> {
    let wanted: Vec<(Uuid, Uuid, i32, DateTime<Utc>)> = sqlx::query_as(
        "SELECT t.service_id, s.customer_id, t.keep, t.since FROM backup_targets t
         JOIN services s ON s.id = t.service_id JOIN services b ON b.id = t.storage_id AND b.customer_id = s.customer_id
         WHERE s.status = 'running' AND b.status = 'running' ORDER BY t.since",
    )
    .fetch_all(&state.db)
    .await?;
    let mut copied = 0;
    for (service, customer, keep, since) in wanted {
        match copy_new_of(state, service, customer, keep, since).await {
            Ok(n) => copied += n,
            Err(e) => tracing::warn!("New backups of {service} were not copied: {e:?}"),
        }
    }
    Ok(copied)
}

async fn copy_new_of(state: &AppState, service: Uuid, customer: Uuid, keep: i32, since: DateTime<Utc>) -> Result<usize, ApiError> {
    let (engine, srv, _, identifier) = managed_server(state, customer, service).await?;
    let Some(target) = target_of(state, service).await? else { return Ok(0) };
    let (storage, files) = own_storage(state, customer, target.storage_id).await?;
    let files = files.ok_or_else(not_now)?;
    // Those with a copy, and those that failed too often.
    let settled: Vec<Uuid> = sqlx::query_scalar("SELECT backup_id FROM backup_copies WHERE service_id = $1 AND (state <> 'failed' OR attempts >= $2)")
        .bind(service)
        .bind(ATTEMPTS)
        .fetch_all(&state.db)
        .await?;
    let mut all = engine.list_backups(&identifier).await.map_err(|e| explain(e, "copy new"))?;
    all.reverse();
    let mut copied = 0;
    for backup in all {
        let done: Option<DateTime<Utc>> = backup.completed_at.as_deref().and_then(|at| at.parse().ok());
        if !backup.is_successful || done.is_none_or(|at| at < since) || settled.contains(&backup.uuid) {
            continue;
        }
        if let Some(job) = begin(state, &srv, &identifier, &backup, storage.clone(), true).await? {
            copied += usize::from(carry(state, &engine, &files, job).await);
        }
    }
    let old: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT backup_id, path FROM backup_copies WHERE service_id = $1 AND storage_id = $2 AND automatic AND state = 'done'
         ORDER BY started_at DESC OFFSET $3",
    )
    .bind(service)
    .bind(storage.id)
    .bind(i64::from(keep))
    .fetch_all(&state.db)
    .await?;
    for (backup, path) in old {
        files.remove_file(storage.provider_resource_id.trim(), &path).await.map_err(super::storage::explain)?;
        // The row stays while the panel has the backup, or it would be copied again.
        sqlx::query("UPDATE backup_copies SET state = 'failed', problem = 'replaced', attempts = $3 WHERE service_id = $1 AND backup_id = $2")
            .bind(service)
            .bind(backup)
            .bind(ATTEMPTS)
            .execute(&state.db)
            .await?;
    }
    Ok(copied)
}

pub async fn run_copies(state: AppState, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    // What was under way when the API stopped.
    let cut = "UPDATE backup_copies SET state = 'failed', problem = 'failed', finished_at = now() WHERE state = 'running'";
    if let Err(e) = sqlx::query(cut).execute(&state.db).await {
        tracing::warn!("Interrupted copies of backups were not noted: {e}");
    }
    loop {
        tokio::select! {
            _ = tokio::time::sleep(EVERY) => {}
            _ = shutdown.changed() => return,
        }
        tokio::select! {
            done = copy_new_backups(&state) => if let Err(e) = done { tracing::warn!("New backups were not copied: {e:?}") },
            _ = shutdown.changed() => return,
        }
    }
}
