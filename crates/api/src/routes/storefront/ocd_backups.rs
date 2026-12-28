//! Backups of OCD apps and game servers. They are made and kept by the panel; these routes let a
//! customer manage the backups of their own servers.

use axum::extract::{Path, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use vaultscope_connectors::ocd_engine::OcdEngine;
use vaultscope_connectors::ocd_live::{PanelError, DailyBackup, ServerBackup};
use vaultscope_db::models::Service;

use super::backup_copies::{copies_of, target_of, BackupCopy, BackupTarget};
use super::ocd::{require_running_ocd_service, spawn_start_when_done};
use super::ocd_usage::managed_server_id;
use crate::activity::by_customer;
use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::openapi::OkResponse;
use crate::state::AppState;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_instance_backups, create_instance_backup))
        .routes(routes!(set_daily_backup))
        .routes(routes!(delete_instance_backup))
        .routes(routes!(restore_instance_backup))
        .routes(routes!(create_backup_download_link))
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct InstanceBackup {
    id: Uuid,
    name: String,
    /// `running` while it is being made, then `done` or `failed`.
    state: &'static str,
    size_bytes: i64,
    /// Protected in the panel: it can't be deleted here.
    locked: bool,
    /// Made by a schedule, not by hand.
    automatic: bool,
    created_at: String,
    completed_at: Option<String>,
    /// Its copy in an SFTP storage.
    copy: Option<BackupCopy>,
}

impl From<ServerBackup> for InstanceBackup {
    fn from(b: ServerBackup) -> Self {
        Self {
            id: b.uuid,
            name: b.name,
            state: match (&b.completed_at, b.is_successful) {
                (None, _) => "running",
                (Some(_), true) => "done",
                (Some(_), false) => "failed",
            },
            size_bytes: b.bytes,
            locked: b.is_locked,
            automatic: b.is_scheduled,
            created_at: b.created_at,
            completed_at: b.completed_at,
            copy: None,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct InstanceBackups {
    /// Newest first.
    backups: Vec<InstanceBackup>,
    /// How many backups this server can keep.
    limit: i64,
    /// The backup it makes of itself every night.
    daily: Daily,
    /// The SFTP storage every new backup is copied to.
    storage: Option<BackupTarget>,
    /// Why there are none to manage: `own_server` (it runs on a server of the customer),
    /// `not_set_up` (the platform has no access to backups) or `unreachable` (try again).
    unavailable: Option<&'static str>,
}

/// Every night at the same time. When all slots are used, it takes the place of the oldest backup.
#[derive(Debug, Default, Serialize, ToSchema)]
pub(crate) struct Daily {
    on: bool,
    /// When the next one is made.
    next_at: Option<String>,
}

impl From<Option<DailyBackup>> for Daily {
    fn from(schedule: Option<DailyBackup>) -> Self {
        schedule.filter(|s| s.active).map_or_else(Self::default, |s| Self { on: true, next_at: s.next_at })
    }
}

/// Between two and five in the morning, every server at its own minute, so that they don't all
/// start at once.
fn nightly_minute(service: Uuid) -> u32 {
    120 + (service.as_u128() % 180) as u32
}

pub(super) fn explain(e: PanelError, what: &str) -> ApiError {
    match e {
        PanelError::NotConfigured => ApiError::BadRequest("Backups aren't available for this server yet.".into()),
        PanelError::Refused => {
            tracing::error!("The panel refused the client API key ({what}): it has to belong to an administrator.");
            ApiError::BadRequest("Backups aren't available right now. Please contact support.".into())
        }
        PanelError::NotFound => ApiError::NotFound("This backup doesn't exist any more.".into()),
        PanelError::Busy => ApiError::BadRequest(
            "The server is being installed or restored right now. Try again once that is done.".into(),
        ),
        PanelError::TooSoon { retry_after_seconds } => ApiError::BadRequest(match retry_after_seconds {
            Some(s) if s > 60 => format!("That was too often in a short time. Try again in {} minutes.", s.div_ceil(60)),
            Some(_) => "That was too often in a short time. Try again in a minute.".into(),
            None => "That was too often in a short time. Try again in a few minutes.".into(),
        }),
        PanelError::LimitReached => {
            ApiError::BadRequest("All backup slots of this server are used. Delete a backup first.".into())
        }
        PanelError::Panel(e) => {
            tracing::warn!("Backup request failed ({what}): {e}");
            ApiError::Connector(e)
        }
        other @ (PanelError::File(_) | PanelError::Offline) => ApiError::Internal(format!("unexpected answer about backups ({what}): {other}")),
    }
}

/// The customer's own running server and how the panel calls it.
pub(crate) async fn managed_server(
    state: &AppState,
    customer: Uuid,
    id: Uuid,
) -> Result<(OcdEngine, Service, i64, String), ApiError> {
    let (srv, _) = require_running_ocd_service(&state.db, id, customer).await?;
    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    let server = managed_server_id(&engine, &srv)
        .ok_or_else(|| ApiError::BadRequest("Backups are only made for servers on our platform.".into()))?;
    let identifier = match engine.parse_pelican_identifier(&srv.provider_resource_id) {
        Some(ident) => ident.to_string(),
        None => engine.server_link(server).await?.uuid.chars().take(8).collect(),
    };
    Ok((engine, srv, server, identifier))
}

/// The backups of an app or game server.
#[utoipa::path(
    get,
    path = "/instances/{id}/backups",
    tag = "Storefront OCD",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses((status = 200, description = "Backups, newest first, and how many can be kept", body = InstanceBackups))
)]
pub(crate) async fn list_instance_backups(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<InstanceBackups>, ApiError> {
    let none = |why| {
        Ok(Json(InstanceBackups { backups: vec![], limit: 0, daily: Daily::default(), storage: None, unavailable: Some(why) }))
    };
    let (srv, _) = require_running_ocd_service(&state.db, id, auth.0.sub).await?;
    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    if managed_server_id(&engine, &srv).is_none() {
        return none("own_server");
    }
    if !engine.can_manage_backups() {
        return none("not_set_up");
    }
    let (engine, srv, server, identifier) = managed_server(&state, auth.0.sub, id).await?;
    let (list, link, daily) =
        tokio::join!(engine.list_backups(&identifier), engine.server_link(server), engine.daily_backup(&identifier));
    let mut copies = copies_of(&state, srv.id).await?;
    match (list, link) {
        (Ok(list), Ok(link)) => Ok(Json(InstanceBackups {
            backups: list.into_iter().map(|b| InstanceBackup { copy: copies.remove(&b.uuid), ..b.into() }).collect(),
            limit: link.backup_limit,
            daily: daily.unwrap_or_default().into(),
            storage: target_of(&state, srv.id).await?,
            unavailable: None,
        })),
        (Err(PanelError::Refused), _) => {
            tracing::error!("The panel refused the client API key: it has to belong to an administrator.");
            none("not_set_up")
        }
        (list, link) => {
            tracing::warn!("Backups of {} are not available: {:?} {:?}", srv.id, list.err(), link.err());
            none("unreachable")
        }
    }
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct CreateBackup {
    /// Up to 100 characters. Left out: the panel names it after the time.
    #[serde(default)]
    name: Option<String>,
}

/// Starts a backup of all files of the server. It keeps running meanwhile.
#[utoipa::path(
    post,
    path = "/instances/{id}/backups",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = CreateBackup,
    responses((status = 200, description = "The backup has started", body = InstanceBackup))
)]
pub(crate) async fn create_instance_backup(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<CreateBackup>,
) -> Result<Json<InstanceBackup>, ApiError> {
    let name = payload.name.as_deref().map(str::trim).filter(|n| !n.is_empty());
    if name.is_some_and(|n| n.chars().count() > 100 || n.chars().any(char::is_control)) {
        return Err(ApiError::BadRequest("The name can have up to 100 characters in one line.".into()));
    }
    let (engine, srv, _, identifier) = managed_server(&state, auth.0.sub, id).await?;
    let backup = engine.create_backup(&identifier, name).await.map_err(|e| explain(e, "create"))?;
    by_customer(&state, &auth.0, "services", "backup_created", srv.id, format!("Started the backup \"{}\" of \"{}\"", backup.name, srv.name));
    Ok(Json(backup.into()))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct SetDailyBackup {
    on: bool,
}

/// Switches the nightly backup on or off. Backups that exist stay.
#[utoipa::path(
    put,
    path = "/instances/{id}/backups/daily",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = SetDailyBackup,
    responses((status = 200, description = "Whether it is on, and when the next one is made", body = Daily))
)]
pub(crate) async fn set_daily_backup(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<SetDailyBackup>,
) -> Result<Json<Daily>, ApiError> {
    let (engine, srv, _, identifier) = managed_server(&state, auth.0.sub, id).await?;
    let minute = payload.on.then(|| nightly_minute(srv.id));
    engine.set_daily_backup(&identifier, minute).await.map_err(|e| explain(e, "daily"))?;
    let detail = format!("Switched the daily backup of \"{}\" {}", srv.name, if payload.on { "on" } else { "off" });
    by_customer(&state, &auth.0, "services", if payload.on { "daily_backup_on" } else { "daily_backup_off" }, srv.id, detail);
    let now = engine.daily_backup(&identifier).await.unwrap_or_default();
    Ok(Json(now.into()))
}

#[utoipa::path(
    delete,
    path = "/instances/{id}/backups/{backup}",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID"), ("backup" = Uuid, Path, description = "Backup ID")),
    responses((status = 200, description = "The backup is deleted", body = OkResponse))
)]
pub(crate) async fn delete_instance_backup(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path((id, backup)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (engine, srv, _, identifier) = managed_server(&state, auth.0.sub, id).await?;
    engine.delete_backup(&identifier, backup).await.map_err(|e| explain(e, "delete"))?;
    by_customer(&state, &auth.0, "services", "backup_deleted", srv.id, format!("Deleted a backup of \"{}\"", srv.name));
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct RestoreBackup {
    /// Also delete files that are not in the backup. Default: they stay.
    #[serde(default)]
    replace_all: bool,
}

/// Puts the files of a backup back. The server stops for it and starts again afterwards if it
/// was running.
#[utoipa::path(
    post,
    path = "/instances/{id}/backups/{backup}/restore",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID"), ("backup" = Uuid, Path, description = "Backup ID")),
    request_body = RestoreBackup,
    responses((status = 200, description = "The backup is being restored", body = OkResponse))
)]
pub(crate) async fn restore_instance_backup(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path((id, backup)): Path<(Uuid, Uuid)>,
    Json(payload): Json<RestoreBackup>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (engine, srv, server, identifier) = managed_server(&state, auth.0.sub, id).await?;
    let was_running = engine.server_usage(server).await.is_ok_and(|(now, _)| now.state == "running");
    engine
        .restore_backup(&identifier, backup, payload.replace_all)
        .await
        .map_err(|e| explain(e, "restore"))?;
    if was_running {
        spawn_start_when_done(state.clone(), server, srv.id);
    }
    by_customer(&state, &auth.0, "services", "backup_restored", srv.id, format!("Restored a backup of \"{}\"", srv.name));
    Ok(Json(serde_json::json!({ "ok": true, "starts_again": was_running })))
}

#[derive(Serialize, ToSchema)]
pub(crate) struct BackupDownload {
    /// Works once and only for some minutes.
    url: String,
}

/// An address to download a finished backup from.
#[utoipa::path(
    post,
    path = "/instances/{id}/backups/{backup}/download-link",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID"), ("backup" = Uuid, Path, description = "Backup ID")),
    responses((status = 200, description = "One-time download address", body = BackupDownload))
)]
pub(crate) async fn create_backup_download_link(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path((id, backup)): Path<(Uuid, Uuid)>,
) -> Result<Json<BackupDownload>, ApiError> {
    let (engine, srv, _, identifier) = managed_server(&state, auth.0.sub, id).await?;
    let url = engine.backup_download_url(&identifier, backup).await.map_err(|e| explain(e, "download"))?;
    by_customer(&state, &auth.0, "services", "backup_downloaded", srv.id, format!("Downloaded a backup of \"{}\"", srv.name));
    Ok(Json(BackupDownload { url }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_nightly_backup_is_made_between_two_and_five() {
        for _ in 0..200 {
            assert!((120..300).contains(&nightly_minute(Uuid::new_v4())));
        }
        let paused = DailyBackup { schedule: 1, active: false, next_at: None };
        assert!(!Daily::from(Some(paused)).on);
        assert!(!Daily::from(None).on);
    }

    fn backup(completed: Option<&str>, ok: bool) -> &'static str {
        InstanceBackup::from(ServerBackup {
            uuid: Uuid::nil(),
            name: "x".into(),
            bytes: 1,
            is_successful: ok,
            is_locked: false,
            is_scheduled: false,
            created_at: "2026-12-01T10:00:00+00:00".into(),
            completed_at: completed.map(str::to_string),
        })
        .state
    }

    #[test]
    fn a_backup_is_running_done_or_failed() {
        assert_eq!(backup(None, false), "running");
        assert_eq!(backup(Some("2026-12-01T10:01:00+00:00"), true), "done");
        assert_eq!(backup(Some("2026-12-01T10:01:00+00:00"), false), "failed");
    }

    #[test]
    fn refusals_say_what_to_do() {
        let text = |e| match explain(e, "test") {
            ApiError::BadRequest(m) | ApiError::NotFound(m) => m,
            other => panic!("{other:?}"),
        };
        assert!(text(PanelError::LimitReached).contains("Delete a backup first"));
        assert!(text(PanelError::TooSoon { retry_after_seconds: Some(241) }).contains("5 minutes"));
        assert!(text(PanelError::TooSoon { retry_after_seconds: Some(20) }).contains("in a minute"));
        assert!(text(PanelError::NotFound).contains("doesn't exist"));
    }
}
