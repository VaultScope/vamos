//! Updates that apps and game servers make of themselves: at a time the customer has chosen, with a
//! backup before, and with the way back if the app doesn't come up afterwards.
//!
//! Every step is kept in `service_auto_updates`, so a restart of the API doesn't leave an app halfway.

use std::collections::BTreeMap;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use vaultscope_connectors::ocd_engine::OcdEngine;
use vaultscope_connectors::ocd_live::PanelError;
use vaultscope_db::models::{ActorType, Service};

use super::ocd::{load_version_context, require_running_ocd_service, VersionContext};
use super::ocd_backups::managed_server;
use super::ocd_usage::managed_server_id;
use crate::activity::{by_customer, record};
use crate::alerts::{tell, News};
use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::ocd_versions::{is_newer, Automatic, UpdateBy};
use crate::openapi::{ErrorResponse, OkResponse};
use crate::state::AppState;

const EVERY: Duration = Duration::from_secs(20);
/// It has to run this long without a break.
const STEADY_SECS: i64 = 120;
/// How long an app may take to start. Large game worlds need a while.
const START_MINUTES: i64 = 20;
const BACKUP_HOURS: i64 = 6;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(get_auto_update, set_auto_update, stop_auto_update))
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct AutoUpdate {
    on: bool,
    /// Why it can't be switched on: `at_start` (it loads the newest version at every start),
    /// `chosen` (its settings name a version), `database` (its database isn't in the backups),
    /// `no_backups`, `own_server` or `unreachable`.
    unavailable: Option<&'static str>,
    /// ISO weekdays: 1 is Monday.
    days: Vec<i16>,
    from_hour: i16,
    hours: i16,
    time_zone: String,
    /// Also to a new major version, such as from 1.x to 2.x.
    major: bool,
    /// When the next window opens. `null` = off.
    next_at: Option<DateTime<Utc>>,
    /// What it does right now: `backup`, `install`, `check` or `undo`.
    step: Option<String>,
    last: Option<LastUpdate>,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct LastUpdate {
    /// `updated`, `undone` (the old version is back) or `failed`.
    result: String,
    /// What went wrong: `backup`, `no_room` (no slot for a backup), `late` (the backup took longer
    /// than the window), `install`, `start` or `undo`.
    problem: Option<String>,
    from: Option<String>,
    to: Option<String>,
    at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct Row {
    service_id: Uuid,
    enabled: bool,
    days: Vec<i16>,
    from_hour: i16,
    hours: i16,
    time_zone: String,
    major: bool,
    looked_at: Option<DateTime<Utc>>,
    step: Option<String>,
    step_at: Option<DateTime<Utc>>,
    ends_at: Option<DateTime<Utc>>,
    backup_id: Option<Uuid>,
    from_version: Option<String>,
    to_version: Option<String>,
    old_image: Option<String>,
    old_app_version: Option<String>,
    answered: bool,
    result: Option<String>,
    problem: Option<String>,
    finished_at: Option<DateTime<Utc>>,
    skip_version: Option<String>,
    /// When the window opened that is open now.
    open_since: Option<DateTime<Utc>>,
    next_at: Option<DateTime<Utc>>,
}

/// The windows are worked out by the database, which knows every time zone and its summer time.
const ROW: &str = "SELECT a.*,
    (SELECT max(w.at) FROM windows(a) w WHERE w.at <= now() AND now() < w.at + make_interval(hours => a.hours)) AS open_since,
    (SELECT min(w.at) FROM windows(a) w WHERE w.at > now()) AS next_at
  FROM service_auto_updates a";

fn rows(which: &str) -> String {
    let windows = "(SELECT (day + make_interval(hours => a.from_hour)) AT TIME ZONE a.time_zone AS at
        FROM (SELECT (now() AT TIME ZONE a.time_zone)::date + n AS day FROM generate_series(-1, 8) n) d
        WHERE extract(isodow FROM day)::smallint = ANY(a.days))";
    format!("{} {which}", ROW.replace("windows(a)", windows))
}

async fn row_of(state: &AppState, service: Uuid) -> Result<Option<Row>, sqlx::Error> {
    sqlx::query_as(&rows("WHERE a.service_id = $1")).bind(service).fetch_optional(&state.db).await
}

/// Whether the app is being updated by itself right now.
pub(super) async fn under_way(state: &AppState, service: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM service_auto_updates WHERE service_id = $1 AND step IS NOT NULL)").bind(service).fetch_one(&state.db).await
}

/// Why this app can't update itself safely.
async fn obstacle(state: &AppState, srv: &Service) -> Result<Option<&'static str>, ApiError> {
    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    let Some(server) = managed_server_id(&engine, srv) else { return Ok(Some("own_server")) };
    if !engine.can_manage_backups() {
        return Ok(Some("no_backups"));
    }
    let (context, link, databases) = tokio::join!(load_version_context(state, srv), engine.server_link(server), engine.list_server_databases(server));
    let (context, link, databases) = match (context, link, databases) {
        (Ok(context), Ok(link), Ok(databases)) => (context, link, databases),
        (context, link, databases) => {
            tracing::warn!("Whether {} can update itself is not known: {:?} {:?} {:?}", srv.id, context.err(), link.err(), databases.err());
            return Ok(Some("unreachable"));
        }
    };
    Ok(match context.version.automatic {
        Automatic::AtStart => Some("at_start"),
        Automatic::Chosen => Some("chosen"),
        Automatic::Yes if link.backup_limit < 1 => Some("no_backups"),
        // Going back would leave the new version's database under the old app.
        Automatic::Yes if !databases.is_empty() => Some("database"),
        Automatic::Yes => None,
    })
}

/// Whether an app or game server updates itself, when, and how the last time went.
#[utoipa::path(
    get,
    path = "/instances/{id}/auto-update",
    tag = "Storefront OCD",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses((status = 200, body = AutoUpdate))
)]
pub(crate) async fn get_auto_update(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<AutoUpdate>, ApiError> {
    let (srv, _) = require_running_ocd_service(&state.db, id, auth.0.sub).await?;
    let unavailable = obstacle(&state, &srv).await?;
    let Some(row) = row_of(&state, srv.id).await? else {
        return Ok(Json(AutoUpdate { on: false, unavailable, days: vec![1, 2, 3, 4, 5, 6, 7], from_hour: 3, hours: 2, time_zone: "Europe/Berlin".into(), major: false, next_at: None, step: None, last: None }));
    };
    let last = row.finished_at.zip(row.result).filter(|_| row.step.is_none()).map(|(at, result)| LastUpdate { result, problem: row.problem, from: row.from_version, to: row.to_version, at });
    Ok(Json(AutoUpdate {
        on: row.enabled,
        unavailable,
        days: row.days,
        from_hour: row.from_hour,
        hours: row.hours,
        time_zone: row.time_zone,
        major: row.major,
        next_at: row.next_at.filter(|_| row.enabled),
        step: row.step,
        last,
    }))
}

#[derive(Debug, Deserialize, ToSchema)]
pub(crate) struct SetAutoUpdate {
    /// ISO weekdays on which it may start: 1 is Monday.
    days: Vec<i16>,
    /// 0 to 23, in `time_zone`.
    from_hour: i16,
    /// How long it may take until the update starts, 1 to 12 hours. The backup is made in that time.
    hours: i16,
    /// Such as `Europe/Berlin`, which it is when left out.
    #[serde(default)]
    time_zone: Option<String>,
    /// Also to a new major version, such as from 1.x to 2.x.
    #[serde(default)]
    major: bool,
    /// Must be `true`: the customer confirmed the update risks.
    #[serde(default)]
    accept_risks: bool,
}

/// Lets an app or game server update itself. Before each update a backup is made. It takes the
/// place of the oldest one when all slots are used.
#[utoipa::path(
    put,
    path = "/instances/{id}/auto-update",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = SetAutoUpdate,
    responses((status = 200, body = OkResponse), (status = 400, description = "It can't update itself, or the time is wrong", body = ErrorResponse))
)]
pub(crate) async fn set_auto_update(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(new): Json<SetAutoUpdate>,
) -> Result<Json<OkResponse>, ApiError> {
    let no = |why: &str| Err(ApiError::BadRequest(why.to_string()));
    if !new.accept_risks {
        return no("Please confirm that you understand the update risks and have considered a backup.");
    }
    let mut days = new.days;
    days.sort_unstable();
    days.dedup();
    if days.is_empty() || days.iter().any(|d| !(1..=7).contains(d)) || !(0..=23).contains(&new.from_hour) || !(1..=12).contains(&new.hours) {
        return no("Choose at least one day, a time, and 1 to 12 hours.");
    }
    let zone = new.time_zone.map(|z| z.trim().to_string()).filter(|z| !z.is_empty()).unwrap_or_else(|| "Europe/Berlin".into());
    if !sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM pg_timezone_names WHERE name = $1)").bind(&zone).fetch_one(&state.db).await? {
        return no("This time zone isn't known.");
    }
    let (srv, _) = require_running_ocd_service(&state.db, id, auth.0.sub).await?;
    match obstacle(&state, &srv).await? {
        None => {}
        Some("unreachable") => return no("The server doesn't answer right now. Try again in a minute."),
        Some(_) => return no("This app can't update itself."),
    }
    let was_on = row_of(&state, srv.id).await?.is_some_and(|r| r.enabled);
    sqlx::query(
        "INSERT INTO service_auto_updates (service_id, days, from_hour, hours, time_zone, major) VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (service_id) DO UPDATE SET enabled = true, days = $2, from_hour = $3, hours = $4, time_zone = $5, major = $6, looked_at = NULL, skip_version = NULL, updated_at = now()",
    )
    .bind(srv.id)
    .bind(&days)
    .bind(new.from_hour)
    .bind(new.hours)
    .bind(&zone)
    .bind(new.major)
    .execute(&state.db)
    .await?;
    let (action, words) = if was_on { ("auto_update_changed", "Changed the automatic updates of") } else { ("auto_update_on", "Switched on automatic updates of") };
    by_customer(&state, &auth.0, "services", action, srv.id, format!("{words} \"{}\"", srv.name));
    Ok(Json(OkResponse { ok: true }))
}

/// Switches the automatic updates off. One that is under way is still brought to its end.
#[utoipa::path(
    delete,
    path = "/instances/{id}/auto-update",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses((status = 200, body = OkResponse))
)]
pub(crate) async fn stop_auto_update(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<OkResponse>, ApiError> {
    let (srv, _) = require_running_ocd_service(&state.db, id, auth.0.sub).await?;
    let done = sqlx::query("UPDATE service_auto_updates SET enabled = false, updated_at = now() WHERE service_id = $1 AND enabled").bind(srv.id).execute(&state.db).await?;
    if done.rows_affected() > 0 {
        by_customer(&state, &auth.0, "services", "auto_update_off", srv.id, format!("Switched off automatic updates of \"{}\"", srv.name));
    }
    Ok(Json(OkResponse { ok: true }))
}

// ---------------------------------------------------------------------------------------
// The updates themselves
// ---------------------------------------------------------------------------------------

pub async fn run(state: AppState, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    loop {
        tokio::select! {
            _ = tokio::time::sleep(EVERY) => {}
            _ = shutdown.changed() => return,
        }
        if let Err(e) = tick(&state, None).await {
            tracing::warn!("Automatic updates were not looked at: {e:?}");
        }
    }
}

/// Takes every update under way one step further, and begins those whose time has come.
pub async fn tick(state: &AppState, only: Option<Uuid>) -> Result<(), ApiError> {
    let due: Vec<Row> = sqlx::query_as(&rows("WHERE ($1::uuid IS NULL OR a.service_id = $1) AND (a.step IS NOT NULL OR a.enabled) ORDER BY a.step_at NULLS LAST"))
        .bind(only)
        .fetch_all(&state.db)
        .await?;
    for row in due {
        let begins = row.step.is_none();
        if begins && row.open_since.is_none_or(|open| row.looked_at.is_some_and(|at| at >= open)) {
            continue;
        }
        // Two copies of the API may run while a new one is rolled out.
        let mine = sqlx::query("UPDATE service_auto_updates SET busy_until = now() + interval '3 minutes' WHERE service_id = $1 AND (busy_until IS NULL OR busy_until < now()) AND step IS NOT DISTINCT FROM $2")
            .bind(row.service_id)
            .bind(&row.step)
            .execute(&state.db)
            .await?;
        if mine.rows_affected() == 0 {
            continue;
        }
        if let Err(e) = further(state, &row).await {
            // It is tried again at the next look.
            tracing::warn!("The automatic update of {} waits: {e:?}", row.service_id);
        }
        sqlx::query("UPDATE service_auto_updates SET busy_until = NULL WHERE service_id = $1").bind(row.service_id).execute(&state.db).await?;
    }
    Ok(())
}

async fn further(state: &AppState, row: &Row) -> Result<(), ApiError> {
    let srv: Service = sqlx::query_as("SELECT * FROM services WHERE id = $1").bind(row.service_id).fetch_one(&state.db).await?;
    if srv.status != vaultscope_db::models::ServiceStatus::Running {
        // Suspended or cancelled: nothing is left to look after.
        return forget(state, row).await;
    }
    let (engine, srv, server, short) = managed_server(state, srv.customer_id, srv.id).await?;
    let run = Run { state, row, engine, srv, server, short };
    match row.step.as_deref() {
        None => run.begin().await,
        Some("backup") => run.after_backup().await,
        Some("install") => run.after_install().await,
        Some("check") => run.after_start().await,
        _ => run.after_undo().await,
    }
}

/// Ends without a word: there was nothing to do.
async fn forget(state: &AppState, row: &Row) -> Result<(), ApiError> {
    sqlx::query("UPDATE service_auto_updates SET step = NULL, looked_at = now() WHERE service_id = $1").bind(row.service_id).execute(&state.db).await?;
    Ok(())
}

struct Run<'a> {
    state: &'a AppState,
    row: &'a Row,
    engine: OcdEngine,
    srv: Service,
    server: i64,
    short: String,
}

/// `2` of `2.10.1`. Builds have no major version.
fn major(version: &str) -> Option<u64> {
    let v = version.trim_start_matches('v');
    v.contains('.').then(|| v.split('.').next()?.parse().ok()).flatten()
}

fn wanted(row: &Row, v: &crate::ocd_versions::InstanceVersion) -> Option<(String, String)> {
    let (from, to) = (v.deployed.clone()?, v.latest.clone()?);
    let leaps = matches!((major(&from), major(&to)), (Some(a), Some(b)) if a != b);
    let given_up = row.skip_version.as_deref().is_some_and(|s| s == to || !(is_newer(&to, s) || v.kind == "game"));
    (v.automatic == Automatic::Yes && v.update_available && v.update_by == Some(UpdateBy::Reinstall) && (row.major || !leaps) && !given_up).then_some((from, to))
}

fn status(context: &VersionContext) -> Option<&str> {
    context.server.status.as_ref().and_then(|s| s.as_str())
}

impl Run<'_> {
    fn since_step(&self) -> chrono::Duration {
        self.row.step_at.map_or(chrono::Duration::zero(), |at| Utc::now() - at)
    }

    fn panel(e: PanelError) -> ApiError {
        ApiError::Internal(format!("the panel says {e}"))
    }

    async fn step(&self, step: &str) -> Result<(), ApiError> {
        sqlx::query("UPDATE service_auto_updates SET step = $2, step_at = now() WHERE service_id = $1").bind(self.srv.id).bind(step).execute(&self.state.db).await?;
        Ok(())
    }

    async fn begin(&self) -> Result<(), ApiError> {
        let context = load_version_context(self.state, &self.srv).await?;
        let Some((from, to)) = wanted(self.row, &context.version).filter(|_| status(&context).is_none()) else { return forget(self.state, self.row).await };
        // Whether a stopped app still works can't be told.
        if self.engine.server_usage(self.server).await?.0.state != "running" {
            return forget(self.state, self.row).await;
        }
        // Its database isn't in the backup.
        if !self.engine.list_server_databases(self.server).await?.is_empty() {
            return forget(self.state, self.row).await;
        }
        let limit = self.engine.server_link(self.server).await?.backup_limit;
        let backups = self.engine.list_backups(&self.short).await.map_err(Self::panel)?;
        let kept: Vec<_> = backups.iter().filter(|b| b.is_successful || b.completed_at.is_none()).collect();
        if kept.len() as i64 >= limit {
            // As the nightly backup does: the oldest makes room.
            let Some(oldest) = kept.iter().rev().find(|b| b.is_successful && !b.is_locked) else { return self.finish("failed", Some("no_room"), Some((&from, &to))).await };
            self.engine.delete_backup(&self.short, oldest.uuid).await.map_err(Self::panel)?;
        }
        let backup = match self.engine.create_backup(&self.short, Some(&format!("Before {to}"))).await {
            Ok(b) => b,
            Err(PanelError::LimitReached) => return self.finish("failed", Some("no_room"), Some((&from, &to))).await,
            Err(e) => return Err(Self::panel(e)),
        };
        sqlx::query(
            "UPDATE service_auto_updates SET step = 'backup', step_at = now(), looked_at = now(), backup_id = $2, from_version = $3, to_version = $4,
                    ends_at = $5::timestamptz + make_interval(hours => hours), old_image = NULL, old_app_version = NULL, answered = false
             WHERE service_id = $1",
        )
        .bind(self.srv.id)
        .bind(backup.uuid)
        .bind(&from)
        .bind(&to)
        .bind(self.row.open_since)
        .execute(&self.state.db)
        .await?;
        Ok(())
    }

    async fn after_backup(&self) -> Result<(), ApiError> {
        let backups = self.engine.list_backups(&self.short).await.map_err(Self::panel)?;
        match backups.iter().find(|b| Some(b.uuid) == self.row.backup_id) {
            Some(b) if b.completed_at.is_none() && self.since_step() < chrono::Duration::hours(BACKUP_HOURS) => return Ok(()),
            Some(b) if b.completed_at.is_some() && b.is_successful => {}
            _ => return self.finish("failed", Some("backup"), None).await,
        }
        if self.row.ends_at.is_some_and(|end| Utc::now() > end) {
            return self.finish("failed", Some("late"), None).await;
        }
        let context = load_version_context(self.state, &self.srv).await?;
        // Meanwhile somebody may have stopped or updated it.
        let runs = self.engine.server_usage(self.server).await?.0.state == "running";
        let Some((from, to)) = wanted(self.row, &context.version).filter(|_| runs && status(&context).is_none()) else { return forget(self.state, self.row).await };
        let image = context.server.container.get("image").and_then(|v| v.as_str());
        let answered = self.answers().await;
        // Noted first: if the API stops now, the app is still brought back up.
        sqlx::query("UPDATE service_auto_updates SET step = 'install', step_at = now(), from_version = $2, to_version = $3, old_image = $4, old_app_version = $5, answered = $6 WHERE service_id = $1")
            .bind(self.srv.id)
            .bind(&from)
            .bind(&to)
            .bind(image)
            .bind(context.env.get("APP_VERSION"))
            .bind(answered)
            .execute(&self.state.db)
            .await?;
        self.log("auto_update_started", format!("Started the automatic update of \"{}\" from {from} to {to}", self.srv.name)).await;
        if let Err(e) = super::ocd::reinstall_at(&self.engine, &context, &to).await {
            tracing::error!("Automatic update of {} could not start: {e:?}", self.srv.id);
            return self.finish("failed", Some("install"), None).await;
        }
        Ok(())
    }

    async fn after_install(&self) -> Result<(), ApiError> {
        let server = self.engine.get_server(self.server).await?;
        match server.status.as_ref().and_then(|s| s.as_str()) {
            Some("installing" | "reinstalling") if self.since_step() < chrono::Duration::minutes(60) => Ok(()),
            // The panel may need a moment until it says that it installs.
            None if self.since_step() < chrono::Duration::seconds(30) => Ok(()),
            None => {
                self.engine.wings_power_action(self.server, "start").await?;
                self.step("check").await
            }
            Some(_) => self.undo().await,
        }
    }

    async fn after_start(&self) -> Result<(), ApiError> {
        let (now, _) = self.engine.server_usage(self.server).await?;
        let steady = now.state == "running" && now.uptime_seconds >= STEADY_SECS;
        if steady && (!self.row.answered || self.answers().await) {
            let version = load_version_context(self.state, &self.srv).await?.version;
            let stayed = version.deployed.is_some() && version.deployed == self.row.from_version;
            return if stayed { self.finish("failed", Some("install"), None).await } else { self.finish("updated", None, None).await };
        }
        let waited = self.since_step();
        let fell = now.state == "offline" && waited > chrono::Duration::seconds(90);
        if !fell && waited < chrono::Duration::minutes(START_MINUTES) {
            return Ok(());
        }
        // Whoever stopped it has it in hand.
        let stopped: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM activity_log WHERE target = $1::text AND action IN ('power_stop', 'power_kill', 'service_reinstalled', 'backup_restored') AND created_at > $2)")
            .bind(self.srv.id)
            .bind(self.row.step_at)
            .fetch_one(&self.state.db)
            .await?;
        if stopped { forget(self.state, self.row).await } else { self.undo().await }
    }

    /// Puts the version and the files back that were there before.
    async fn undo(&self) -> Result<(), ApiError> {
        let server = self.engine.get_server(self.server).await?;
        let mut env: BTreeMap<String, String> =
            server.container.get("environment").and_then(|e| e.as_object()).map(|m| m.iter().filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string()))).collect()).unwrap_or_default();
        if let Some(old) = &self.row.old_app_version {
            env.insert("APP_VERSION".into(), old.clone());
        }
        self.engine.update_server_startup(self.server, None, &env, server.egg, self.row.old_image.as_deref()).await?;
        let Some(backup) = self.row.backup_id else { return self.finish("failed", Some("undo"), None).await };
        match self.engine.restore_backup(&self.short, backup, true).await {
            // Busy: it is being restored already.
            Ok(()) | Err(PanelError::Busy) => self.step("undo").await,
            Err(e @ PanelError::Panel(_)) if self.since_step() < chrono::Duration::hours(2) => Err(Self::panel(e)),
            Err(e) => {
                tracing::error!("The automatic update of {} could not be undone: {e}", self.srv.id);
                self.finish("failed", Some("undo"), None).await
            }
        }
    }

    async fn after_undo(&self) -> Result<(), ApiError> {
        let server = self.engine.get_server(self.server).await?;
        match server.status.as_ref().and_then(|s| s.as_str()) {
            Some(_) if self.since_step() < chrono::Duration::hours(BACKUP_HOURS) => Ok(()),
            Some(_) => self.finish("failed", Some("undo"), None).await,
            None => {
                self.engine.wings_power_action(self.server, "start").await?;
                self.finish("undone", Some("start"), None).await
            }
        }
    }

    /// Whether the app answers over HTTP. Games mostly don't.
    async fn answers(&self) -> bool {
        let Ok(Some((ip, port))) = sqlx::query_as::<_, (String, i32)>("SELECT ip, port FROM service_ports WHERE service_id = $1 AND is_primary LIMIT 1").bind(self.srv.id).fetch_optional(&self.state.db).await else { return false };
        let Ok(client) = reqwest::Client::builder().timeout(Duration::from_secs(10)).redirect(reqwest::redirect::Policy::none()).build() else { return false };
        client.get(format!("http://{ip}:{port}/")).send().await.is_ok_and(|r| !r.status().is_server_error())
    }

    async fn log(&self, action: &str, detail: String) {
        if let Err(e) = record(&self.state.db, Some(self.srv.customer_id), ActorType::System, "VaultScope", "services", action, &self.srv.id.to_string(), &detail).await {
            tracing::warn!("Failed to write activity_log: {e}");
        }
    }

    async fn finish(&self, result: &str, problem: Option<&str>, versions: Option<(&str, &str)>) -> Result<(), ApiError> {
        let (from, to): (Option<String>, Option<String>) = sqlx::query_as(
            "UPDATE service_auto_updates SET step = NULL, looked_at = now(), result = $2, problem = $3, finished_at = now(),
                    from_version = COALESCE($4, from_version), to_version = COALESCE($5, to_version),
                    skip_version = CASE WHEN $2 = 'undone' OR $3 IN ('install', 'undo') THEN COALESCE($5, to_version) ELSE skip_version END
             WHERE service_id = $1 RETURNING from_version, to_version",
        )
        .bind(self.srv.id)
        .bind(result)
        .bind(problem)
        .bind(versions.map(|v| v.0))
        .bind(versions.map(|v| v.1))
        .fetch_one(&self.state.db)
        .await?;
        let (name, from, to) = (&self.srv.name, from.unwrap_or_default(), to.unwrap_or_default());
        let (action, detail) = match result {
            "updated" => ("auto_updated", format!("Updated \"{name}\" automatically from {from} to {to}")),
            "undone" => ("auto_update_undone", format!("Undid the automatic update of \"{name}\" to {to}")),
            _ => ("auto_update_failed", format!("The automatic update of \"{name}\" to {to} failed")),
        };
        self.log(action, detail).await;
        let games = self.srv.ocd_template_slug.as_deref().is_some_and(|s| s.starts_with("game-"));
        let news = news(self.srv.id, name, games, result, problem.unwrap_or_default(), &from, &to);
        if let Err(e) = tell(&self.state.db, self.srv.customer_id, &news, None).await {
            tracing::warn!("Nobody was told about the update of {}: {e}", self.srv.id);
        }
        Ok(())
    }
}

fn news(service: Uuid, name: &str, game: bool, result: &str, problem: &str, from: &str, to: &str) -> News {
    let (en, de) = match (result, problem) {
        ("updated", _) => ((format!("{name} is up to date"), format!("“{name}” was updated from {from} to {to} and is running.")), (format!("{name} ist aktuell"), format!("„{name}“ wurde von {from} auf {to} aktualisiert und läuft."))),
        ("undone", _) => (
            (format!("The update of {name} was undone"), format!("“{name}” didn’t come up with version {to}. It is running {from} again, with the data from just before the update. {to} will not be tried again.")),
            (format!("Das Update von {name} wurde zurückgenommen"), format!("„{name}“ ist mit Version {to} nicht hochgekommen. Es läuft wieder {from} mit den Daten von kurz vor dem Update. {to} wird nicht noch einmal versucht.")),
        ),
        (_, "undo") => (
            (format!("{name} needs your attention"), format!("“{name}” didn’t come up with version {to}, and the backup from before could not be restored. Restore it on the page with its backups, or contact support.")),
            (format!("{name} braucht Ihre Hilfe"), format!("„{name}“ ist mit Version {to} nicht hochgekommen, und das Backup von vorher ließ sich nicht wiederherstellen. Stellen Sie es auf der Seite mit den Backups wieder her oder wenden Sie sich an den Support.")),
        ),
        (_, "install") => (
            (format!("{name} was not updated"), format!("Version {to} could not be installed. “{name}” is still on {from}.")),
            (format!("{name} wurde nicht aktualisiert"), format!("Version {to} ließ sich nicht installieren. „{name}“ ist weiterhin auf {from}.")),
        ),
        _ => (
            (format!("{name} was not updated"), format!("The backup before the update to {to} could not be made in time, so nothing was changed.")),
            (format!("{name} wurde nicht aktualisiert"), format!("Das Backup vor dem Update auf {to} kam nicht rechtzeitig zustande. Darum wurde nichts geändert.")),
        ),
    };
    News {
        event: "update",
        subject: format!("update:{service}:{to}:{result}:{problem}"),
        service: Some(service),
        en,
        de,
        path: format!("/dashboard/{}/{service}?tab={}", if game { "games" } else { "odp" }, if problem == "undo" { "backups" } else { "schedules" }),
    }
}
