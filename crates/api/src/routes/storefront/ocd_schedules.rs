//! Schedules of OCD apps and game servers: restarts, backups and commands at set times.
//!
//! Commands can hold passwords, so API keys need `ocd:manage` even to look.

use axum::extract::{Path, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use vaultscope_connectors::ocd_live::PanelError;
use vaultscope_connectors::ocd_schedules::{Cron, Schedule, SchedulePlan, ScheduleStep};

use super::ocd::require_running_ocd_service;
use super::ocd_backups::managed_server;
use super::ocd_usage::managed_server_id;
use crate::activity::by_customer;
use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::openapi::OkResponse;
use crate::state::AppState;

const MOST_SCHEDULES: usize = 20;
/// As many as the panel allows.
const MOST_STEPS: usize = 10;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_instance_schedules, create_instance_schedule))
        .routes(routes!(change_instance_schedule, delete_instance_schedule))
        .routes(routes!(run_instance_schedule))
}

/// One thing a schedule does.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub(crate) struct Step {
    /// `start`, `stop`, `restart`, `backup` or `command`. Schedules made in the panel can hold `other`.
    action: String,
    /// The console command, for `command`.
    #[serde(default)]
    command: Option<String>,
    /// How many seconds it waits after the step before, up to 900.
    #[serde(default)]
    wait_seconds: i64,
}

/// When it runs, as in cron: `*`, numbers, lists (`1,15`), ranges (`1-5`) and steps (`*/6`).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub(crate) struct Times {
    minute: String,
    hour: String,
    day_of_month: String,
    month: String,
    /// 0 to 7, where 0 and 7 are Sunday.
    day_of_week: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct InstanceSchedule {
    id: i64,
    name: String,
    on: bool,
    /// It is running right now.
    running: bool,
    /// Skipped while the server is off.
    only_when_online: bool,
    times: Times,
    timezone: String,
    steps: Vec<Step>,
    last_at: Option<String>,
    next_at: Option<String>,
}

impl From<Schedule> for InstanceSchedule {
    fn from(s: Schedule) -> Self {
        let Cron { minute, hour, day_of_month, month, day_of_week } = s.plan.cron;
        Self {
            id: s.id,
            name: s.plan.name,
            on: s.plan.on,
            running: s.running,
            only_when_online: s.plan.only_when_online,
            times: Times { minute, hour, day_of_month, month, day_of_week },
            timezone: s.plan.timezone,
            steps: s
                .plan
                .steps
                .into_iter()
                .map(|step| {
                    let (action, command) = match (step.action.as_str(), step.payload.as_str()) {
                        ("power", signal @ ("start" | "stop" | "restart")) => (signal.to_string(), None),
                        ("backup", _) => ("backup".into(), None),
                        ("command", _) => ("command".into(), Some(step.payload)),
                        _ => ("other".into(), None),
                    };
                    Step { action, command, wait_seconds: step.wait_seconds }
                })
                .collect(),
            last_at: s.last_at,
            next_at: s.next_at.filter(|_| s.plan.on),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct InstanceSchedules {
    schedules: Vec<InstanceSchedule>,
    /// How many there can be.
    limit: usize,
    /// Whether this server can keep backups, and so make one by schedule.
    backups: bool,
    /// Why there are none to manage: `own_server`, `not_set_up` or `unreachable`, as for backups.
    unavailable: Option<&'static str>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub(crate) struct SaveSchedule {
    /// Up to 100 characters.
    name: String,
    #[serde(default = "yes")]
    on: bool,
    #[serde(default)]
    only_when_online: bool,
    times: Times,
    /// Such as `Europe/Berlin`, which it is when left out.
    #[serde(default)]
    timezone: Option<String>,
    /// One to ten, in this order.
    steps: Vec<Step>,
}

fn yes() -> bool {
    true
}

/// Checks everything the panel would refuse without a word about why.
fn plan(p: SaveSchedule) -> Result<SchedulePlan, ApiError> {
    let no = |why: &str| ApiError::BadRequest(why.to_string());
    let name = p.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) || name.starts_with("VaultScope ") {
        return Err(no("Give the schedule a name of up to 100 characters in one line."));
    }
    let timezone = p.timezone.map(|z| z.trim().to_string()).filter(|z| !z.is_empty()).unwrap_or_else(|| "Europe/Berlin".into());
    if timezone.len() > 64 || !timezone.bytes().all(|b| b.is_ascii_alphanumeric() || b"/_+-".contains(&b)) {
        return Err(no("This time zone isn't known."));
    }
    let clean = |f: String| f.trim().to_string();
    let cron = Cron {
        minute: clean(p.times.minute),
        hour: clean(p.times.hour),
        day_of_month: clean(p.times.day_of_month),
        month: clean(p.times.month),
        day_of_week: clean(p.times.day_of_week),
    };
    cron.check().map_err(no)?;
    if p.steps.is_empty() || p.steps.len() > MOST_STEPS {
        return Err(no("A schedule has one to ten steps."));
    }
    let steps = p
        .steps
        .into_iter()
        .map(|s| {
            if !(0..=900).contains(&s.wait_seconds) {
                return Err(no("A step can wait up to 15 minutes."));
            }
            let (action, payload) = match s.action.as_str() {
                "start" | "stop" | "restart" => ("power", s.action.clone()),
                "backup" => ("backup", String::new()),
                "command" => {
                    let command = s.command.as_deref().map(str::trim).unwrap_or("").to_string();
                    if command.is_empty() || command.chars().count() > 500 || command.chars().any(char::is_control) {
                        return Err(no("Enter a command of up to 500 characters in one line."));
                    }
                    ("command", command)
                }
                _ => return Err(no("A step can start, stop or restart the server, back it up or send a command.")),
            };
            Ok(ScheduleStep { action: action.into(), payload, wait_seconds: s.wait_seconds })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(SchedulePlan { name, on: p.on, only_when_online: p.only_when_online, cron, timezone, steps })
}

fn explain(e: PanelError, what: &str) -> ApiError {
    match e {
        PanelError::NotConfigured => ApiError::BadRequest("Schedules aren't available for this server yet.".into()),
        PanelError::Refused => {
            tracing::error!("The panel refused the client API key ({what}): it has to belong to an administrator.");
            ApiError::BadRequest("Schedules aren't available right now. Please contact support.".into())
        }
        PanelError::NotFound => ApiError::NotFound("This schedule doesn't exist any more.".into()),
        PanelError::Busy => ApiError::BadRequest(
            "The server is being installed or restored right now. Try again once that is done.".into(),
        ),
        PanelError::TooSoon { .. } => ApiError::BadRequest("That was too often in a short time. Try again in a minute.".into()),
        PanelError::Panel(e) => {
            tracing::warn!("Schedule request failed ({what}): {e}");
            ApiError::Connector(e)
        }
        other => ApiError::Internal(format!("unexpected answer about schedules ({what}): {other}")),
    }
}

/// The schedules of an app or game server, without the nightly backup.
#[utoipa::path(
    get,
    path = "/instances/{id}/schedules",
    tag = "Storefront OCD",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses((status = 200, description = "The schedules and how many there can be", body = InstanceSchedules))
)]
pub(crate) async fn list_instance_schedules(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<InstanceSchedules>, ApiError> {
    let none = |why| Ok(Json(InstanceSchedules { schedules: vec![], limit: MOST_SCHEDULES, backups: false, unavailable: Some(why) }));
    let (srv, _) = require_running_ocd_service(&state.db, id, auth.0.sub).await?;
    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    if managed_server_id(&engine, &srv).is_none() {
        return none("own_server");
    }
    if !engine.can_manage_backups() {
        return none("not_set_up");
    }
    let (engine, srv, server, identifier) = managed_server(&state, auth.0.sub, id).await?;
    let (list, link) = tokio::join!(engine.list_schedules(&identifier), engine.server_link(server));
    match list {
        Ok(list) => Ok(Json(InstanceSchedules {
            schedules: list.into_iter().map(Into::into).collect(),
            limit: MOST_SCHEDULES,
            backups: link.is_ok_and(|l| l.backup_limit > 0),
            unavailable: None,
        })),
        Err(PanelError::Refused) => {
            tracing::error!("The panel refused the client API key: it has to belong to an administrator.");
            none("not_set_up")
        }
        Err(e) => {
            tracing::warn!("Schedules of {} are not available: {e}", srv.id);
            none("unreachable")
        }
    }
}

/// Backups by schedule need a place to go.
async fn check_backup(engine: &vaultscope_connectors::ocd_engine::OcdEngine, server: i64, plan: &SchedulePlan) -> Result<(), ApiError> {
    if plan.steps.iter().any(|s| s.action == "backup") && engine.server_link(server).await?.backup_limit == 0 {
        return Err(ApiError::BadRequest("This server can't keep backups yet. Please contact support.".into()));
    }
    Ok(())
}

#[utoipa::path(
    post,
    path = "/instances/{id}/schedules",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = SaveSchedule,
    responses(
        (status = 200, description = "The schedule is made", body = OkResponse),
        (status = 400, description = "Something about it is wrong", body = crate::openapi::ErrorResponse)
    )
)]
pub(crate) async fn create_instance_schedule(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<SaveSchedule>,
) -> Result<Json<OkResponse>, ApiError> {
    let plan = plan(payload)?;
    check_zone(&state, &plan).await?;
    let (engine, srv, server, identifier) = managed_server(&state, auth.0.sub, id).await?;
    check_backup(&engine, server, &plan).await?;
    if engine.list_schedules(&identifier).await.map_err(|e| explain(e, "count"))?.len() >= MOST_SCHEDULES {
        return Err(ApiError::BadRequest("This server has as many schedules as it can have. Delete one first.".into()));
    }
    engine.create_schedule(&identifier, &plan).await.map_err(|e| explain(e, "create"))?;
    by_customer(&state, &auth.0, "services", "schedule_created", srv.id, format!("Created the schedule \"{}\" of \"{}\"", plan.name, srv.name));
    Ok(Json(OkResponse { ok: true }))
}

/// The panel takes any text as a time zone and then breaks on it, so it is looked up here first.
async fn check_zone(state: &AppState, plan: &SchedulePlan) -> Result<(), ApiError> {
    let known: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_timezone_names WHERE name = $1)")
        .bind(&plan.timezone)
        .fetch_one(&state.db)
        .await?;
    if known { Ok(()) } else { Err(ApiError::BadRequest("This time zone isn't known.".into())) }
}

/// The schedule with this ID, but only if it belongs to this server and is not the nightly backup.
async fn find(engine: &vaultscope_connectors::ocd_engine::OcdEngine, identifier: &str, schedule: i64) -> Result<Schedule, ApiError> {
    let all = engine.list_schedules(identifier).await.map_err(|e| explain(e, "find"))?;
    all.into_iter().find(|s| s.id == schedule).ok_or_else(|| explain(PanelError::NotFound, "find"))
}

/// Changes a schedule. Its ID can be another one afterwards.
#[utoipa::path(
    put,
    path = "/instances/{id}/schedules/{schedule}",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID"), ("schedule" = i64, Path, description = "Schedule ID")),
    request_body = SaveSchedule,
    responses(
        (status = 200, description = "The schedule is changed", body = OkResponse),
        (status = 404, description = "There is no such schedule", body = crate::openapi::ErrorResponse)
    )
)]
pub(crate) async fn change_instance_schedule(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path((id, schedule)): Path<(Uuid, i64)>,
    Json(payload): Json<SaveSchedule>,
) -> Result<Json<OkResponse>, ApiError> {
    let plan = plan(payload)?;
    check_zone(&state, &plan).await?;
    let (engine, srv, server, identifier) = managed_server(&state, auth.0.sub, id).await?;
    let old = find(&engine, &identifier, schedule).await?;
    check_backup(&engine, server, &plan).await?;
    engine.change_schedule(&identifier, &old, &plan).await.map_err(|e| explain(e, "change"))?;
    by_customer(&state, &auth.0, "services", "schedule_changed", srv.id, format!("Changed the schedule \"{}\" of \"{}\"", plan.name, srv.name));
    Ok(Json(OkResponse { ok: true }))
}

#[utoipa::path(
    delete,
    path = "/instances/{id}/schedules/{schedule}",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID"), ("schedule" = i64, Path, description = "Schedule ID")),
    responses((status = 200, description = "The schedule is deleted", body = OkResponse))
)]
pub(crate) async fn delete_instance_schedule(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path((id, schedule)): Path<(Uuid, i64)>,
) -> Result<Json<OkResponse>, ApiError> {
    let (engine, srv, _, identifier) = managed_server(&state, auth.0.sub, id).await?;
    let old = find(&engine, &identifier, schedule).await?;
    engine.delete_schedule(&identifier, schedule).await.map_err(|e| explain(e, "delete"))?;
    by_customer(&state, &auth.0, "services", "schedule_deleted", srv.id, format!("Deleted the schedule \"{}\" of \"{}\"", old.plan.name, srv.name));
    Ok(Json(OkResponse { ok: true }))
}

/// Runs a schedule once, now, also when it is switched off.
#[utoipa::path(
    post,
    path = "/instances/{id}/schedules/{schedule}/run",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID"), ("schedule" = i64, Path, description = "Schedule ID")),
    responses((status = 200, description = "It is running", body = OkResponse))
)]
pub(crate) async fn run_instance_schedule(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path((id, schedule)): Path<(Uuid, i64)>,
) -> Result<Json<OkResponse>, ApiError> {
    let (engine, srv, _, identifier) = managed_server(&state, auth.0.sub, id).await?;
    let old = find(&engine, &identifier, schedule).await?;
    engine.run_schedule(&identifier, schedule).await.map_err(|e| explain(e, "run"))?;
    by_customer(&state, &auth.0, "services", "schedule_run", srv.id, format!("Ran the schedule \"{}\" of \"{}\"", old.plan.name, srv.name));
    Ok(Json(OkResponse { ok: true }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn made(change: impl FnOnce(&mut serde_json::Value)) -> Result<SchedulePlan, String> {
        let mut v = json!({
            "name": " Restart ", "times": { "minute": "0", "hour": "4", "day_of_month": "*", "month": "*", "day_of_week": "*" },
            "steps": [{ "action": "command", "command": "say Restart in 5 minutes" }, { "action": "restart", "wait_seconds": 300 }]
        });
        change(&mut v);
        plan(serde_json::from_value(v).unwrap()).map_err(|e| format!("{e:?}"))
    }

    #[test]
    fn a_schedule_is_checked_before_the_panel_sees_it() {
        let good = made(|_| {}).unwrap();
        assert_eq!((good.name.as_str(), good.timezone.as_str(), good.on), ("Restart", "Europe/Berlin", true));
        assert_eq!((good.steps[1].action.as_str(), good.steps[1].payload.as_str(), good.steps[1].wait_seconds), ("power", "restart", 300));
        for (what, bad) in [
            ("no name", made(|v| v["name"] = json!("  "))),
            ("a name of ours", made(|v| v["name"] = json!("VaultScope daily backup"))),
            ("two lines", made(|v| v["name"] = json!("a\nb"))),
            ("every minute", made(|v| v["times"]["minute"] = json!("*"))),
            ("no steps", made(|v| v["steps"] = json!([]))),
            ("eleven steps", made(|v| v["steps"] = json!(vec![json!({ "action": "restart" }); 11]))),
            ("kill", made(|v| v["steps"][1]["action"] = json!("kill"))),
            ("no command", made(|v| v["steps"][0]["command"] = json!(" "))),
            ("two commands in one", made(|v| v["steps"][0]["command"] = json!("say hi\nstop"))),
            ("a long wait", made(|v| v["steps"][1]["wait_seconds"] = json!(901))),
            ("no time zone", made(|v| v["timezone"] = json!("'; drop"))),
        ] {
            assert!(bad.is_err(), "{what}");
        }
    }
}
