//! A customer's VPS or dedicated server: how it is doing, and everything beyond starting and
//! stopping it (that is in `services.rs`). What a server can't do is left out of `can`, so the
//! dashboard never offers it.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::header;
use axum::response::IntoResponse;
use axum::Json;
use chrono::{DateTime, Datelike, Months, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use vaultscope_common::types::PowerAction;
use vaultscope_connectors::hetzner_cloud::HetznerCloud;
use vaultscope_connectors::hetzner_live::{error_code, Address, Choice, CloudPoint, CloudServer, Snapshot};
use vaultscope_connectors::hetzner_robot::{in_network, HetznerRobot, RobotServer};
use vaultscope_connectors::{ConnectorError, ConnectorResult, ProvisioningProvider};
use vaultscope_db::models::{JobStatus, Service, ServiceStatus};

use super::services::get_service_provider;
use crate::activity::by_customer;
use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::maybe::Maybe;
use crate::openapi::{ErrorResponse, OkResponse};
use crate::servers::{self, Kept, Machine};
use crate::state::AppState;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_server))
        .routes(routes!(get_server_usage))
        .routes(routes!(get_server_traffic))
        .routes(routes!(get_server_images))
        .routes(routes!(set_server_iso))
        .routes(routes!(set_reverse_dns))
        .routes(routes!(start_rescue, end_rescue))
        .routes(routes!(new_root_password))
        .routes(routes!(get_remote_access))
        .routes(routes!(list_snapshots, create_snapshot))
        .routes(routes!(delete_snapshot))
        .routes(routes!(restore_snapshot))
}

// ── What a server looks like ────────────────────────────────────────────────

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ServerName {
    address: String,
    /// The name this address leads back to.
    name: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ServerAddress {
    /// One address, or a whole network such as `2001:db8:12:34::/64`.
    address: String,
    names: Vec<ServerName>,
}

impl From<Address> for ServerAddress {
    fn from(a: Address) -> Self {
        let names = a.names.into_iter().map(|n| ServerName { address: n.ip, name: n.name }).collect();
        Self { address: a.ip, names }
    }
}

/// Since the start of the month.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ServerTraffic {
    received_bytes: i64,
    sent_bytes: i64,
    /// What the plan includes. Only what is sent counts. `null` = not limited, or not known.
    included_bytes: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ServerTask {
    /// `start`, `stop`, `restart`, `kill` or `reinstall`.
    what: String,
    /// `waiting`, `running`, `done` or `failed`.
    state: &'static str,
    at: DateTime<Utc>,
    #[serde(skip)]
    done_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Default, Serialize, ToSchema)]
pub(crate) struct ServerView {
    /// `running`, `off`, `starting`, `stopping`, `installing`, `moving`, or `unknown` if it can't tell.
    state: &'static str,
    /// It was started into the rescue system, or will be at its next start.
    rescue: bool,
    /// The ISO image in its drive.
    iso: Option<String>,
    /// The operating system it was installed with.
    system: Option<String>,
    cores: Option<f64>,
    memory_bytes: Option<i64>,
    disk_bytes: Option<i64>,
    city: Option<String>,
    /// Two letters, such as `DE`.
    country: Option<String>,
    addresses: Vec<ServerAddress>,
    traffic: Option<ServerTraffic>,
    /// What can be done with it here: `start`, `stop`, `restart`, `kill`, `console`, `reinstall`, `rescue`,
    /// `root_password`, `reverse_dns`, `iso`, `usage`, `traffic`, `snapshots`, `remote_access`, `firewall`.
    can: Vec<&'static str>,
    /// The last thing that was asked of it in the past half hour.
    task: Option<ServerTask>,
    /// Why there are no figures: `not_connected` (nobody can look after it by program) or `unreachable` (try again).
    unavailable: Option<&'static str>,
}

const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

/// Started into the rescue system from here. A server that has started into it no longer says so itself.
static RESCUED: Kept<()> = Kept::new();
const RESCUE_LASTS: Duration = Duration::from_secs(24 * 3600);

/// A restart ends the rescue system.
pub(crate) fn rescue_is_over(service: Uuid) {
    RESCUED.forget(&service.to_string());
}

fn in_rescue(service: Uuid) -> bool {
    RESCUED.newer_than(&service.to_string(), RESCUE_LASTS).is_some()
}

fn known(text: String) -> Option<String> {
    Some(text).filter(|t| !t.is_empty())
}

fn cloud_view(service: &Service, s: CloudServer, snapshots: i64) -> ServerView {
    let state = match s.status.as_str() {
        "running" => "running",
        "off" => "off",
        "starting" => "starting",
        "stopping" => "stopping",
        "initializing" | "rebuilding" => "installing",
        "migrating" => "moving",
        _ => "unknown",
    };
    let mut can = match state {
        "running" => vec!["stop", "restart", "kill", "console", "root_password"],
        "off" => vec!["start"],
        "unknown" => vec!["start", "stop", "restart", "kill", "console"],
        _ => vec!["console"],
    };
    can.extend(["reinstall", "rescue", "reverse_dns", "iso", "usage", "firewall"]);
    if snapshots > 0 {
        can.push("snapshots");
    }
    let bytes = |gb: f64| Some((gb * GIB) as i64).filter(|b| *b > 0);
    ServerView {
        state,
        rescue: s.rescue || in_rescue(service.id),
        iso: s.iso,
        system: s.system,
        cores: Some(s.cores).filter(|c| *c > 0.0),
        memory_bytes: bytes(s.memory_gb),
        disk_bytes: bytes(s.disk_gb),
        city: known(s.city),
        country: known(s.country),
        addresses: s.addresses.into_iter().map(Into::into).collect(),
        traffic: s.traffic_out.map(|sent| ServerTraffic {
            received_bytes: s.traffic_in.unwrap_or(0),
            sent_bytes: sent,
            included_bytes: s.traffic_included.filter(|b| *b > 0),
        }),
        can,
        ..Default::default()
    }
}

fn robot_view(service: &Service, s: RobotServer) -> ServerView {
    let has = |kind: &str| s.resets.iter().any(|r| r == kind);
    let mut can = Vec::new();
    if has("hw") {
        can.extend(["restart", "reinstall"]);
        // Where Ctrl+Alt+Del works, that is the restart, and the reset button is for emergencies.
        if has("sw") {
            can.push("kill");
        }
        if s.can_rescue {
            can.push("rescue");
        }
    }
    // The power button switches a server off that runs and on if it doesn't, so it is only
    // offered where we can tell.
    if has("power") {
        match s.running {
            Some(true) => can.push("stop"),
            Some(false) => can.push("start"),
            None => {}
        }
    }
    can.extend(["reverse_dns", "traffic", "firewall"]);
    ServerView {
        state: match s.running {
            Some(true) => "running",
            Some(false) => "off",
            None => "unknown",
        },
        rescue: s.rescue || in_rescue(service.id),
        city: known(s.city),
        country: known(s.country),
        addresses: s.addresses.into_iter().map(Into::into).collect(),
        can,
        ..Default::default()
    }
}

// ── Finding the server, and saying what went wrong ──────────────────────────

pub(super) fn explain(e: ConnectorError, what: &str) -> ApiError {
    let sentence = match error_code(&e).as_deref() {
        // Hetzner's own words, first those of the cloud, then those of Robot.
        Some("locked" | "conflict" | "server_error" | "resource_in_use" | "RESET_MANUAL_ACTIVE" | "BOOT_ALREADY_ENABLED" | "FIREWALL_IN_PROCESS") => {
            "Something is still being done to this server. Try again in a minute."
        }
        Some("server_not_stopped") => "Stop the server first.",
        Some("server_already_attached" | "server_not_running" | "RESET_NOT_AVAILABLE") => "That isn't possible in the state the server is in.",
        Some("rate_limit_exceeded") => "That was too often in a short time. Try again in a few minutes.",
        Some("resource_limit_exceeded") => "That isn't possible right now. Please write to support.",
        Some("invalid_input" | "INVALID_INPUT") => "The data center didn't accept that. Check what you entered.",
        _ => match e {
            ConnectorError::RateLimited => "That was too often in a short time. Try again in a few minutes.",
            ConnectorError::NotFound(_) => {
                tracing::warn!("{what}: not found: {e}");
                return ApiError::NotFound("The data center doesn't know this any more. Please write to support.".into());
            }
            e => {
                tracing::warn!("{what} failed: {e}");
                return ApiError::Connector(e);
            }
        },
    };
    tracing::info!("{what} was refused by the provider");
    ApiError::BadRequest(sentence.into())
}

async fn own_service(state: &AppState, customer: Uuid, id: Uuid) -> Result<Service, ApiError> {
    sqlx::query_as("SELECT * FROM services WHERE id = $1 AND customer_id = $2")
        .bind(id)
        .bind(customer)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("service not found".into()))
}

fn is_server(provider: &str) -> bool {
    matches!(provider, "hetzner_cloud" | "hetzner_robot" | "reliablesite")
}

/// The customer's own server, ready to be worked on.
pub(super) async fn running_server(state: &AppState, auth: &AuthCustomer, id: Uuid) -> Result<(Service, Machine), ApiError> {
    let service = own_service(state, auth.0.sub, id).await?;
    let provider = get_service_provider(&state.db, &service).await;
    if !is_server(&provider) {
        return Err(ApiError::BadRequest("This only works for VPS and dedicated servers.".into()));
    }
    if service.status != ServiceStatus::Running {
        return Err(ApiError::BadRequest("The server isn't active right now.".into()));
    }
    let machine = servers::machine(state, &provider, &service);
    Ok((service, machine))
}

pub(super) fn only_by_hand() -> ApiError {
    ApiError::BadRequest("This can't be done from here for this server. Write to support and we'll do it for you.".into())
}

/// For what only cloud servers have.
async fn running_cloud_server(state: &AppState, auth: &AuthCustomer, id: Uuid) -> Result<(Service, HetznerCloud), ApiError> {
    match running_server(state, auth, id).await? {
        (service, Machine::Cloud(api)) => Ok((service, api)),
        _ => Err(only_by_hand()),
    }
}

pub(super) fn resource(service: &Service) -> &str {
    service.provider_resource_id.trim()
}

fn log(state: &AppState, auth: &AuthCustomer, service: &Service, action: &str, detail: String) {
    by_customer(state, &auth.0, "services", action, service.id, detail);
}

/// A password goes to the person who asked for it, and into no cache on the way.
fn secret<T: Serialize>(body: T) -> impl IntoResponse {
    ([(header::CACHE_CONTROL, "no-store")], Json(body))
}

// ── Looking at it ───────────────────────────────────────────────────────────

async fn last_task(state: &AppState, service: Uuid) -> Result<Option<ServerTask>, ApiError> {
    type Row = (String, Option<String>, JobStatus, DateTime<Utc>, Option<DateTime<Utc>>);
    let row: Option<Row> = sqlx::query_as(
        "SELECT task, request_payload ->> 'action', status, created_at, completed_at FROM jobs
         WHERE service_id = $1 AND task IN ('power_action', 'reinstall') AND created_at > now() - interval '30 minutes'
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(service)
    .fetch_optional(&state.db)
    .await?;
    Ok(row.and_then(|(task, action, status, at, done_at)| {
        let what = match action.as_deref() {
            Some("reset") => "kill".to_string(),
            Some(action) if task == "power_action" => action.to_string(),
            _ => task,
        };
        let state = match status {
            JobStatus::Queued => "waiting",
            JobStatus::InProgress => "running",
            JobStatus::Completed => "done",
            JobStatus::Failed => "failed",
            JobStatus::Cancelled => return None,
        };
        Some(ServerTask { what, state, at, done_at })
    }))
}

/// A data center says "done" as soon as it has pressed the button. Until the server has reacted,
/// its old state would look as if nothing had happened.
fn on_its_way(task: Option<&ServerTask>, status: &str) -> Option<&'static str> {
    let task = task.filter(|t| t.state == "done" && t.done_at.is_some_and(|at| Utc::now() - at < chrono::Duration::seconds(60)))?;
    match (task.what.as_str(), status) {
        ("start", "off") => Some("starting"),
        ("stop", "running") => Some("stopping"),
        _ => None,
    }
}

/// How many snapshots a VPS may have. Hetzner charges for them, so there are none until staff
/// allows them.
async fn snapshot_limit(state: &AppState) -> i64 {
    let value: Option<serde_json::Value> = sqlx::query_scalar("SELECT value FROM settings WHERE key = 'vps_snapshot_limit'")
        .fetch_optional(&state.db)
        .await
        .unwrap_or_default();
    value
        .and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok())))
        .unwrap_or(0)
        .clamp(0, 10)
}

/// A VPS or dedicated server: what it is doing right now, its addresses, and what can be done with it.
#[utoipa::path(
    get,
    path = "/{id}/server",
    tag = "Storefront Servers",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "The server", body = ServerView),
        (status = 400, description = "Not a VPS or dedicated server", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_server(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<ServerView>, ApiError> {
    let service = own_service(&state, auth.0.sub, id).await?;
    let provider = get_service_provider(&state.db, &service).await;
    if !is_server(&provider) {
        return Err(ApiError::BadRequest("This only works for VPS and dedicated servers.".into()));
    }
    let nothing = |unavailable| ServerView { state: "unknown", unavailable: Some(unavailable), ..Default::default() };
    let failed = |e: ConnectorError| {
        tracing::warn!("server of service {id} can't be read: {e}");
        nothing(if matches!(e, ConnectorError::NotFound(_) | ConnectorError::BadConfig) { "not_connected" } else { "unreachable" })
    };
    // First this: whatever is done by now is in the answer that follows.
    let task = last_task(&state, id).await?;
    let mut view = match servers::machine(&state, &provider, &service) {
        Machine::Cloud(api) => match servers::cloud_server(&api, &service).await {
            Ok(mut server) => {
                if let Some(status) = on_its_way(task.as_ref(), &server.status) {
                    server.status = status.to_string();
                }
                cloud_view(&service, server, snapshot_limit(&state).await)
            }
            Err(e) => failed(e),
        },
        Machine::Robot(api) => match servers::robot_server(&api, &service).await {
            Ok(server) => robot_view(&service, server),
            Err(e) => failed(e),
        },
        Machine::Elsewhere => nothing("not_connected"),
    };
    if service.status != ServiceStatus::Running {
        view.can.clear();
    } else if servers::remote_access(&state, id).await?.is_some() {
        view.can.push("remote_access");
    }
    if task.as_ref().is_some_and(|t| matches!(t.state, "waiting" | "running")) {
        // The next one to ask must not get what was true before.
        servers::touched(&service);
    }
    view.task = task;
    Ok(Json(view))
}

#[derive(Deserialize, IntoParams)]
pub(crate) struct UsageQuery {
    /// `hour`, `day` (default), `week` or `month`.
    range: Option<String>,
}

/// An average over the time up to the next point. `null` = not measured.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub(crate) struct ServerPoint {
    at: DateTime<Utc>,
    /// Of all cores together: 100 = the whole server.
    cpu_percent: Option<f64>,
    /// Bytes per second, like everything below.
    disk_read: Option<f64>,
    disk_write: Option<f64>,
    network_received: Option<f64>,
    network_sent: Option<f64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ServerUsage {
    range: &'static str,
    step_seconds: u32,
    points: Vec<ServerPoint>,
}

/// CPU, disk and network of a VPS. How full its memory is can only be seen inside the server.
#[utoipa::path(
    get,
    path = "/{id}/server/usage",
    tag = "Storefront Servers",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID"), UsageQuery),
    responses(
        (status = 200, description = "Averages, oldest first", body = ServerUsage),
        (status = 400, description = "Not measured for this server", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_server_usage(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(query): Query<UsageQuery>,
) -> Result<Json<ServerUsage>, ApiError> {
    let (range, hours, step_seconds, fresh_seconds) = match query.range.as_deref().unwrap_or("day") {
        "hour" => ("hour", 1, 60, 30),
        "day" => ("day", 24, 600, 120),
        "week" => ("week", 7 * 24, 3600, 600),
        "month" => ("month", 30 * 24, 4 * 3600, 1800),
        _ => return Err(ApiError::BadRequest("range must be hour, day, week or month".into())),
    };
    let (service, api) = running_cloud_server(&state, &auth, id).await?;
    type Points = Arc<Vec<(DateTime<Utc>, CloudPoint)>>;
    static USAGE: Kept<Points> = Kept::new();
    let key = format!("{}|{}|{range}", api.base_url(), resource(&service));
    let now = Utc::now();
    let ask = async { api.metrics(resource(&service), now - chrono::Duration::hours(hours), now, step_seconds).await.map(Arc::new) };
    let points = USAGE
        .or_ask(&key, Duration::from_secs(fresh_seconds), Duration::from_secs(3600), ask)
        .await
        .map_err(|e| explain(e, "server usage"))?;
    let cores = servers::cloud_server(&api, &service).await.map(|s| s.cores).unwrap_or(1.0).max(1.0);
    let round = |n: f64| (n * 10.0).round() / 10.0;
    let points = points
        .iter()
        .map(|(at, p)| ServerPoint {
            at: *at,
            cpu_percent: p.cpu_percent.map(|c| round((c / cores).min(100.0))),
            disk_read: p.disk_read.map(round),
            disk_write: p.disk_write.map(round),
            network_received: p.network_in.map(round),
            network_sent: p.network_out.map(round),
        })
        .collect();
    Ok(Json(ServerUsage { range, step_seconds, points }))
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub(crate) struct TrafficDay {
    day: NaiveDate,
    received_bytes: i64,
    sent_bytes: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct TrafficDays {
    /// This month and the one before, oldest first. A day is there once it is over.
    days: Vec<TrafficDay>,
}

/// What a dedicated server sent and received, day by day.
#[utoipa::path(
    get,
    path = "/{id}/server/traffic",
    tag = "Storefront Servers",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "Traffic by day", body = TrafficDays),
        (status = 400, description = "Not counted for this server", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_server_traffic(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<TrafficDays>, ApiError> {
    let (service, machine) = running_server(&state, &auth, id).await?;
    let Machine::Robot(api) = machine else { return Err(only_by_hand()) };
    let server = servers::robot_server(&api, &service).await.map_err(|e| explain(e, "server traffic"))?;
    static MONTHS: Kept<Arc<Vec<TrafficDay>>> = Kept::new();
    let today = Utc::now().date_naive();
    let mut days = Vec::new();
    for month in [today.checked_sub_months(Months::new(1)).unwrap_or(today), today] {
        let key = format!("{}|{}|{}-{}", api.base_url(), resource(&service), month.year(), month.month());
        let ask = async { month_of_traffic(&api, &server, month).await.map(Arc::new) };
        let hour = Duration::from_secs(3600);
        let found = MONTHS.or_ask(&key, hour, 12 * hour, ask).await.map_err(|e| explain(e, "server traffic"))?;
        days.extend(found.iter().cloned());
    }
    Ok(Json(TrafficDays { days }))
}

async fn month_of_traffic(api: &HetznerRobot, server: &RobotServer, month: NaiveDate) -> ConnectorResult<Vec<TrafficDay>> {
    let bytes = |gb: f64| (gb.max(0.0) * 1e9) as i64;
    let days = api.traffic(server, month.year(), month.month()).await?;
    Ok(days
        .into_iter()
        .filter_map(|d| {
            let day = NaiveDate::from_ymd_opt(month.year(), month.month(), d.day)?;
            Some(TrafficDay { day, received_bytes: bytes(d.received_gb), sent_bytes: bytes(d.sent_gb) })
        })
        .collect())
}

// ── Systems and ISO images ──────────────────────────────────────────────────

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ServerImage {
    /// What `POST /{id}/reinstall` takes as `os`, and `PUT /{id}/server/iso` as `iso`.
    id: String,
    name: String,
}

fn images(choices: &[Choice]) -> Vec<ServerImage> {
    choices.iter().map(|c| ServerImage { id: c.id.clone(), name: c.name.clone() }).collect()
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ServerImages {
    /// Operating systems it can be installed with.
    systems: Vec<ServerImage>,
    /// ISO images that can go into its drive.
    isos: Vec<ServerImage>,
}

/// The operating systems this server can be installed with.
pub(crate) async fn installable(machine: &Machine, service: &Service) -> Result<Arc<Vec<Choice>>, ApiError> {
    let found = match machine {
        Machine::Cloud(api) => {
            let server = servers::cloud_server(api, service).await.map_err(|e| explain(e, "server images"))?;
            servers::cloud_systems(api, &server.architecture).await
        }
        Machine::Robot(api) => servers::robot_systems(api, resource(service)).await,
        Machine::Elsewhere => return Err(only_by_hand()),
    };
    found.map_err(|e| explain(e, "server images"))
}

/// What a server can be installed with, and the ISO images for its drive.
#[utoipa::path(
    get,
    path = "/{id}/server/images",
    tag = "Storefront Servers",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "Systems and ISO images", body = ServerImages),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_server_images(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<ServerImages>, ApiError> {
    let (service, machine) = running_server(&state, &auth, id).await?;
    let systems = images(&installable(&machine, &service).await?);
    let isos = match &machine {
        Machine::Cloud(api) => {
            let server = servers::cloud_server(api, &service).await.map_err(|e| explain(e, "server images"))?;
            images(&servers::cloud_isos(api, &server.architecture).await.map_err(|e| explain(e, "ISO images"))?)
        }
        _ => Vec::new(),
    };
    Ok(Json(ServerImages { systems, isos }))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct IsoChoice {
    /// An `id` from the list of ISO images. `null` empties the drive.
    iso: Option<String>,
}

/// Puts an ISO image into the drive of a VPS, or takes it out. The server starts from it at its next restart.
#[utoipa::path(
    put,
    path = "/{id}/server/iso",
    tag = "Storefront Servers",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = IsoChoice,
    responses(
        (status = 200, description = "Done", body = OkResponse),
        (status = 400, description = "Unknown image, or the server is busy", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn set_server_iso(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<IsoChoice>,
) -> Result<Json<OkResponse>, ApiError> {
    let (service, api) = running_cloud_server(&state, &auth, id).await?;
    let wanted = payload.iso.as_deref().map(str::trim).filter(|i| !i.is_empty());
    let chosen = match wanted {
        Some(iso) => {
            let server = servers::cloud_server(&api, &service).await.map_err(|e| explain(e, "ISO images"))?;
            let isos = servers::cloud_isos(&api, &server.architecture).await.map_err(|e| explain(e, "ISO images"))?;
            Some(isos.iter().find(|i| i.id == iso).cloned().ok_or_else(|| ApiError::BadRequest("This ISO image isn't available.".into()))?)
        }
        None => None,
    };
    api.set_iso(resource(&service), chosen.as_ref().map(|i| i.id.as_str())).await.map_err(|e| explain(e, "ISO"))?;
    servers::touched(&service);
    match chosen {
        Some(iso) => log(&state, &auth, &service, "iso_inserted", format!("Put \"{}\" into the drive of \"{}\"", iso.name, service.name)),
        None => log(&state, &auth, &service, "iso_removed", format!("Emptied the drive of \"{}\"", service.name)),
    }
    Ok(Json(OkResponse { ok: true }))
}

// ── Reverse DNS ─────────────────────────────────────────────────────────────

#[derive(Deserialize, ToSchema)]
pub(crate) struct ReverseDns {
    /// One of the server's addresses, or an address inside one of its networks.
    address: String,
    /// The name it should lead back to, such as `mail.example.com`. `null` = the data center's own name.
    name: Option<String>,
}

/// A full name such as `mail.example.com`, the way the DNS writes it.
fn host_name(raw: &str) -> Option<String> {
    let name = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    let top = name.rsplit('.').next().unwrap_or("");
    let ok = name.len() <= 253 && name.contains('.') && name.split('.').all(label) && !top.bytes().all(|b| b.is_ascii_digit());
    ok.then_some(name)
}

/// Sets the name that an address of the server leads back to. Mail servers look at it.
#[utoipa::path(
    put,
    path = "/{id}/server/reverse-dns",
    tag = "Storefront Servers",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = ReverseDns,
    responses(
        (status = 200, description = "Done", body = OkResponse),
        (status = 400, description = "Not an address of this server, or not a name", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn set_reverse_dns(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<ReverseDns>,
) -> Result<Json<OkResponse>, ApiError> {
    let address: std::net::IpAddr = payload
        .address
        .trim()
        .parse()
        .map_err(|_| ApiError::BadRequest("Enter a single address, without a network size.".into()))?;
    let address = address.to_string();
    let name = match payload.name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
        Some(raw) => Some(host_name(raw).ok_or_else(|| ApiError::BadRequest("Enter a full name, such as mail.example.com.".into()))?),
        None => None,
    };
    let (service, machine) = running_server(&state, &auth, id).await?;
    let belongs = |own: &[Address]| own.iter().any(|a| in_network(&address, &a.ip));
    let foreign = || ApiError::BadRequest("This address doesn't belong to this server.".into());
    let done = match &machine {
        Machine::Cloud(api) => {
            let server = servers::cloud_server(api, &service).await.map_err(|e| explain(e, "reverse DNS"))?;
            if !belongs(&server.addresses) {
                return Err(foreign());
            }
            api.set_reverse_name(resource(&service), &address, name.as_deref()).await
        }
        Machine::Robot(api) => {
            let server = servers::robot_server(api, &service).await.map_err(|e| explain(e, "reverse DNS"))?;
            if !belongs(&server.addresses) {
                return Err(foreign());
            }
            api.set_reverse_name(&address, name.as_deref()).await
        }
        Machine::Elsewhere => return Err(only_by_hand()),
    };
    done.map_err(|e| explain(e, "reverse DNS"))?;
    servers::touched(&service);
    let detail = match &name {
        Some(name) => format!("{address} of \"{}\" leads back to {name}", service.name),
        None => format!("{address} of \"{}\" has no name of its own any more", service.name),
    };
    log(&state, &auth, &service, "reverse_dns_changed", detail);
    Ok(Json(OkResponse { ok: true }))
}

// ── Getting in when nothing else works ──────────────────────────────────────

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ServerLogin {
    username: &'static str,
    /// Missing where only the chosen SSH keys open it.
    password: Option<String>,
}

#[derive(Debug, Default, Deserialize, ToSchema)]
pub(crate) struct RescueKeys {
    /// Saved SSH keys that open the rescue system. A dedicated server then has no password for it.
    #[serde(default)]
    ssh_key_ids: Vec<Uuid>,
}

/// Restarts a server into the rescue system, a small Linux that runs from memory. The installed
/// system isn't touched, and starts again with the next restart.
#[utoipa::path(
    post,
    path = "/{id}/server/rescue",
    tag = "Storefront Servers",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = Option<RescueKeys>,
    responses(
        (status = 200, description = "Login of the rescue system. It is shown once.", body = ServerLogin),
        (status = 400, description = "The server is busy or has no rescue system", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn start_rescue(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Maybe(payload): Maybe<RescueKeys>,
) -> Result<impl IntoResponse, ApiError> {
    let (service, machine) = running_server(&state, &auth, id).await?;
    let ids = payload.map(|p| p.ssh_key_ids).unwrap_or_default();
    let keys = super::ssh_keys::chosen_keys(&state, auth.0.sub, &ids).await?;
    let password = match &machine {
        Machine::Cloud(api) => api.start_rescue(resource(&service), &keys).await.map(Some),
        Machine::Robot(api) => api.start_rescue(resource(&service), &keys).await,
        Machine::Elsewhere => return Err(only_by_hand()),
    }
    .map_err(|e| explain(e, "rescue system"))?;
    servers::touched(&service);
    RESCUED.keep(&id.to_string(), ());
    log(&state, &auth, &service, "rescue_started", format!("Started \"{}\" into the rescue system", service.name));
    Ok(secret(ServerLogin { username: "root", password }))
}

/// Restarts a server from the rescue system into its installed system.
#[utoipa::path(
    delete,
    path = "/{id}/server/rescue",
    tag = "Storefront Servers",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "The server restarts", body = OkResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn end_rescue(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<OkResponse>, ApiError> {
    let (service, machine) = running_server(&state, &auth, id).await?;
    let server = resource(&service);
    let restarted = match &machine {
        Machine::Cloud(api) => leave_cloud_rescue(api, server).await,
        Machine::Robot(api) => match api.server(server).await {
            Ok(s) if s.rescue => match api.stop_rescue(server).await {
                Ok(()) => api.reset(server, "hw").await,
                Err(e) => Err(e),
            },
            Ok(_) => api.reset(server, "hw").await,
            Err(e) => Err(e),
        },
        Machine::Elsewhere => return Err(only_by_hand()),
    };
    restarted.map_err(|e| explain(e, "rescue system"))?;
    servers::touched(&service);
    rescue_is_over(id);
    log(&state, &auth, &service, "rescue_ended", format!("Restarted \"{}\" into its own system", service.name));
    Ok(Json(OkResponse { ok: true }))
}

async fn leave_cloud_rescue(api: &HetznerCloud, server: &str) -> ConnectorResult<()> {
    let now = api.server(server).await?;
    if now.rescue {
        api.stop_rescue(server).await?;
    }
    let action = if now.status == "off" { PowerAction::Start } else { PowerAction::Reset };
    api.power_action(server, action).await
}

/// Gives the user `root` of a VPS a new password.
#[utoipa::path(
    post,
    path = "/{id}/server/root-password",
    tag = "Storefront Servers",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "The new password", body = ServerLogin),
        (status = 400, description = "The server isn't running or is busy", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn new_root_password(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    let (service, api) = running_cloud_server(&state, &auth, id).await?;
    if api.server(resource(&service)).await.map_err(|e| explain(e, "root password"))?.status != "running" {
        return Err(ApiError::BadRequest("Start the server first.".into()));
    }
    let password = api.new_root_password(resource(&service)).await.map_err(|e| explain(e, "root password"))?;
    servers::store_password(&state, id, &password).await?;
    servers::touched(&service);
    log(&state, &auth, &service, "root_password_changed", format!("Made a new root password for \"{}\"", service.name));
    Ok(secret(ServerLogin { username: "root", password: Some(password) }))
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct RemoteAccessView {
    /// Where the remote console opens in the browser.
    address: String,
    username: String,
    password: Option<String>,
    note: Option<String>,
    updated_at: DateTime<Utc>,
}

/// The login of a dedicated server's remote console.
#[utoipa::path(
    get,
    path = "/{id}/server/access",
    tag = "Storefront Servers",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "The login", body = RemoteAccessView),
        (status = 404, description = "None is set up", body = ErrorResponse)
    )
)]
pub(crate) async fn get_remote_access(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    let (service, _) = running_server(&state, &auth, id).await?;
    let access = servers::remote_access(&state, id)
        .await?
        .ok_or_else(|| ApiError::NotFound(servers::NO_REMOTE_ACCESS.into()))?;
    log(&state, &auth, &service, "remote_access_viewed", format!("Looked at the remote access login of \"{}\"", service.name));
    let servers::RemoteAccess { address, username, password, note, updated_at } = access;
    Ok(secret(RemoteAccessView { address, username, password, note, updated_at }))
}

// ── Snapshots ───────────────────────────────────────────────────────────────

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ServerSnapshot {
    id: i64,
    name: String,
    /// `running` while it is being made, then `done` or `failed`.
    state: &'static str,
    size_bytes: Option<i64>,
    created_at: Option<String>,
}

impl From<Snapshot> for ServerSnapshot {
    fn from(s: Snapshot) -> Self {
        Self {
            id: s.id,
            name: s.name,
            state: match s.status.as_str() {
                "creating" => "running",
                "available" => "done",
                _ => "failed",
            },
            size_bytes: s.size_gb.map(|gb| (gb * GIB) as i64),
            created_at: s.created,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ServerSnapshots {
    /// Newest first.
    snapshots: Vec<ServerSnapshot>,
    /// How many this server can have.
    limit: i64,
}

/// The snapshots of a VPS.
#[utoipa::path(
    get,
    path = "/{id}/server/snapshots",
    tag = "Storefront Servers",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "Snapshots, newest first", body = ServerSnapshots),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn list_snapshots(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<ServerSnapshots>, ApiError> {
    let (service, api) = running_cloud_server(&state, &auth, id).await?;
    let found = api.snapshots(resource(&service)).await.map_err(|e| explain(e, "snapshots"))?;
    Ok(Json(ServerSnapshots { snapshots: found.into_iter().map(Into::into).collect(), limit: snapshot_limit(&state).await }))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct NewSnapshot {
    /// Up to 100 characters.
    name: Option<String>,
}

/// Copies the disk of a VPS as it is now. The server goes on running.
#[utoipa::path(
    post,
    path = "/{id}/server/snapshots",
    tag = "Storefront Servers",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = NewSnapshot,
    responses(
        (status = 200, description = "The snapshot is being made", body = ServerSnapshot),
        (status = 400, description = "All places are taken", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn create_snapshot(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<NewSnapshot>,
) -> Result<Json<ServerSnapshot>, ApiError> {
    let name: String = payload.name.unwrap_or_default().chars().filter(|c| !c.is_control()).take(100).collect();
    let name = known(name.trim().to_string()).unwrap_or_else(|| "Snapshot".into());
    let (service, api) = running_cloud_server(&state, &auth, id).await?;
    let limit = snapshot_limit(&state).await;
    if limit == 0 {
        return Err(only_by_hand());
    }
    // One after the other, or two clicks at once make one more than there is room for.
    let mut tx = state.db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))").bind(format!("snapshots {id}")).execute(&mut *tx).await?;
    let taken = api.snapshots(resource(&service)).await.map_err(|e| explain(e, "snapshots"))?.len() as i64;
    if taken >= limit {
        return Err(ApiError::BadRequest("All snapshots of this server are used. Delete one first.".into()));
    }
    let made = api.make_snapshot(resource(&service), &name).await.map_err(|e| explain(e, "snapshot"))?;
    tx.commit().await?;
    log(&state, &auth, &service, "snapshot_created", format!("Made the snapshot \"{name}\" of \"{}\"", service.name));
    Ok(Json(made.into()))
}

/// Deletes a snapshot.
#[utoipa::path(
    delete,
    path = "/{id}/server/snapshots/{snapshot}",
    tag = "Storefront Servers",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID"), ("snapshot" = i64, Path, description = "Snapshot ID")),
    responses(
        (status = 200, description = "Deleted", body = OkResponse),
        (status = 404, description = "Not a snapshot of this server", body = ErrorResponse)
    )
)]
pub(crate) async fn delete_snapshot(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path((id, snapshot)): Path<(Uuid, i64)>,
) -> Result<Json<OkResponse>, ApiError> {
    let (service, api) = running_cloud_server(&state, &auth, id).await?;
    let gone = api.delete_snapshot(resource(&service), snapshot).await.map_err(|e| snapshot_error(e, "snapshot"))?;
    log(&state, &auth, &service, "snapshot_deleted", format!("Deleted the snapshot \"{}\" of \"{}\"", gone.name, service.name));
    Ok(Json(OkResponse { ok: true }))
}

fn snapshot_error(e: ConnectorError, what: &str) -> ApiError {
    match e {
        ConnectorError::NotFound(_) => ApiError::NotFound("This snapshot doesn't exist any more.".into()),
        e => explain(e, what),
    }
}

/// Puts a VPS back to a snapshot. Everything that changed since is lost.
#[utoipa::path(
    post,
    path = "/{id}/server/snapshots/{snapshot}/restore",
    tag = "Storefront Servers",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID"), ("snapshot" = i64, Path, description = "Snapshot ID")),
    responses(
        (status = 200, description = "The server is being restored", body = OkResponse),
        (status = 404, description = "Not a snapshot of this server", body = ErrorResponse)
    )
)]
pub(crate) async fn restore_snapshot(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path((id, snapshot)): Path<(Uuid, i64)>,
) -> Result<Json<OkResponse>, ApiError> {
    let (service, api) = running_cloud_server(&state, &auth, id).await?;
    let (used, password) =
        api.restore_snapshot(resource(&service), snapshot).await.map_err(|e| snapshot_error(e, "snapshot"))?;
    if let Some(password) = password {
        servers::store_password(&state, id, &password).await?;
    }
    servers::touched(&service);
    rescue_is_over(id);
    log(&state, &auth, &service, "snapshot_restored", format!("Put \"{}\" back to the snapshot \"{}\"", service.name, used.name));
    Ok(Json(OkResponse { ok: true }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_for_addresses_are_full_names() {
        assert_eq!(host_name(" Mail.Example.com. ").as_deref(), Some("mail.example.com"));
        assert_eq!(host_name("xn--mnchen-3ya.example").as_deref(), Some("xn--mnchen-3ya.example"));
        for wrong in ["localhost", "-a.example.com", "a..com", "a b.com", "203.0.113.9", "münchen.example", "a.com/x", ""] {
            assert_eq!(host_name(wrong), None, "{wrong}");
        }
        assert_eq!(host_name(&format!("{}.com", "a".repeat(64))), None);
    }

    #[test]
    fn the_power_button_is_only_offered_where_its_effect_is_known() {
        let service: Service = serde_json::from_value(serde_json::json!({
            "id": Uuid::nil(), "customer_id": Uuid::nil(), "product_id": Uuid::nil(), "name": "db-01", "status": "running",
            "provider_resource_id": "321", "ip": "", "hostname": "", "config": {}, "price": "10",
            "next_due": null, "created_at": "2026-12-27T00:00:00Z", "updated_at": "2026-12-27T00:00:00Z"
        }))
        .unwrap();
        let server = |running, resets: &[&str]| RobotServer {
            running,
            resets: resets.iter().map(|r| r.to_string()).collect(),
            can_rescue: true,
            ..Default::default()
        };
        assert_eq!(robot_view(&service, server(None, &["hw", "power"])).can, ["restart", "reinstall", "rescue", "reverse_dns", "traffic", "firewall"]);
        assert!(robot_view(&service, server(None, &["sw", "hw"])).can.contains(&"kill"));
        assert!(robot_view(&service, server(Some(true), &["power"])).can.contains(&"stop"));
        assert!(robot_view(&service, server(Some(false), &["power"])).can.contains(&"start"));
        assert_eq!(robot_view(&service, server(None, &[])).can, ["reverse_dns", "traffic", "firewall"]);
    }
}
