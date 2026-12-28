//! Taking apps and game servers along to a server of one's own. One command does everything there
//! (`ocd_move.sh`): it runs the same containers with the same settings and puts the data of a fresh
//! backup into them. No login to that server is ever needed here.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::time::Duration as Wait;

use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::{Json, Router};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::FromRow;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use vaultscope_common::crypto::generate_random_secret;
use vaultscope_connectors::ocd_engine::{OcdEngine, PortableStackBundle};
use vaultscope_connectors::ocd_live::PanelError;
use vaultscope_db::models::{ActorType, Service};

use super::backup_copies::folder;
use super::ocd_backups::{explain, managed_server};
use crate::activity::by_customer;
use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::openapi::{ErrorResponse, OkResponse};
use crate::state::AppState;

const SCRIPT: &str = include_str!("ocd_move.sh");
/// How long the command works.
const VALID_HOURS: i64 = 1;
const MOST: usize = 20;
/// The script says every minute that it is still there.
const SILENT_MINUTES: i32 = 15;
/// An app that doesn't stop by itself is ended after this.
const STOP_SECONDS: i64 = 90;
/// What the panel runs containers as. The data belongs to it.
const USER: &str = "988:988";

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(list_moves, start_move)).routes(routes!(cancel_move))
}

/// What the other server asks for: `/api/m/{number}`.
pub fn public_routes() -> Router<AppState> {
    use axum::routing::{get, post};
    Router::new()
        .route("/{number}", get(script))
        .route("/{number}/start", post(begin))
        .route("/{number}/compose", get(compose_file))
        .route("/{number}/data/{service}", get(data))
        .route("/{number}/step", post(step))
        .route("/{number}/done", post(done))
        .route("/{number}/failed", post(failed))
}

#[derive(Debug, Clone, FromRow)]
struct Move {
    id: Uuid,
    customer_id: Uuid,
    service_ids: Vec<Uuid>,
    keep_running: bool,
    bytes: i64,
    expires_at: DateTime<Utc>,
    state: String,
    step: Option<String>,
    step_service: Option<Uuid>,
    server_name: Option<String>,
    problem: Option<String>,
    stopped: Vec<Uuid>,
    stopped_at: Option<DateTime<Utc>>,
    backups: Value,
    created_at: DateTime<Utc>,
    finished_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct MoveView {
    id: Uuid,
    service_ids: Vec<Uuid>,
    keep_running: bool,
    /// `waiting` for the command, `expired`, `running`, `done`, `failed` or `cancelled`
    state: String,
    /// `prepare`, `images`, `copy`, `load`, `unpack` or `start`
    step: Option<String>,
    /// The app that `copy`, `load` and `unpack` are about.
    step_service: Option<Uuid>,
    /// What the other server calls itself.
    server_name: Option<String>,
    /// Why it failed, in the words of the other server. `silent`: nothing was heard of it any more.
    problem: Option<String>,
    /// Where it is on the other server.
    folder: String,
    created_at: DateTime<Utc>,
    finished_at: Option<DateTime<Utc>>,
}

impl From<Move> for MoveView {
    fn from(m: Move) -> Self {
        let expired = m.state == "waiting" && m.expires_at < Utc::now();
        MoveView {
            folder: place(m.id),
            id: m.id,
            service_ids: m.service_ids,
            keep_running: m.keep_running,
            state: if expired { "expired".into() } else { m.state },
            step: m.step,
            step_service: m.step_service,
            server_name: m.server_name,
            problem: m.problem,
            created_at: m.created_at,
            finished_at: m.finished_at,
        }
    }
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct StartMove {
    /// Apps and game servers on our platform, 1 to 20.
    service_ids: Vec<Uuid>,
    /// Whether they go on running here afterwards. Otherwise they stay stopped. Default: no.
    #[serde(default)]
    keep_running: bool,
}

/// What goes along, and what doesn't.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct MovingApp {
    service_id: Uuid,
    /// The ports it has on the other server: the same as here.
    ports: Vec<i32>,
    /// Databases of the panel. They are not in its files and have to be exported by hand.
    databases: Vec<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct MoveCommand {
    id: Uuid,
    /// To be run on the other server as root. It works once.
    command: String,
    expires_at: DateTime<Utc>,
    apps: Vec<MovingApp>,
}

fn hash(number: &str) -> String {
    Sha256::digest(number.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn place(id: Uuid) -> String {
    format!("/opt/vaultscope/{}", &id.simple().to_string()[24..])
}

/* ---------- The containers ---------- */

struct Container {
    name: String,
    image: String,
    env: BTreeMap<String, String>,
    ports: Vec<i32>,
    memory_mb: i64,
    cpu_percent: i64,
}

/// As the panel runs it: image, start command, settings, ports and limits.
async fn container(engine: &OcdEngine, server: i64, service: &Service) -> Result<Container, ApiError> {
    let (srv, mut ports) = engine.server_with_ports(server).await?;
    let word = |name: &str| srv.container.get(name).and_then(Value::as_str).filter(|w| !w.is_empty());
    let mut env: BTreeMap<String, String> = srv.container.get("environment").and_then(Value::as_object).into_iter().flatten()
        .filter(|(k, _)| !k.starts_with("P_SERVER_"))
        .filter_map(|(k, v)| Some((k.clone(), match v { Value::String(s) => s.clone(), Value::Null => return None, other => other.to_string() })))
        .collect();
    let image = word("image").ok_or_else(|| ApiError::Internal(format!("server {server} has no image")))?.to_string();
    if let Some(command) = word("startup_command").or(word("startup")) {
        env.entry("STARTUP".into()).or_insert_with(|| command.to_string());
    }
    let own = env.get("SERVER_PORT").and_then(|p| p.parse().ok());
    if let (true, Some(port)) = (ports.is_empty(), own) {
        ports.push(port);
    }
    let limit = |name: &str| srv.limits.get(name).and_then(Value::as_i64).unwrap_or(0).max(0);
    let memory_mb = limit("memory");
    if let Some(port) = ports.first() {
        env.insert("SERVER_PORT".into(), port.to_string());
    }
    env.insert("SERVER_IP".into(), "0.0.0.0".into());
    env.insert("SERVER_MEMORY".into(), memory_mb.to_string());
    env.entry("TZ".into()).or_insert_with(|| "Europe/Berlin".into());
    Ok(Container { name: folder(service), image, env, ports, memory_mb, cpu_percent: limit("cpu") })
}

/// A string as YAML and Compose read it back unchanged.
fn quoted(value: &str) -> String {
    Value::from(value).to_string().replace('$', "$$")
}

fn compose(project: &str, all: &[Container]) -> String {
    let mut y = String::from("# Your apps from VaultScope, in the same containers as there. Their data is in the folders next to this file.\n# It holds passwords: keep it to yourself.\n");
    let _ = writeln!(y, "name: {project}\nservices:");
    for c in all {
        let _ = writeln!(y, "  {0}:\n    container_name: {0}\n    image: {1}\n    restart: unless-stopped\n    user: \"{USER}\"\n    working_dir: /home/container\n    stdin_open: true\n    tty: true\n    security_opt:\n      - no-new-privileges:true\n    tmpfs:\n      - /tmp\n    volumes:\n      - ./{0}:/home/container:Z", c.name, quoted(&c.image));
        if c.memory_mb > 0 {
            // As on the platform: a little more than what the app itself is told.
            let room = match c.memory_mb { ..=2048 => 115, 2049..=4096 => 110, _ => 105 };
            let _ = writeln!(y, "    mem_limit: {}m", c.memory_mb * room / 100);
        }
        if c.cpu_percent > 0 {
            let _ = writeln!(y, "    cpus: {}.{:02}", c.cpu_percent / 100, c.cpu_percent % 100);
        }
        if !c.ports.is_empty() {
            y.push_str("    ports:\n");
            for p in &c.ports {
                let _ = writeln!(y, "      - \"{p}:{p}/tcp\"\n      - \"{p}:{p}/udp\"");
            }
        }
        y.push_str("    environment:\n      HOME: /home/container\n      USER: container\n");
        for (k, v) in c.env.iter().filter(|(k, _)| !matches!(k.as_str(), "HOME" | "USER")) {
            let _ = writeln!(y, "      {}: {}", quoted(k), quoted(v));
        }
    }
    y
}

/// The files to run apps elsewhere, for those who would rather do it by hand. `None` if one of them
/// doesn't run on our platform.
pub(super) async fn files(state: &AppState, customer: Uuid, name: &str, services: &[Service]) -> Result<Option<PortableStackBundle>, ApiError> {
    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    if services.is_empty() || services.iter().any(|s| super::ocd_usage::managed_server_id(&engine, s).is_none()) {
        return Ok(None);
    }
    let mut all = Vec::new();
    for s in services {
        let (engine, srv, server, _) = managed_server(state, customer, s.id).await?;
        all.push(container(&engine, server, &srv).await?);
    }
    let names = all.iter().map(|c| c.name.as_str()).collect::<Vec<_>>();
    let restore_sh = format!(
        "#!/bin/sh\n# Starts the apps in this folder with Docker Compose. Data: download a backup of each app and put it\n# next to this file first, under the name of the app: {}\nset -eu\ncd \"$(dirname \"$0\")\"\n[ \"$(id -u)\" = 0 ] || {{ echo 'Run this as root, for example with sudo.' >&2; exit 1; }}\nfor app in {}; do\n  if [ ! -d \"$app\" ]; then\n    mkdir \"$app\"\n    if [ -f \"$app.tar.gz\" ]; then tar -xzf \"$app.tar.gz\" -C \"$app\"; else echo \"$app starts without data: there is no $app.tar.gz\"; fi\n    chown -R {USER} \"$app\"\n  fi\ndone\ndocker compose up -d\ndocker compose ps\n",
        names.iter().map(|n| format!("{n}.tar.gz")).collect::<Vec<_>>().join(", "),
        names.join(" "),
    );
    let readme_md = format!(
        "# {name}\n\nThe same containers as at VaultScope, for any Linux server with Docker.\n\n1. Download a backup of each app in your dashboard and save it next to these files:\n{}\n2. Run `sudo sh restore.sh`.\n\n`docker-compose.yml` holds the passwords of your apps. Databases of the panel are not in the backups, export them yourself.\n",
        names.iter().map(|n| format!("   - `{n}.tar.gz`")).collect::<Vec<_>>().join("\n"),
    );
    Ok(Some(PortableStackBundle { stack_name: name.to_string(), docker_compose_yml: compose(name, &all), dotenv_content: String::new(), restore_sh, readme_md, apps_count: all.len(), groups: Vec::new() }))
}

/* ---------- For the customer ---------- */

/// The last moves of apps to a server of the customer's own.
#[utoipa::path(
    get,
    path = "/moves",
    tag = "Storefront OCD",
    security(("bearer_auth" = [])),
    responses((status = 200, description = "Newest first", body = [MoveView]))
)]
pub(crate) async fn list_moves(auth: AuthCustomer, State(state): State<AppState>) -> Result<Json<Vec<MoveView>>, ApiError> {
    let all: Vec<Move> = sqlx::query_as("SELECT * FROM ocd_moves WHERE customer_id = $1 ORDER BY created_at DESC LIMIT 20").bind(auth.0.sub).fetch_all(&state.db).await?;
    Ok(Json(all.into_iter().map(MoveView::from).collect()))
}

/// Makes a command that moves apps and game servers to another server. Nothing happens before it is
/// run there. Then each one is stopped here, backed up and started there with its data.
#[utoipa::path(
    post,
    path = "/moves",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = StartMove,
    responses((status = 200, description = "The command", body = MoveCommand), (status = 400, description = "One of them can't be moved now", body = ErrorResponse))
)]
pub(crate) async fn start_move(auth: AuthCustomer, State(state): State<AppState>, Json(mut body): Json<StartMove>) -> Result<impl IntoResponse, ApiError> {
    body.service_ids.sort();
    body.service_ids.dedup();
    if !(1..=MOST).contains(&body.service_ids.len()) {
        return Err(ApiError::BadRequest("Choose between 1 and 20 apps.".into()));
    }
    let busy: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM ocd_moves WHERE state = 'running' AND service_ids && $1)").bind(&body.service_ids).fetch_one(&state.db).await?;
    if busy {
        return Err(ApiError::BadRequest("One of these apps is being moved right now.".into()));
    }
    let (mut apps, mut names, mut bytes, mut largest) = (Vec::new(), Vec::new(), 0, 0);
    for id in &body.service_ids {
        let (engine, srv, server, short) = managed_server(&state, auth.0.sub, *id).await?;
        let (usage, link) = engine.server_usage(server).await?;
        let kept = engine.list_backups(&short).await.map_err(|e| explain(e, "move"))?;
        if kept.iter().filter(|b| b.is_successful || b.completed_at.is_none()).count() as i64 >= link.backup_limit {
            return Err(ApiError::BadRequest(format!("All backup slots of \"{}\" are used, but the move needs one. Delete a backup first.", srv.name)));
        }
        let databases = engine.list_server_databases(server).await?.into_iter().map(|d| d.database).collect();
        apps.push(MovingApp { service_id: *id, ports: container(&engine, server, &srv).await?.ports, databases });
        names.push(srv.name);
        bytes += usage.disk_bytes;
        largest = largest.max(usage.disk_bytes);
    }
    let (id, number, expires_at) = (Uuid::now_v7(), generate_random_secret(32), Utc::now() + Duration::hours(VALID_HOURS));
    // An older command for one of them would only get in the way.
    sqlx::query("UPDATE ocd_moves SET state = 'cancelled', code_hash = NULL, finished_at = now() WHERE state = 'waiting' AND customer_id = $1 AND service_ids && $2").bind(auth.0.sub).bind(&body.service_ids).execute(&state.db).await?;
    sqlx::query("INSERT INTO ocd_moves (id, customer_id, service_ids, keep_running, bytes, code_hash, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7)")
        .bind(id)
        .bind(auth.0.sub)
        .bind(&body.service_ids)
        .bind(body.keep_running)
        // The packed copy of the largest one lies next to what is unpacked.
        .bind(bytes + largest)
        .bind(hash(&number))
        .bind(expires_at)
        .execute(&state.db)
        .await?;
    by_customer(&state, &auth.0, "services", "ocd_move_command", id, format!("Made a command that moves {} to another server", listed(&names)));
    let command = format!("curl -fsSL {}/api/m/{number} | sudo sh", state.config.storefront_url.trim_end_matches('/'));
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(MoveCommand { id, command, expires_at, apps })))
}

fn listed(names: &[String]) -> String {
    names.iter().map(|n| format!("\"{n}\"")).collect::<Vec<_>>().join(", ")
}

/// Ends a move. The command no longer works, and apps that were stopped for it start again here.
#[utoipa::path(
    delete,
    path = "/moves/{id}",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Move ID")),
    responses((status = 200, description = "Cancelled", body = OkResponse), (status = 404, description = "It is over already", body = ErrorResponse))
)]
pub(crate) async fn cancel_move(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<Value>, ApiError> {
    let own: Option<Uuid> = sqlx::query_scalar("SELECT id FROM ocd_moves WHERE id = $1 AND customer_id = $2").bind(id).bind(auth.0.sub).fetch_optional(&state.db).await?;
    if own.is_none() || !finish(&state, id, "cancelled", None).await? {
        return Err(ApiError::NotFound("This move is over already.".into()));
    }
    by_customer(&state, &auth.0, "services", "ocd_move_cancelled", id, "Cancelled the move of apps to another server");
    Ok(Json(json!({ "ok": true })))
}

/* ---------- For the other server ---------- */

type Refused = (StatusCode, String);

fn used_up() -> Refused {
    (StatusCode::NOT_FOUND, "This command no longer works. Get a new one from your dashboard.\n".into())
}

fn broken(e: impl std::fmt::Debug) -> Refused {
    tracing::error!("A move to another server hit a problem: {e:?}");
    (StatusCode::BAD_GATEWAY, "That did not work. Try again in a moment.\n".into())
}

/// Says to a person what is wrong. What only we can solve stays a problem of ours.
fn told(e: ApiError) -> Refused {
    match e {
        ApiError::BadRequest(why) | ApiError::NotFound(why) => (StatusCode::CONFLICT, format!("{why}\n")),
        other => broken(other),
    }
}

async fn of(state: &AppState, number: &str, how: &str) -> Result<Move, Refused> {
    sqlx::query_as("SELECT * FROM ocd_moves WHERE code_hash = $1 AND state = $2 AND (state = 'running' OR expires_at > now())")
        .bind(hash(number))
        .bind(how)
        .fetch_optional(&state.db)
        .await
        .map_err(broken)?
        .ok_or_else(used_up)
}

fn as_text(kind: &'static str, text: String) -> impl IntoResponse {
    ([(header::CONTENT_TYPE, kind), (header::CACHE_CONTROL, "no-store")], text)
}

async fn script(State(state): State<AppState>, Path(number): Path<String>) -> Result<impl IntoResponse, Refused> {
    let m = of(&state, &number, "waiting").await?;
    let services: Vec<Service> = sqlx::query_as("SELECT * FROM services WHERE id = ANY($1) AND customer_id = $2 ORDER BY id").bind(&m.service_ids).bind(m.customer_id).fetch_all(&state.db).await.map_err(broken)?;
    let apps = services.iter().map(|s| format!("{}:{}", s.id, folder(s))).collect::<Vec<_>>().join(" ");
    // The images need room, too.
    let need = m.bytes / (1024 * 1024) + 1024;
    let text = SCRIPT
        .replace("\r\n", "\n")
        .replace("@BASE@", &format!("{}/api/m/{number}", state.config.storefront_url.trim_end_matches('/')))
        .replace("@FOLDER@", &place(m.id))
        .replace("@NEED@", &need.to_string())
        .replace("@APPS@", &apps);
    Ok(as_text("text/x-shellscript; charset=utf-8", text))
}

/// The command runs. From now on it belongs to this one server.
async fn begin(State(state): State<AppState>, Path(number): Path<String>, body: String) -> Result<&'static str, Refused> {
    let m = of(&state, &number, "waiting").await?;
    let name: String = body.trim().chars().filter(|c| c.is_ascii_alphanumeric() || "-_.".contains(*c)).take(64).collect();
    let mine = sqlx::query("UPDATE ocd_moves SET state = 'running', step = 'prepare', server_name = NULLIF($2, ''), seen_at = now() WHERE id = $1 AND state = 'waiting'").bind(m.id).bind(&name).execute(&state.db).await.map_err(broken)?;
    if mine.rows_affected() == 0 {
        return Err(used_up());
    }
    note(&state, &m, "ocd_move_started", format!("The move to the server \"{name}\" started")).await;
    Ok("ok\n")
}

async fn compose_file(State(state): State<AppState>, Path(number): Path<String>) -> Result<impl IntoResponse, Refused> {
    let m = of(&state, &number, "running").await?;
    let mut all = Vec::new();
    for id in &m.service_ids {
        let (engine, srv, server, _) = managed_server(&state, m.customer_id, *id).await.map_err(told)?;
        all.push(container(&engine, server, &srv).await.map_err(told)?);
    }
    let project = format!("vaultscope-{}", place(m.id).rsplit('/').next().unwrap_or_default());
    Ok(as_text("application/yaml", compose(&project, &all)))
}

/// The address of the data of one app. Asked again and again until it is there: first the app is
/// stopped, so that nothing changes any more, then a backup is made.
async fn data(State(state): State<AppState>, Path((number, service)): Path<(String, Uuid)>) -> Result<impl IntoResponse, Refused> {
    let m = of(&state, &number, "running").await?;
    if !m.service_ids.contains(&service) {
        return Err(used_up());
    }
    let wait = || Ok((StatusCode::ACCEPTED, String::new()));
    let (engine, srv, server, short) = managed_server(&state, m.customer_id, service).await.map_err(told)?;
    let made: Option<Uuid> = m.backups.get(service.to_string()).and_then(Value::as_str).and_then(|b| b.parse().ok());
    let Some(made) = made else {
        let now = engine.server_usage(server).await.map_err(broken)?.0.state;
        if now != "offline" {
            if !m.stopped.contains(&service) {
                // Noted first: whatever happens then, it is started again.
                sqlx::query("UPDATE ocd_moves SET stopped = array_append(stopped, $2), stopped_at = now() WHERE id = $1").bind(m.id).bind(service).execute(&state.db).await.map_err(broken)?;
                engine.wings_power_action(server, "stop").await.map_err(broken)?;
                crate::service_stream::follow(state.db.clone(), engine.clone(), server, service, "stop");
            } else if m.stopped_at.is_some_and(|at| Utc::now() - at > Duration::seconds(STOP_SECONDS)) {
                engine.wings_power_action(server, "kill").await.map_err(broken)?;
            }
            return wait();
        }
        return match engine.create_backup(&short, Some("Move to another server")).await {
            Ok(b) => {
                let noted = sqlx::query("UPDATE ocd_moves SET backups = backups || jsonb_build_object($2::text, $3::text) WHERE id = $1").bind(m.id).bind(service.to_string()).bind(b.uuid.to_string()).execute(&state.db).await;
                noted.map_err(broken)?;
                wait()
            }
            // The panel allows only a few in ten minutes.
            Err(PanelError::TooSoon { .. } | PanelError::Busy) => wait(),
            Err(e) => Err(told(explain(e, "move"))),
        };
    };
    let all = engine.list_backups(&short).await.map_err(|e| told(explain(e, "move")))?;
    match all.iter().find(|b| b.uuid == made) {
        Some(b) if b.completed_at.is_none() => wait(),
        Some(b) if b.is_successful => {
            let url = engine.backup_download_url(&short, made).await.map_err(|e| told(explain(e, "move")))?;
            Ok((StatusCode::OK, url))
        }
        _ => Err((StatusCode::CONFLICT, format!("The copy of the data of \"{}\" failed. Try again later or contact support.\n", srv.name))),
    }
}

async fn step(State(state): State<AppState>, Path(number): Path<String>, body: String) -> Result<&'static str, Refused> {
    let m = of(&state, &number, "running").await?;
    let mut words = body.split_whitespace();
    let (name, service) = (words.next().unwrap_or_default(), words.next().and_then(|id| id.parse::<Uuid>().ok()).filter(|id| m.service_ids.contains(id)));
    let known = matches!(name, "prepare" | "images" | "start") || (matches!(name, "copy" | "load" | "unpack") && service.is_some());
    if !known && name != "still" {
        return Err((StatusCode::BAD_REQUEST, "unknown step\n".into()));
    }
    sqlx::query("UPDATE ocd_moves SET seen_at = now(), step = CASE WHEN $2 THEN $3 ELSE step END, step_service = CASE WHEN $2 THEN $4 ELSE step_service END WHERE id = $1")
        .bind(m.id)
        .bind(known)
        .bind(name)
        .bind(service)
        .execute(&state.db)
        .await
        .map_err(broken)?;
    Ok("ok\n")
}

async fn done(State(state): State<AppState>, Path(number): Path<String>) -> Result<&'static str, Refused> {
    let m = of(&state, &number, "running").await?;
    finish(&state, m.id, "done", None).await.map_err(broken)?;
    note(&state, &m, "ocd_moved", format!("Moved {} to the server \"{}\"", count(&m), m.server_name.as_deref().unwrap_or("?"))).await;
    Ok("ok\n")
}

async fn failed(State(state): State<AppState>, Path(number): Path<String>, body: String) -> Result<&'static str, Refused> {
    let m = of(&state, &number, "running").await?;
    let why: String = body.trim().chars().filter(|c| *c == '\n' || !c.is_control()).take(3000).collect();
    finish(&state, m.id, "failed", Some(&why)).await.map_err(broken)?;
    note(&state, &m, "ocd_move_failed", format!("The move to the server \"{}\" failed", m.server_name.as_deref().unwrap_or("?"))).await;
    Ok("ok\n")
}

fn count(m: &Move) -> String {
    match m.service_ids.len() {
        1 => "1 app".into(),
        n => format!("{n} apps"),
    }
}

async fn note(state: &AppState, m: &Move, action: &str, detail: String) {
    let noted = crate::activity::record(&state.db, Some(m.customer_id), ActorType::Customer, m.server_name.as_deref().unwrap_or("server"), "services", action, &m.id.to_string(), &detail).await;
    if let Err(e) = noted {
        tracing::warn!("Failed to write activity_log: {e}");
    }
}

/* ---------- Afterwards ---------- */

/// Ends a move once. Apps that were stopped for it start again, unless they run elsewhere now, and
/// the backups made for it go.
async fn finish(state: &AppState, id: Uuid, how: &str, problem: Option<&str>) -> Result<bool, sqlx::Error> {
    let over: Option<Move> = sqlx::query_as("UPDATE ocd_moves SET state = $2, problem = $3, code_hash = NULL, finished_at = now() WHERE id = $1 AND state IN ('waiting', 'running') RETURNING *").bind(id).bind(how).bind(problem).fetch_optional(&state.db).await?;
    let Some(m) = over else { return Ok(false) };
    let state = state.clone();
    tokio::spawn(async move { tidy(&state, m).await });
    Ok(true)
}

async fn tidy(state: &AppState, m: Move) {
    for id in &m.service_ids {
        // Suspended, ended or handed on in the meantime: nothing to do for this customer.
        let Ok((engine, _, server, short)) = managed_server(state, m.customer_id, *id).await else { continue };
        if m.stopped.contains(id) && (m.state != "done" || m.keep_running) {
            match engine.wings_power_action(server, "start").await {
                Ok(()) => crate::service_stream::follow(state.db.clone(), engine.clone(), server, *id, "start"),
                Err(e) => tracing::error!("{id} was stopped for a move and doesn't start again: {e}"),
            }
        }
        let Some(backup) = m.backups.get(id.to_string()).and_then(Value::as_str).and_then(|b| b.parse::<Uuid>().ok()) else { continue };
        // One that is still being made can't be deleted yet.
        for _ in 0..60 {
            match engine.delete_backup(&short, backup).await {
                Ok(()) | Err(PanelError::NotFound) => break,
                Err(e) => tracing::warn!("The backup {backup} of a move is not deleted yet: {e}"),
            }
            tokio::time::sleep(Wait::from_secs(60)).await;
        }
    }
}

/// Ends moves that nothing was heard of any more. Returns how many.
pub async fn end_silent(state: &AppState) -> Result<usize, sqlx::Error> {
    let gone: Vec<Move> = sqlx::query_as("SELECT * FROM ocd_moves WHERE state = 'running' AND seen_at < now() - make_interval(mins => $1)").bind(SILENT_MINUTES).fetch_all(&state.db).await?;
    for m in &gone {
        if finish(state, m.id, "failed", Some("silent")).await? {
            note(state, m, "ocd_move_failed", format!("The move to the server \"{}\" failed", m.server_name.as_deref().unwrap_or("?"))).await;
        }
    }
    Ok(gone.len())
}

pub async fn run(state: AppState, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    loop {
        tokio::select! {
            _ = tokio::time::sleep(Wait::from_secs(120)) => {}
            _ = shutdown.changed() => return,
        }
        if let Err(e) = end_silent(&state).await {
            tracing::warn!("Moves that broke off were not ended: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_reach_the_container_unchanged() {
        let env = BTreeMap::from([("STARTUP".to_string(), "java -Xmx{{SERVER_MEMORY}}M $(cat x) \"a: b\"\n#".to_string()), ("HOME".into(), "/root".into())]);
        let text = compose("p", &[Container { name: "notes-1".into(), image: "ghcr.io/x/y:java_21".into(), env, ports: vec![25565], memory_mb: 1000, cpu_percent: 150 }]);
        assert!(text.contains(r#"      "STARTUP": "java -Xmx{{SERVER_MEMORY}}M $$(cat x) \"a: b\"\n#""#), "{text}");
        assert!(text.contains("    mem_limit: 1150m\n    cpus: 1.50\n    ports:\n      - \"25565:25565/tcp\"\n      - \"25565:25565/udp\"\n"), "{text}");
        assert!(text.contains("- ./notes-1:/home/container:Z") && !text.contains("/root"), "{text}");
    }
}
